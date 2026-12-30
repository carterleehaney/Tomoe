"""SMB protocol: PsExec-style execution (pypsexec) and file copies (smbclient).

Commands run as ``NT AUTHORITY\\SYSTEM``. Files go through the administrative
share for the drive, so ``C:\\Temp\\x`` becomes ``\\\\host\\C$\\Temp\\x``.
"""

from __future__ import annotations

import logging
import os
import shutil
import uuid
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from threading import Thread
from typing import Any

import smbclient
import smbclient.path
from pypsexec.client import Client
from pypsexec.exceptions import SCMRException
from smbprotocol.exceptions import SMBAuthenticationError, SMBOSError, SMBResponseException

from tomoe import paths, powershell
from tomoe.errors import AuthenticationError, ConnectionFailed
from tomoe.models import Execute, Outcome
from tomoe.protocols.base import RemoteTree, Session, combine_output

warnings.filterwarnings("ignore", message=".*ARC4.*")

log = logging.getLogger(__name__)

CONNECT_TIMEOUT = 30
COPY_CHUNK = 1024 * 1024
POLL_INTERVAL = 0.25
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
# $LASTEXITCODE only covers native programs, so a failed cmdlet counts as 1.
EXIT = "[System.Environment]::Exit($(if ($? -or $LASTEXITCODE) { $LASTEXITCODE } else { 1 }))"
SCRIPT_TYPES = {"powershell": (".ps1",), "cmd": (".bat", ".cmd")}

ERROR_ACCESS_DENIED = 5
# NTSTATUS values that reject this account but say nothing about the next one.
# STATUS_ACCOUNT_LOCKED_OUT is left out on purpose: stop instead of guessing on.
CREDENTIAL_STATUSES = {
    0xC0000022,  # STATUS_ACCESS_DENIED
    0xC000006A,  # STATUS_WRONG_PASSWORD
    0xC000006D,  # STATUS_LOGON_FAILURE
    0xC000006E,  # STATUS_ACCOUNT_RESTRICTION
    0xC000006F,  # STATUS_INVALID_LOGON_HOURS
    0xC0000070,  # STATUS_INVALID_WORKSTATION
    0xC0000071,  # STATUS_PASSWORD_EXPIRED
    0xC0000072,  # STATUS_ACCOUNT_DISABLED
    0xC000015B,  # STATUS_LOGON_TYPE_NOT_GRANTED
    0xC0000193,  # STATUS_ACCOUNT_EXPIRED
    0xC0000224,  # STATUS_PASSWORD_MUST_CHANGE
}


def _rejects_credential(exc: Exception) -> bool:
    if isinstance(exc, SMBResponseException):
        return exc.status in CREDENTIAL_STATUSES
    if isinstance(exc, SMBOSError):
        return exc.ntstatus in CREDENTIAL_STATUSES
    if isinstance(exc, SCMRException):
        return exc.return_code == ERROR_ACCESS_DENIED
    return isinstance(exc, SMBAuthenticationError)


class SMBSession(Session):
    name = "smb"
    default_port = 445

    def open(self) -> None:
        # A private cache keeps hosts and credentials apart; smbclient's default
        # one is global to the process. Execution and file copies use separate
        # connections, so each is made on first use.
        self._cache: dict[str, Any] = {}

    def close(self) -> None:
        try:
            smbclient.delete_session(self.host, port=self.port, connection_cache=self._cache)
        except Exception as exc:
            log.info("Closing the SMB session on %s failed: %s", self.host, exc)

    @contextmanager
    def _credential_errors(self) -> Iterator[None]:
        try:
            yield
        except Exception as exc:
            if _rejects_credential(exc):
                user = self.credential.qualified
                raise AuthenticationError(f"Authentication failed for {user}@{self.host}: {exc}") from exc
            raise

    @contextmanager
    def _connecting(self) -> Iterator[None]:
        """Report anything but a refused credential as a failure to connect."""
        try:
            with self._credential_errors():
                yield
        except AuthenticationError:
            raise
        except Exception as exc:
            raise ConnectionFailed(f"Connection failed to {self.host}: {exc}") from exc

    # Execution

    def execute(self, operation: Execute) -> Outcome:
        script = operation.script
        if script is not None:
            allowed = SCRIPT_TYPES[self.options.shell]
            if os.path.splitext(script)[1].lower() not in allowed:
                raise ValueError(f"--shell {self.options.shell} requires a {' or '.join(allowed)} script: {script}")

        client = Client(
            self.host,
            username=self.credential.qualified,
            password=self.credential.password,
            port=self.port,
            encrypt=self.options.encrypt,
        )
        remote_script = None
        try:
            with self._connecting():
                client.connect()
            self.report("Authenticated, preparing command...")
            with self._credential_errors():
                client.create_service()
            if script is not None:
                remote_script, run_path = self._upload_script(script)
                executable, arguments = self._script_command(run_path, operation.args)
            else:
                executable, arguments = self._command(operation.command or "")

            self.report("Executing...")
            stdout, stderr, code = self._run(client, executable, arguments)
            if _powershell_missing(stdout):
                log.info("%s: full PowerShell path not found, retrying with powershell.exe", self.host)
                stdout, stderr, code = self._run(client, executable, arguments.replace(POWERSHELL, "powershell.exe"))
            return Outcome(combine_output(stdout, stderr) or f"Command executed with return code: {code}", code)
        finally:
            if self.cancelled.is_set():
                self.report("Shutdown requested, starting SMB cleanup...")
            self._best_effort("remove the remote service", client.remove_service)
            self._best_effort("disconnect", client.disconnect)
            if remote_script:
                self._best_effort(f"remove {remote_script}", self._remove, remote_script)

    def _command(self, command: str) -> tuple[str, str]:
        if self.options.shell == "cmd":
            return "cmd.exe", f"/c {command}"
        return self._powershell(command)

    def _script_command(self, run_path: str, args: str) -> tuple[str, str]:
        if self.options.shell == "cmd":
            return "cmd.exe", f'/c "{run_path}" {args}'.rstrip()
        return self._powershell(f"& '{run_path}' {args}".rstrip())

    def _powershell(self, expression: str) -> tuple[str, str]:
        # cmd.exe closes stdin, and the explicit exit makes PowerShell terminate.
        arguments = powershell.arguments(f"{expression}; {EXIT}")
        return "cmd.exe", powershell.check_length(
            f"/c {POWERSHELL} -NoProfile -NonInteractive -ExecutionPolicy Bypass {arguments} < NUL 2>&1"
        )

    def _run(self, client: Client, executable: str, arguments: str) -> tuple[bytes | None, bytes | None, int]:
        """Run remotely while watching for Ctrl-C, which pypsexec cannot do."""
        log.info("Executing on %s: %s %s", self.host, executable, arguments)
        outcome: list[Any] = []

        def work() -> None:
            try:
                outcome.append(client.run_executable(executable=executable, arguments=arguments))
            except Exception as exc:
                outcome.append(exc)

        thread = Thread(target=work, daemon=True)
        thread.start()
        while thread.is_alive():
            thread.join(POLL_INTERVAL)
            if thread.is_alive():
                self.check_cancelled()
        if isinstance(outcome[0], Exception):
            raise outcome[0]
        return outcome[0]

    def _upload_script(self, script: str) -> tuple[str, str]:
        """Upload under a unique name. Returns (UNC path, path to run it from)."""
        name = f"tomoe_{uuid.uuid4().hex[:8]}{os.path.splitext(script)[1].lower()}"
        admin_path = f"\\\\{self.host}\\ADMIN$\\{name}"
        self._connect_files()
        try:
            self._copy_to_share(script, admin_path)
            return admin_path, admin_path
        except Exception as exc:
            log.info("Upload to ADMIN$ on %s failed (%s), trying C$", self.host, exc)
        fallback = f"C:\\Windows\\Temp\\{name}"
        self.put_file(script, fallback)
        return self.describe(fallback), fallback

    def _best_effort(self, action: str, function: Callable[..., Any], *args: Any) -> None:
        try:
            function(*args)
        except Exception as exc:
            log.warning("%s: could not %s: %s", self.host, action, exc)

    # Files

    def _connect_files(self) -> None:
        if self._cache:
            return
        with self._connecting():
            smbclient.register_session(
                self.host,
                username=self.credential.qualified,
                password=self.credential.password,
                port=self.port,
                encrypt=self.options.encrypt,
                connection_timeout=CONNECT_TIMEOUT,
                connection_cache=self._cache,
            )

    @property
    def _smb(self) -> dict[str, Any]:
        """Arguments that make an smbclient call use this session."""
        return {
            "username": self.credential.qualified,
            "password": self.credential.password,
            "port": self.port,
            "connection_cache": self._cache,
        }

    def describe(self, remote: str) -> str:
        share, rest = paths.split_admin_share(remote)
        return f"\\\\{self.host}\\{share}\\{rest}"

    def _unc(self, remote: str) -> str:
        """Validate a remote path, connect if needed, and return its UNC form."""
        unc = self.describe(remote)
        self._connect_files()
        return unc

    def _copy_to_share(self, local: str, unc: str) -> None:
        with open(local, "rb") as source, smbclient.open_file(unc, mode="wb", **self._smb) as target:
            shutil.copyfileobj(source, target, COPY_CHUNK)

    def _remove(self, unc: str) -> None:
        smbclient.remove(unc, **self._smb)

    def put_file(self, local: str, remote: str) -> None:
        unc = self._unc(remote)
        log.info("Uploading %s to %s", local, unc)
        with self._credential_errors():
            self._copy_to_share(local, unc)

    def get_file(self, remote: str, local: str) -> None:
        unc = self._unc(remote)
        log.info("Downloading %s to %s", unc, local)
        with (
            self._credential_errors(),
            smbclient.open_file(unc, mode="rb", **self._smb) as source,
            open(local, "wb") as target,
        ):
            shutil.copyfileobj(source, target, COPY_CHUNK)

    def make_dirs(self, remote_dirs: list[str]) -> None:
        for remote_dir in remote_dirs:
            unc = self._unc(remote_dir)
            if paths.split_admin_share(remote_dir)[1]:
                with self._credential_errors():
                    smbclient.makedirs(unc, exist_ok=True, **self._smb)

    def is_dir(self, remote: str) -> bool:
        unc = self._unc(remote)
        with self._credential_errors():
            if not smbclient.path.exists(unc, **self._smb):
                raise FileNotFoundError(f"Remote path not found: {remote}")
            return smbclient.path.isdir(unc, **self._smb)

    def list_tree(self, remote: str) -> RemoteTree:
        root = self._unc(remote).rstrip("\\")
        tree = RemoteTree()

        def unreadable(exc: Exception) -> None:
            if not tree.dirs and not tree.files:
                raise exc
            log.warning("Skipping unreadable directory: %s", exc)
            tree.skipped += 1

        with self._credential_errors():
            for current, dirs, files in smbclient.walk(root, onerror=unreadable, **self._smb):
                self.check_cancelled()
                relative = current[len(root) :].strip("\\")
                tree.dirs += [paths.join(relative, name, target_os=paths.WINDOWS) for name in dirs]
                tree.files += [paths.join(relative, name, target_os=paths.WINDOWS) for name in files]
        return tree


def _powershell_missing(stdout: bytes | None) -> bool:
    """Whether cmd.exe could not find PowerShell, meaning nothing ran yet.

    This must not match output from the user's own command. Retrying after that
    would run it twice.
    """
    text = (stdout or b"").decode("utf-8", errors="replace").strip()
    return text == "The system cannot find the path specified." or text.startswith(f"'{POWERSHELL}' is not recognized")
