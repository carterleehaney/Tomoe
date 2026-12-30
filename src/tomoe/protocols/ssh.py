"""SSH/SFTP protocol, built on paramiko. Targets Windows or Linux."""

from __future__ import annotations

import logging
import os
import shlex
import stat
import time
import uuid
from contextlib import suppress

import paramiko

from tomoe import paths, powershell
from tomoe.errors import AuthenticationError, ConnectionFailed
from tomoe.models import Execute, Outcome
from tomoe.protocols.base import RemoteTree, Session, combine_output

log = logging.getLogger(__name__)

CONNECT_TIMEOUT = 30
IDLE_TIMEOUT = 300  # seconds without any output before a command is abandoned
POLL_INTERVAL = 0.05


class SSHSession(Session):
    name = "ssh"
    default_port = 22

    _client: paramiko.SSHClient | None = None
    _sftp_client: paramiko.SFTPClient | None = None

    @property
    def target_os(self) -> str:
        return self.options.target_os

    @property
    def _username(self) -> str:
        # Domain prefixes only make sense for Active Directory (Windows) hosts.
        return self.credential.username if self.target_os == paths.LINUX else self.credential.qualified

    def open(self) -> None:
        # No password means standard key auth: the agent plus ~/.ssh/. An empty
        # password is still a password and must not silently fall back to keys.
        use_keys = self.credential.password is None
        log.info("Connecting to %s as %s (%s auth)", self.host, self._username, "key" if use_keys else "password")
        client = self._client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self._username,
                password=self.credential.password,
                timeout=CONNECT_TIMEOUT,
                allow_agent=use_keys,
                look_for_keys=use_keys,
            )
        except paramiko.AuthenticationException as exc:
            raise AuthenticationError(f"Authentication failed for {self._username}@{self.host}: {exc}") from exc
        except (paramiko.SSHException, OSError) as exc:
            # paramiko has no dedicated type for "no usable key was found".
            if "No authentication methods available" in str(exc):
                raise AuthenticationError(f"No usable SSH key for {self._username}@{self.host}") from exc
            raise ConnectionFailed(f"Connection failed to {self.host}: {exc}") from exc

    def close(self) -> None:
        if self._sftp_client:
            self._sftp_client.close()
        if self._client:
            self._client.close()
        self._sftp_client = self._client = None

    @property
    def _connection(self) -> paramiko.SSHClient:
        assert self._client is not None, "session is not open"
        return self._client

    @property
    def _sftp(self) -> paramiko.SFTPClient:
        if self._sftp_client is None:
            self._sftp_client = self._connection.open_sftp()
        return self._sftp_client

    def execute(self, operation: Execute) -> Outcome:
        self.report("Authenticated, preparing command...")
        if operation.script is None:
            command = operation.command or ""
            if self.target_os != paths.LINUX:
                # Always encoded: the server's default shell may be cmd.exe or
                # PowerShell, and the latter would expand every $variable first.
                log.info("PowerShell command for %s: %s", self.host, command)
                arguments = powershell.encoded_arguments(f"{command}; {powershell.EXIT}")
                command = powershell.check_length(f"powershell.exe -NoProfile -NonInteractive {arguments}")
            return self._run(command)

        name = f"tomoe_{uuid.uuid4().hex[:8]}"
        if self.target_os == paths.LINUX:
            extension = os.path.splitext(operation.script)[1] or ".sh"
            remote_script = f"/tmp/{name}{extension}"
            interpreter = "bash"
        else:
            remote_script = f"C:\\Windows\\Temp\\{name}.ps1"
            interpreter = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File"

        self.report("Uploading script...")
        try:
            self.put_file(operation.script, remote_script)
            return self._run(f'{interpreter} "{remote_script}" {operation.args}')
        finally:
            self._remove_script(remote_script)

    def _remove_script(self, remote_script: str) -> None:
        try:
            self._sftp.remove(remote_script)
        except Exception as exc:
            log.warning("Could not remove %s from %s: %s", remote_script, self.host, exc)

    def _sudo(self, command: str) -> tuple[str, str | None]:
        """Wrap a command in sudo. Returns it with the password to send, if any.

        The password goes over stdin, never on a command line that other users
        could see in the process list. sudo leaves it unread when it needs no
        password, so the command itself gets an empty stdin; otherwise it could
        read, print, or store the password.
        """
        password = self.options.sudo_password
        if password is None:
            password = self.credential.password
        inner = shlex.quote(f"exec </dev/null\n{command}")
        if password is None:
            return f"sudo -n -- bash -c {inner}", None
        return f"sudo -S -p '' -- bash -c {inner}", password

    def _run(self, command: str) -> Outcome:
        log.info("Executing on %s: %s", self.host, command)
        self.report("Executing...")
        password = None
        if self.options.sudo:
            command, password = self._sudo(command)
        stdin, stdout, _ = self._connection.exec_command(command)
        if password is not None:
            # If sudo already exited, its own error is more useful than ours.
            with suppress(OSError):
                stdin.write(password + "\n")
                stdin.flush()
                stdin.channel.shutdown_write()  # so a wrong password fails instead of prompting again
        raw_stdout, raw_stderr = self._drain(stdout.channel)
        exit_code = stdout.channel.recv_exit_status()
        log.info("%s: exit code %s", self.host, exit_code)

        clean = str if self.target_os == paths.LINUX else powershell.readable
        stderr = combine_output(None, raw_stderr, clean)
        if "is not recognized" in stderr or "cannot be loaded" in stderr:
            return Outcome(f"ERROR: {stderr}", exit_code)
        outcome = "Command failed with" if exit_code else "Command executed with"
        output = combine_output(raw_stdout, raw_stderr, clean) or f"{outcome} exit code {exit_code}"
        return Outcome(output, exit_code)

    def _drain(self, channel: paramiko.Channel) -> tuple[bytes, bytes]:
        """Read both streams as they arrive.

        Reading stdout to the end before touching stderr deadlocks once the
        remote command fills the stderr window.
        """
        stdout, stderr = bytearray(), bytearray()
        deadline = time.monotonic() + IDLE_TIMEOUT
        while True:
            finished = channel.eof_received or channel.closed
            received = False
            while channel.recv_ready():
                stdout += channel.recv(65536)
                received = True
            while channel.recv_stderr_ready():
                stderr += channel.recv_stderr(65536)
                received = True
            if received:
                deadline = time.monotonic() + IDLE_TIMEOUT
            elif finished:
                return bytes(stdout), bytes(stderr)
            elif time.monotonic() > deadline:
                raise TimeoutError(f"No output from {self.host} for {IDLE_TIMEOUT} seconds")
            else:
                self.check_cancelled()
                time.sleep(POLL_INTERVAL)

    def put_file(self, local: str, remote: str) -> None:
        log.info("Uploading %s to %s", local, self.describe(remote))
        self._sftp.put(local, remote)

    def get_file(self, remote: str, local: str) -> None:
        log.info("Downloading %s to %s", self.describe(remote), local)
        self._sftp.get(remote, local)

    def make_dirs(self, remote_dirs: list[str]) -> None:
        for remote_dir in remote_dirs:
            self._make_dir(remote_dir)

    def _make_dir(self, remote_dir: str) -> None:
        try:
            self._sftp.stat(remote_dir)
            return
        except OSError:
            pass
        parent = paths.dirname(remote_dir, self.target_os)
        if parent and parent != remote_dir:
            self._make_dir(parent)
        try:
            self._sftp.mkdir(remote_dir)
        except OSError as exc:
            # A concurrent creator or an unreadable parent both end up here.
            # The file copy that follows reports a directory that is truly missing.
            log.info("Could not create %s: %s", self.describe(remote_dir), exc)

    def is_dir(self, remote: str) -> bool:
        try:
            mode = self._sftp.stat(remote).st_mode
        except FileNotFoundError:
            raise FileNotFoundError(f"Remote path not found: {remote}") from None
        return stat.S_ISDIR(mode or 0)

    def list_tree(self, remote: str) -> RemoteTree:
        tree = RemoteTree()
        self._scan(remote, "", tree)
        return tree

    def _scan(self, root: str, relative: str, tree: RemoteTree) -> None:
        self.check_cancelled()
        try:
            entries = self._sftp.listdir_attr(paths.join(root, relative, target_os=self.target_os))
        except OSError as exc:
            if not relative:
                raise
            log.warning("Skipping unreadable directory %s: %s", relative, exc)
            tree.skipped += 1
            return
        for entry in entries:
            child = paths.join(relative, entry.filename, target_os=self.target_os)
            mode = entry.st_mode
            if mode is not None and stat.S_ISLNK(mode):
                try:
                    mode = self._sftp.stat(paths.join(root, child, target_os=self.target_os)).st_mode
                except OSError:
                    mode = stat.S_IFLNK
                if mode is not None and stat.S_ISDIR(mode):
                    mode = stat.S_IFLNK  # following directory links could loop forever
            if mode is None or stat.S_ISREG(mode):
                tree.files.append(child)
            elif stat.S_ISDIR(mode):
                tree.dirs.append(child)
                self._scan(root, child, tree)
            else:
                log.info("Skipping %s: not a regular file", child)
                tree.skipped += 1
