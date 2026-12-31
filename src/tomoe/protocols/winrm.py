"""WinRM protocol: PowerShell Remoting over HTTP(S) with NTLM, built on pypsrp."""

from __future__ import annotations

import logging
from typing import Any

import requests
from pypsrp.client import Client
from pypsrp.exceptions import AuthenticationError as PSRPAuthenticationError
from pypsrp.exceptions import WinRMTransportError, WSManFaultError
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.wsman import WSMan
from spnego.exceptions import SpnegoError

from tomoe.errors import AuthenticationError, ConnectionFailed
from tomoe.models import Execute, Options, Outcome
from tomoe.protocols.base import RemoteTree, Session
from tomoe.targets import read_text

log = logging.getLogger(__name__)

HTTP_UNAUTHORIZED = 401
ERROR_ACCESS_DENIED = 5


def _rejects_credential(exc: Exception) -> bool:
    if isinstance(exc, WinRMTransportError):
        return exc.code == HTTP_UNAUTHORIZED
    if isinstance(exc, WSManFaultError):
        # The account is valid but may not use WinRM.
        return exc.code == ERROR_ACCESS_DENIED or "AccessDenied" in str(exc.code)
    return isinstance(exc, (PSRPAuthenticationError, SpnegoError))


def quote(value: str) -> str:
    """Quote a value as a PowerShell single-quoted string."""
    return "'" + value.replace("'", "''") + "'"


def stream_lines(ps: PowerShell) -> list[str]:
    """Text of the non-output streams, labelled the way PowerShell shows them."""
    return [
        *(str(record.message_data) for record in ps.streams.information or []),
        *(f"WARNING: {record}" for record in ps.streams.warning or []),
        *(f"ERROR: {record}" for record in ps.streams.error or []),
    ]


class WinRMSession(Session):
    name = "winrm"
    default_port = 5985
    default_ssl_port = 5986

    _wsman: WSMan | None = None
    _pool: RunspacePool | None = None

    @classmethod
    def resolve_port(cls, options: Options) -> int:
        return options.port or (cls.default_ssl_port if options.ssl else cls.default_port)

    def _transport(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "username": self.credential.qualified,
            "password": self.credential.password,
            "ssl": self.options.ssl,
            "cert_validation": self.options.verify,
            "auth": "ntlm",
            "encryption": "auto",
            "connection_timeout": 30,
            "read_timeout": 30,
        }

    def open(self) -> None:
        user = self.credential.qualified
        log.info("Connecting to %s as %s", self.host, user)
        self._wsman = WSMan(self.host, **self._transport())
        pool = RunspacePool(self._wsman)
        try:
            pool.open()
        except requests.exceptions.SSLError as exc:
            if "CERTIFICATE_VERIFY_FAILED" not in str(exc):
                raise ConnectionFailed(f"TLS failed on {self.host}:{self.port}: {exc}") from exc
            raise ConnectionFailed(
                f"The certificate of {self.host} is not trusted; use --ca-cert FILE, or --insecure to skip the check"
            ) from exc
        except requests.RequestException as exc:
            raise ConnectionFailed(f"Connection failed to {self.host}: {exc}") from exc
        except Exception as exc:
            if _rejects_credential(exc):
                raise AuthenticationError(f"Authentication failed for {user}@{self.host}: {exc}") from exc
            raise
        self._pool = pool

    def close(self) -> None:
        for resource in (self._pool, self._wsman):
            try:
                if resource:
                    resource.close()
            except Exception as exc:
                log.info("Closing the WinRM session on %s failed: %s", self.host, exc)
        self._pool = self._wsman = None

    def pipeline(self, script: str) -> PowerShell:
        """A new pipeline in this session's runspace, which keeps its state."""
        assert self._pool is not None, "session is not open"
        ps = PowerShell(self._pool)
        ps.add_script(script)
        return ps

    def _query(self, script: str) -> list[str]:
        """Run an internal script. Any error it reports is a failure."""
        ps = self.pipeline(script)
        ps.invoke()
        # pypsrp sets had_errors only when the pipeline stops, not for errors
        # such as one unreadable directory in a listing.
        if ps.had_errors or ps.streams.error:
            raise RuntimeError("; ".join(str(error) for error in ps.streams.error) or "Unknown PowerShell error")
        return [str(item) for item in ps.output if item is not None]

    def execute(self, operation: Execute) -> Outcome:
        self.report("Authenticated, preparing command...")
        if operation.script is None:
            script = operation.command or ""
        else:
            script = read_text(operation.script)
            if operation.args:
                script = f"& {{{script}\n}} {operation.args}"
        log.info("Executing on %s via WinRM", self.host)
        self.report("Executing...")
        ps = self.pipeline(script)
        ps.invoke()
        output = "\n".join([*(str(item) for item in ps.output), *stream_lines(ps)])
        return Outcome(output, self._exit_code(ps))

    def _exit_code(self, ps: PowerShell) -> int:
        """PowerShell Remoting has no exit code, so derive one.

        A native program's code wins. Otherwise any error record means failure,
        except those that merely wrap a native program's stderr.
        """
        native = self._query("[int]$global:LASTEXITCODE")  # null until a program ran
        if code := int(native[0]):
            return code
        failed = any("NativeCommandError" not in str(getattr(error, "fq_error", "")) for error in ps.streams.error)
        return 1 if ps.had_errors or failed else 0

    # pypsrp's Client does not reliably survive several copies on one
    # connection, so every file gets a fresh one.

    def put_file(self, local: str, remote: str) -> None:
        log.info("Uploading %s to %s", local, self.describe(remote))
        with Client(self.host, **self._transport()) as client:
            client.copy(local, remote)

    def get_file(self, remote: str, local: str) -> None:
        log.info("Downloading %s to %s", self.describe(remote), local)
        with Client(self.host, **self._transport()) as client:
            client.fetch(remote, local)

    def make_dirs(self, remote_dirs: list[str]) -> None:
        # Bare drives always exist, and New-Item rejects them.
        wanted = [quote(path) for path in remote_dirs if not path.rstrip("\\").endswith(":")]
        if wanted:
            self._query(f"New-Item -ItemType Directory -Force -Path {', '.join(wanted)} | Out-Null")

    def is_dir(self, remote: str) -> bool:
        path = quote(remote)
        kind = self._query(
            f"if (Test-Path -LiteralPath {path} -PathType Container) {{ 'dir' }} "
            f"elseif (Test-Path -LiteralPath {path}) {{ 'file' }} else {{ 'missing' }}"
        )
        if kind == ["missing"]:
            raise FileNotFoundError(f"Remote path not found: {remote}")
        return kind == ["dir"]

    def list_tree(self, remote: str) -> RemoteTree:
        lines = self._query(
            f"$root = (Get-Item -LiteralPath {quote(remote)} -Force).FullName.TrimEnd('\\'); "
            f"Get-ChildItem -LiteralPath {quote(remote)} -Recurse -Force | ForEach-Object {{ "
            "$kind = if ($_.PSIsContainer) { 'd' } else { 'f' }; "
            "$kind + $_.FullName.Substring($root.Length + 1) }"
        )
        return RemoteTree(
            dirs=[line[1:] for line in lines if line.startswith("d")],
            files=[line[1:] for line in lines if line.startswith("f")],
        )
