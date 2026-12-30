"""Interactive PowerShell session over WinRM."""

from __future__ import annotations

import logging
import ntpath
import os
import shlex

from rich.console import Console
from rich.markup import escape

from tomoe.errors import AuthenticationError
from tomoe.models import Credential, Options
from tomoe.protocols.winrm import WinRMSession, stream_lines
from tomoe.runner import check_port

try:
    import readline  # noqa: F401  (gives input() line editing and history)
except ImportError:
    pass  # not available on Windows

log = logging.getLogger(__name__)


def run_interactive_shell(host: str, credentials: list[Credential], options: Options, console: Console) -> int:
    """Open a shell with the first accepted credential and return an exit code.

    0 is a clean exit, 1 an error, 2 no accepted credential, 130 Ctrl-C.
    """
    try:
        check_port(host, WinRMSession.resolve_port(options))
        for credential in credentials:
            console.print(f"[dim]Authenticating as {escape(credential.username)}@{escape(host)}...[/dim]")
            try:
                with WinRMSession(host, credential, options) as session:
                    Shell(session).run()
                return 0
            except AuthenticationError:
                console.print(f"[yellow]Auth failed for {escape(credential.username)}, trying next...[/yellow]")
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        return 130
    except Exception as exc:
        console.print(f"[red]Error: {escape(str(exc))}[/red]")
        return 1
    console.print("[red]All credentials failed.[/red]")
    return 2


class Shell:
    """Read-eval-print loop. Remote state persists because the runspace does."""

    def __init__(self, session: WinRMSession) -> None:
        self.session = session
        self.local_dir = os.getcwd()

    def run(self) -> None:
        while True:
            remote_dir = self._remote_dir()
            try:
                line = input(f"PS {remote_dir}> " if remote_dir else "PS> ").strip()
            except EOFError:
                print()
                return
            except KeyboardInterrupt:
                print()
                continue
            if not line:
                continue
            if line.lower() in ("exit", "quit"):
                return
            command = line.split(None, 1)[0].lower()
            try:
                if command in ("upload", "download"):
                    print(self._transfer(command, line, remote_dir))
                else:
                    self._invoke(line)
            except KeyboardInterrupt:
                print("^C")
            except Exception as exc:
                print(f"ERROR: {exc}")

    def _remote_dir(self) -> str | None:
        try:
            ps = self.session.pipeline("(Get-Location).Path")
            ps.invoke()
            return next((text for item in ps.output if (text := str(item).strip())), None)
        except Exception as exc:
            log.info("Could not read the remote directory: %s", exc)
            return None

    def _invoke(self, line: str) -> None:
        # Out-String renders objects the way a console would. Dot-sourcing keeps
        # variables in the session, and the newline protects the closing brace
        # from a trailing comment.
        ps = self.session.pipeline(f". {{ {line}\n}} | Out-String -Stream")
        try:
            ps.invoke()
        except KeyboardInterrupt:
            try:
                ps.stop()
            except Exception as exc:
                log.info("Could not stop the remote pipeline: %s", exc)
            raise
        for text in [*(str(item) for item in ps.output if item is not None), *stream_lines(ps)]:
            print(text)

    def _transfer(self, command: str, line: str, remote_dir: str | None) -> str:
        """``upload <local>`` and ``download <remote>``, relative to the two cwds."""
        # posix=False keeps backslashes but also keeps the quotes around a path.
        args = [arg.strip("\"'") for arg in shlex.split(line, posix=False)[1:]]
        if len(args) != 1:
            return f"Usage: {command} <{'local' if command == 'upload' else 'remote'}>"
        path = args[0]
        if command == "upload":
            if not remote_dir:
                raise RuntimeError("remote directory unknown; cannot resolve the upload destination")
            name = os.path.basename(os.path.abspath(path))
            return self.session.upload(path, ntpath.join(remote_dir, name))

        path = path.replace("/", "\\")
        if not ntpath.splitdrive(path)[0]:
            if not remote_dir:
                raise RuntimeError("remote directory unknown; pass an absolute path")
            path = ntpath.join(remote_dir, path)
        name = ntpath.basename(path.rstrip("\\")) or "downloaded_file"
        return self.session.download(path, os.path.join(self.local_dir, name))
