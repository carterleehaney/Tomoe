"""WinRM session and interactive shell against a fake PowerShell runspace."""

import io
import re
from types import SimpleNamespace

import pytest
import requests
from pypsrp.exceptions import AuthenticationError as PSRPAuthenticationError
from pypsrp.exceptions import WinRMTransportError, WSManFaultError
from rich.console import Console

from tomoe import shell
from tomoe.errors import AuthenticationError, ConnectionFailed
from tomoe.models import Credential, Execute, Options, Outcome
from tomoe.protocols import winrm


class Host:
    """What the fake server knows. ``replies`` maps a regex to script output."""

    def __init__(self):
        self.scripts, self.replies, self.streams, self.open_error, self.usernames = [], {}, {}, None, []
        self.streams_for = {}  # like streams, but only for scripts matching a regex


@pytest.fixture
def host(monkeypatch):
    host = Host()

    class Pool:
        def __init__(self, wsman):
            pass

        def open(self):
            if host.open_error:
                raise host.open_error

        def close(self):
            pass

    class PowerShell:
        def __init__(self, pool):
            self.output, self.had_errors = [], False
            self.streams = SimpleNamespace(information=[], warning=[], error=[])

        def add_script(self, script):
            self.script = script

        def invoke(self):
            host.scripts.append(self.script)
            self.output = [0] if "LASTEXITCODE" in self.script else []
            for pattern, reply in host.replies.items():
                if re.search(pattern, self.script):
                    if isinstance(reply, BaseException):
                        raise reply
                    self.output = reply
            vars(self.streams).update(host.streams)
            for pattern, streams in host.streams_for.items():
                if re.search(pattern, self.script):
                    vars(self.streams).update(streams)

    def wsman(server, **kwargs):
        host.usernames.append(kwargs["username"])
        return SimpleNamespace(close=lambda: None)

    monkeypatch.setattr(winrm, "RunspacePool", Pool)
    monkeypatch.setattr(winrm, "PowerShell", PowerShell)
    monkeypatch.setattr(winrm, "WSMan", wsman)
    monkeypatch.setattr(shell, "check_port", lambda host, port: None)
    return host


def session(username="admin", domain=""):
    return winrm.WinRMSession("h", Credential(username, "pw", domain))


def test_all_streams_are_returned_in_order(host):
    host.replies = {"^whoami$": ["corp\\admin"]}
    host.streams_for = {
        "whoami": {"information": [SimpleNamespace(message_data="info")], "warning": ["careful"], "error": ["bad"]}
    }
    with session() as open_session:
        output = open_session.execute(Execute(command="whoami"))
    assert output == Outcome("corp\\admin\ninfo\nWARNING: careful\nERROR: bad", 1)


@pytest.mark.parametrize(
    ("native", "errors", "code"),
    [
        ([3], [], 3),
        ([0], ["cmdlet failed"], 1),
        ([0], [SimpleNamespace(fq_error="NativeCommandError")], 0),  # a program that logs to stderr
    ],
)
def test_exit_code(host, native, errors, code):
    host.replies = {"LASTEXITCODE": native}
    host.streams_for = {"^run$": {"error": errors}}
    with session() as open_session:
        assert open_session.execute(Execute(command="run")).exit_code == code


def test_script_arguments_survive_a_trailing_comment(host, tmp_path):
    script = tmp_path / "s.ps1"
    script.write_text("param($a) $a # done", encoding="utf-8-sig")
    with session() as open_session:
        open_session.execute(Execute(script=str(script), args="-a 1"))
    assert host.scripts[0] == "& {param($a) $a # done\n} -a 1"


def test_domain_in_the_username_wins(host):
    """Regression: '-d CORP -u LAB\\bob' logged in as 'CORP\\LAB\\bob'."""
    for username in ("bob", "LAB\\bob"):
        with session(username, "CORP"):
            pass
    assert host.usernames == ["CORP\\bob", "LAB\\bob"]


@pytest.mark.parametrize(
    "error",
    [
        PSRPAuthenticationError("Failed to authenticate"),
        WinRMTransportError("http", 401, ""),
        WSManFaultError(5, None, "Access is denied.", None, None, None),
    ],
)
def test_refused_credentials(host, error):
    host.open_error = error
    with pytest.raises(AuthenticationError, match="admin@h"), session():
        pass


def test_other_open_failures_are_final(host):
    host.open_error = requests.ConnectionError("proxy authentication rejected")
    with pytest.raises(ConnectionFailed), session():
        pass
    host.open_error = WinRMTransportError("http", 500, "401")
    with pytest.raises(WinRMTransportError), session():
        pass


def test_remote_paths_are_quoted(host):
    host.replies = {"Test-Path": ["file"]}
    with session() as open_session:
        assert open_session.is_dir("C:\\it's here") is False
        open_session.make_dirs(["C:\\", "C:\\it's"])
    assert "-LiteralPath 'C:\\it''s here'" in host.scripts[0]
    assert "-Path 'C:\\it''s' |" in host.scripts[1]


def test_failed_listing_is_an_error_not_an_empty_directory(host):
    host.streams = {"error": ["Access to the path is denied"]}
    with session() as open_session, pytest.raises(RuntimeError, match="Access to the path"):
        open_session.list_tree("C:\\x")


@pytest.fixture
def repl(host, monkeypatch, capsys):
    """Feed lines to the interactive shell; return (exit code, printed text)."""

    def run(*lines):
        host.replies.setdefault("Get-Location", ["C:\\Users\\me"])
        typed = iter(lines)

        def read(prompt):
            item = next(typed, None)
            if item is None:
                raise EOFError
            if isinstance(item, BaseException):
                raise item
            return item

        monkeypatch.setattr("builtins.input", read)
        code = shell.run_interactive_shell("h", [Credential("admin", "pw")], Options(), Console(file=io.StringIO()))
        return code, capsys.readouterr().out

    return run


def test_shell_runs_commands_until_exit(host, repl):
    host.replies = {"Get-Date # now": ["today"], "broken": RuntimeError("pipeline failed")}
    code, output = repl("", KeyboardInterrupt(), "broken", "Get-Date # now", "exit", "never")
    assert code == 0
    assert "ERROR: pipeline failed" in output
    assert "today" in output
    assert ". { Get-Date # now\n} | Out-String -Stream" in host.scripts
    assert not any("never" in script for script in host.scripts)


def test_shell_transfers_resolve_both_directories(repl, tmp_path, monkeypatch):
    """Regression: quoted paths, the documented way to use spaces, kept the quotes."""
    monkeypatch.chdir(tmp_path)
    copied = []

    def record(self, *paths):
        copied.append(paths)
        return ""

    monkeypatch.setattr(winrm.WinRMSession, "upload", record)
    monkeypatch.setattr(winrm.WinRMSession, "download", record)
    _, output = repl('upload "my file.txt"', "download logs/app.log", 'download "D:\\a b\\c.txt"', "upload")
    assert copied == [
        ("my file.txt", "C:\\Users\\me\\my file.txt"),
        ("C:\\Users\\me\\logs\\app.log", str(tmp_path / "app.log")),
        ("D:\\a b\\c.txt", str(tmp_path / "c.txt")),
    ]
    assert "Usage: upload <local>" in output


@pytest.mark.parametrize(
    ("error", "code"),
    [(PSRPAuthenticationError("no"), 2), (requests.ConnectionError("down"), 1), (KeyboardInterrupt(), 130)],
)
def test_shell_exit_codes(host, repl, error, code):
    host.open_error = error
    assert repl("exit")[0] == code
