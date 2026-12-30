"""SMB execution against a fake PsExec client. File copies are covered by the
shared transfer tests and, over a real server, by the integration tests."""

import base64
import threading
from types import SimpleNamespace

import pytest
from pypsexec.exceptions import SCMRException
from smbprotocol.exceptions import SMB2ErrorResponse, SMBAuthenticationError, SMBOSError, SMBResponseException
from smbprotocol.header import SMB2HeaderResponse

from tomoe import powershell
from tomoe.errors import AuthenticationError, Cancelled, ConnectionFailed
from tomoe.models import Credential, Execute, Options, Outcome
from tomoe.protocols import smb


def smb_response(status):
    """The exception smbprotocol raises for a response with this NTSTATUS."""
    header = SMB2HeaderResponse()
    header["status"] = status
    header["data"] = SMB2ErrorResponse()
    return SMBResponseException(header)


class FakeClient:
    """Records calls. ``outputs`` are returned by successive commands."""

    def __init__(self, server, **kwargs):
        self.server, self.kwargs, self.calls = server, kwargs, []
        type(self).last = self

    last: "FakeClient"
    outputs = [(b"ok", b"", 0)]
    errors: dict[str, Exception] = {}

    def _call(self, name):
        self.calls.append(name)
        if name in self.errors:
            raise self.errors[name]

    def connect(self):
        self._call("connect")

    def create_service(self):
        self._call("create_service")

    def remove_service(self):
        self._call("remove_service")

    def disconnect(self):
        self._call("disconnect")

    def run_executable(self, executable, arguments):
        self._call(arguments)
        return self.outputs[len(self.commands) - 1]

    @property
    def commands(self):
        return [call for call in self.calls if call.startswith("/c")]


@pytest.fixture
def client(monkeypatch):
    fake = type("Client", (FakeClient,), {"errors": {}})
    monkeypatch.setattr(smb, "Client", fake)
    return fake


@pytest.fixture
def share(monkeypatch):
    """Record smbclient calls made for scripts."""
    calls = SimpleNamespace(uploaded=[], removed=[], closed=0, refuse_admin=False)

    def copy(self, local, unc):
        if calls.refuse_admin and "ADMIN$" in unc:
            raise PermissionError("no ADMIN$")
        calls.uploaded.append(unc)

    def delete_session(*args, **kwargs):
        calls.closed += 1

    monkeypatch.setattr(smb.SMBSession, "_copy_to_share", copy)
    monkeypatch.setattr(smb.smbclient, "register_session", lambda *args, **kwargs: None)
    monkeypatch.setattr(smb.smbclient, "remove", lambda unc, **kwargs: calls.removed.append(unc))
    monkeypatch.setattr(smb.smbclient, "delete_session", delete_session)
    return calls


def execute(operation, cancelled=None, **options):
    credential = Credential("admin", "pw", "CORP")
    with smb.SMBSession("h", credential, Options(**options), cancelled=cancelled) as session:
        return session.execute(operation)


def test_nonzero_exit_runs_the_command_once(client):
    """Regression: any failing PowerShell command was silently run twice."""
    client.outputs = [(b"partial\r\nwork", b"oops", 3)] * 2
    assert execute(Execute(command="native.exe")) == Outcome("partial\nwork\noops", 3)
    assert len(client.last.commands) == 1


@pytest.mark.parametrize(
    "output", [b"The term 'x' is not recognized", b"dir: The system cannot find the path specified."]
)
def test_output_that_resembles_a_missing_shell_is_not_retried(client, output):
    client.outputs = [(output, b"", 1)] * 2
    execute(Execute(command="x"))
    assert len(client.last.commands) == 1


def test_retries_when_powershell_itself_was_missing(client):
    client.outputs = [(b"The system cannot find the path specified.\r\n", b"", 1), (b"ok", b"", 0)]
    assert execute(Execute(command="x")) == Outcome("ok", 0)
    first, second = client.last.commands
    assert first == second.replace("powershell.exe", smb.POWERSHELL)


def test_command_lines(client):
    execute(Execute(command="dir C:\\"), shell="cmd")
    assert client.last.commands == ["/c dir C:\\"]
    execute(Execute(command="Get-Date"))
    assert f'-Command "Get-Date; {powershell.EXIT}" < NUL 2>&1' in client.last.commands[0]


def test_script_arguments_keep_their_quotes(client, share):
    execute(Execute(script="s.ps1", args='-Command "whoami /all"'))
    encoded = client.last.commands[0].split("-EncodedCommand ")[1].split()[0]
    assert '-Command "whoami /all";' in base64.b64decode(encoded).decode("utf-16-le")


def test_connection_settings(client):
    execute(Execute(command="x"), encrypt=False)
    assert client.last.kwargs == {"username": "CORP\\admin", "password": "pw", "port": 445, "encrypt": False}


def test_empty_output_reports_the_exit_code(client):
    client.outputs = [(b"", b"", 7)]
    assert execute(Execute(command="x")) == Outcome("Command executed with return code: 7", 7)


@pytest.mark.parametrize("refuse_admin", [False, True])
def test_script_is_uploaded_uniquely_and_cleaned_up(client, share, refuse_admin):
    """Regression: the SMB session stayed open, and uploading under the
    script's own name could overwrite and delete a file on the host."""
    share.refuse_admin = refuse_admin
    execute(Execute(script="dir/setup.PS1", args="-Name x"))
    (uploaded,) = share.uploaded
    assert uploaded.startswith("\\\\h\\C$\\Windows\\Temp\\tomoe_" if refuse_admin else "\\\\h\\ADMIN$\\tomoe_")
    assert share.removed == [uploaded]
    assert share.closed == 1
    run_path = uploaded.replace("\\\\h\\C$", "C:")
    assert f"& '{run_path}' -Name x;" in client.last.commands[0]


@pytest.mark.parametrize(("shell", "script"), [("cmd", "x.ps1"), ("powershell", "x.bat")])
def test_wrong_script_type_is_rejected_before_connecting(client, shell, script):
    with pytest.raises(ValueError, match="requires a"):
        execute(Execute(script=script), shell=shell)
    assert not hasattr(client, "last")


def test_cleanup_runs_even_when_execution_and_cleanup_fail(client):
    client.errors = {"create_service": RuntimeError("boom"), "remove_service": RuntimeError("also boom")}
    with pytest.raises(RuntimeError, match=r"^boom"):
        execute(Execute(command="x"))
    assert client.last.calls[-2:] == ["remove_service", "disconnect"]


def test_cancelling_a_running_command_removes_the_service(client):
    cancelled, release = threading.Event(), threading.Event()

    def hang(self, executable, arguments):
        cancelled.set()
        release.wait(10)

    client.run_executable = hang
    with pytest.raises(Cancelled):
        execute(Execute(command="x"), cancelled=cancelled)
    release.set()
    assert client.last.calls[-2:] == ["remove_service", "disconnect"]


@pytest.mark.parametrize(
    ("step", "error"),
    [
        ("connect", SMBAuthenticationError("kerberos")),
        ("connect", smb_response(0xC000006D)),  # logon failure
        ("connect", smb_response(0xC0000072)),  # account disabled
        ("connect", SCMRException("OpenSCManagerW", 5, "ERROR_ACCESS_DENIED")),
        ("create_service", smb_response(0xC0000022)),  # not an administrator
        ("create_service", SMBOSError(0xC0000022, "\\\\h\\ADMIN$")),
    ],
)
def test_refused_credentials(client, step, error):
    client.errors = {step: error}
    with pytest.raises(AuthenticationError, match=r"CORP\\admin@h"):
        execute(Execute(command="x"))


@pytest.mark.parametrize(
    "error",
    [
        ValueError("Failed to connect to 'authentication-server:445'"),
        smb_response(0xC0000234),  # locked out: trying more passwords only makes it worse
        SCMRException("OpenSCManagerW", 1722, "RPC server unavailable"),
    ],
)
def test_connection_problems_are_not_credential_problems(client, error):
    client.errors = {"connect": error}
    with pytest.raises(ConnectionFailed):
        execute(Execute(command="x"))
