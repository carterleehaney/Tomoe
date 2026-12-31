"""SSH command construction. Everything else runs against a real sshd in the
integration tests."""

import subprocess
import sys

import pytest

from tomoe.models import Credential, Options
from tomoe.protocols.ssh import SSHSession


def sudo(command, password="login-pw", **options):
    session = SSHSession("h", Credential("u", password), Options(target_os="linux", sudo=True, **options))
    return session._sudo(command)


@pytest.mark.parametrize(
    ("login", "sudo_password", "sent"),
    [("login-pw", None, "login-pw"), ("login-pw", "other", "other"), (None, "other", "other"), (None, None, None)],
)
def test_password_goes_to_stdin_only(login, sudo_password, sent):
    command, password = sudo("id", login, sudo_password=sudo_password)
    assert password == sent
    assert "login-pw" not in command
    assert "other" not in command
    assert command.startswith("sudo -n " if sent is None else "sudo -S ")


@pytest.mark.skipif(sys.platform == "win32", reason="runs the remote Linux command locally, which needs bash")
def test_command_survives_quoting_and_cannot_read_the_password():
    """Runs the wrapped command for real, minus sudo itself."""
    command, password = sudo('echo "it\'s $((1+1))" | tr a-z A-Z; cat; echo end')
    wrapped = command.replace("sudo -S -p '' -- ", "")
    process = subprocess.run(["bash", "-c", wrapped], input=password, capture_output=True, text=True, check=True)
    assert process.stdout == "IT'S 2\nend\n"


def test_passwords_are_not_shown_in_logs():
    assert "secret" not in repr(Options(sudo_password="secret"))
