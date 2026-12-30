"""The real CLI against real servers. Skipped unless TOMOE_IT_PROTOCOLS is set.

``TOMOE_IT_PROTOCOLS`` lists what to test, for example ``ssh smb``. For each one:

  TOMOE_IT_<PROTOCOL>_USER      required
  TOMOE_IT_<PROTOCOL>_PASSWORD  omit for SSH key auth
  TOMOE_IT_<PROTOCOL>_OS        ssh only: windows (default) or linux
  TOMOE_IT_SUDO_PASSWORD        ssh only: sudo password of the login user
  TOMOE_IT_SMB_EXEC             set to 0 for Samba, which cannot run commands

A protocol that is listed but not configured fails instead of being skipped.
"""

import json
import os
import socket
import subprocess
import sys
import threading
import uuid
from contextlib import contextmanager, suppress
from types import SimpleNamespace

import pytest
from helpers import snapshot

PROTOCOLS = os.environ.get("TOMOE_IT_PROTOCOLS", "").split()

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not PROTOCOLS, reason="TOMOE_IT_PROTOCOLS is not set"),
]


DEFAULT_PORTS = {"smb": 445, "ssh": 22, "winrm": 5985}


@contextmanager
def forwarded(target_port):
    """Forward a free local port to ``target_port``."""

    def pump(source, sink):
        with suppress(OSError):
            while data := source.recv(65536):
                sink.sendall(data)
        with suppress(OSError):
            sink.shutdown(socket.SHUT_WR)

    def accept(listener):
        with suppress(OSError):
            while True:
                client, _ = listener.accept()
                server = socket.create_connection(("127.0.0.1", target_port))
                for pair in ((client, server), (server, client)):
                    threading.Thread(target=pump, args=pair, daemon=True).start()

    with socket.create_server(("127.0.0.1", 0)) as listener:
        threading.Thread(target=accept, args=(listener,), daemon=True).start()
        yield listener.getsockname()[1]


def tomoe(*args, status=0):
    process = subprocess.run(
        [sys.executable, "-m", "tomoe", *map(str, args)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=45,
        check=False,
    )
    output = process.stdout + process.stderr
    assert process.returncode == status, output
    return output


def succeeds(*args):
    output = tomoe(*args)
    assert "1/1 hosts successful" in output, output
    return output


def fails(*args):
    output = tomoe(*args, status=1)
    assert "0/1 hosts successful" in output, output
    return output


@pytest.fixture(params=PROTOCOLS or ["unconfigured"])
def target(request):
    protocol = request.param
    prefix = f"TOMOE_IT_{protocol.upper()}"
    password = os.environ.get(f"{prefix}_PASSWORD")
    windows = protocol != "ssh" or os.environ.get(f"{prefix}_OS", "windows") == "windows"
    login = [protocol, "127.0.0.1", "-u", os.environ[f"{prefix}_USER"]]
    if not windows:
        login += ["--os", "linux"]
    temp = f"{'C:/Windows/Temp' if windows else '/tmp'}/tomoe_it_{uuid.uuid4().hex[:8]}"
    return SimpleNamespace(
        name=protocol,
        windows=windows,
        login=login,
        password=password,
        auth=login if password is None else [*login, "-p", password],
        temp=temp.replace("/", "\\") if windows else temp,
        executes=protocol != "smb" or os.environ.get("TOMOE_IT_SMB_EXEC") != "0",
    )


@pytest.fixture
def executor(target):
    if not target.executes:
        pytest.skip("this server cannot run commands")
    return target


def test_command(executor):
    echo = "Write-Output" if executor.windows else "echo"
    # Upper-casing remotely proves the output is not just the command line.
    command = f"('ran-'+'ok').ToUpper(); {echo} [x]" if executor.windows else "echo ran-ok | tr a-z A-Z; echo [x]"
    output = succeeds(*executor.auth, "-c", command)
    assert "    RAN-OK\n" in output
    assert "    [x]\n" in output


def test_failing_command(executor):
    native = "cmd /c exit 1" if executor.windows else "exit 1"
    assert "    before\n" in fails(*executor.auth, "-c", f"echo before; {native}")
    if executor.windows:
        fails(*executor.auth, "-c", "Get-Item C:\\does-not-exist")


def test_json(executor):
    process = subprocess.run(
        [sys.executable, "-m", "tomoe", *executor.auth, "-c", "echo hello", "--json"],
        capture_output=True,
        encoding="utf-8",
        timeout=45,
        check=False,
    )
    (host,) = json.loads(process.stdout)["hosts"]
    assert (host["success"], host["exit_code"], host["output"]) == (True, 0, "hello")


def test_double_quotes(executor):
    if not executor.windows:
        pytest.skip("Linux commands are not re-quoted")
    output = succeeds(*executor.auth, "-c", '$x = "a  b"; Write-Output "[$x] & | %PATH%"')
    assert "    [a  b] & | %PATH%\n" in output


def test_script_with_arguments(executor, tmp_path):
    script = tmp_path / ("hello.ps1" if executor.windows else "hello.sh")
    script.write_text('param($a, $b) "$b then $a"' if executor.windows else 'echo "$2 then $1"\n')
    assert "    two then one\n" in succeeds(*executor.auth, "-s", script, "-a=one two")


def test_sudo(target, tmp_path):
    """Needs TOMOE_IT_SUDO_PASSWORD: a login user whose sudo asks for that password."""
    password = os.environ.get("TOMOE_IT_SUDO_PASSWORD")
    if target.name != "ssh" or target.windows or password is None:
        pytest.skip("no sudo password configured")
    sudo = [*target.auth, "--sudo", "--sudo-password"]
    script = tmp_path / "who.sh"
    script.write_text('echo "$(id -un) $1"; cat\n')
    assert "    root ok\n" in succeeds(*sudo, password, "-s", script, "-a=ok")
    output = succeeds(*sudo, password, "-c", "id -un; cat; ps -eo args")
    assert "    root\n" in output
    # This test's own local process has the password in argv; sudo must not.
    assert not [line for line in output.splitlines() if "sudo -S" in line and password in line and "tomoe" not in line]
    assert "incorrect password" in fails(*sudo, "wrong", "-c", "id -un").lower()


def test_directory_round_trip(target, tree, tmp_path):
    assert "Copied 2 file(s) (5121 bytes)" in succeeds(*target.auth, "--upload", tree, target.temp)
    succeeds(*target.auth, "--download", target.temp, tmp_path / "back")
    assert snapshot(tmp_path / "back") == snapshot(tree)


def test_single_file_round_trip(target, tmp_path):
    source, back = tmp_path / "file.txt", tmp_path / "back"
    source.write_text("content")
    back.mkdir()
    remote = target.temp + ".txt"
    succeeds(*target.auth, "--upload", source, remote)
    output = succeeds(*target.auth, "--download", remote, back)
    name = remote.replace("\\", "/").rpartition("/")[2]
    assert (back / name).read_text() == "content", output


def test_custom_port(target, tmp_path):
    """Reach the server through a forwarded port, as with an SSH tunnel."""
    source = tmp_path / "file.txt"
    source.write_text("content")
    with forwarded(DEFAULT_PORTS[target.name]) as port:
        succeeds(*target.auth, "--port", port, "--upload", source, target.temp + ".txt")
        output = fails(*target.auth, "--port", port, "--download", target.temp + "-missing", tmp_path / "x")
        assert "Remote path not found" in output


def test_missing_remote_path_fails(target, tmp_path):
    assert "Remote path not found" in fails(*target.auth, "--download", target.temp + "-missing", tmp_path / "out")


def test_falls_back_to_the_next_password(target, tmp_path):
    if target.password is None:
        pytest.skip("key auth has no passwords to rotate")
    passwords = tmp_path / "passwords"
    passwords.write_text(f"definitely-wrong\n{target.password}\n")
    source = tmp_path / "file.txt"
    source.write_text("content")
    succeeds(*target.login, "-p", passwords, "--upload", source, target.temp + ".txt")
    output = fails(*target.login, "-p", "definitely-wrong", "--upload", source, target.temp + ".txt")
    assert "Invalid credentials." in output


@pytest.fixture
def linux_ssh(target):
    if target.name != "ssh" or target.windows:
        pytest.skip("needs a Linux SSH target")
    return target


def test_large_stderr_does_not_deadlock(linux_ssh):
    """Regression: stdout was read to the end first, so a full stderr window
    blocked the command until the 300-second timeout."""
    command = "head -c 5000000 /dev/zero | tr '\\0' e >&2; echo finished"
    assert "    finished\n" in succeeds(*linux_ssh.auth, "-c", command)


def test_directory_download_skips_what_it_cannot_copy(linux_ssh, tmp_path):
    """Regression: a named pipe made the download wait forever."""
    command = f"mkdir {linux_ssh.temp} && cd {linux_ssh.temp} && echo ok > file && mkfifo pipe && ln -s . loop"
    succeeds(*linux_ssh.auth, "-c", command)
    output = succeeds(*linux_ssh.auth, "--download", linux_ssh.temp, tmp_path / "out")
    assert "Skipped 2 item(s)" in output
    assert list(snapshot(tmp_path / "out")) == ["file"]


def test_failed_script_is_removed(linux_ssh, tmp_path):
    marker = uuid.uuid4().hex
    script = tmp_path / f"fail.{marker}"
    script.write_text("exit 3\n")
    assert "Failed, exit code 3" in fails(*linux_ssh.auth, "-s", script)
    assert marker not in succeeds(*linux_ssh.auth, "-c", "ls /tmp")
