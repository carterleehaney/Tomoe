"""Layer 3 -- real SSH loopback. Runs on both Ubuntu and Windows CI legs.

Exercises a genuine paramiko connection against a local sshd: command exec,
script upload+run, and file upload/download end to end.
"""
import pytest

from conftest import run_tomoe, unique_marker

pytestmark = pytest.mark.integration


def _creds(t):
    args = ["ssh", t["host"], "-u", t["user"], "--os", t["os"]]
    if t["password"] is not None:
        args += ["-p", t["password"]]
    return args


def test_command_execution(ssh_target):
    marker = unique_marker()
    cmd = f"echo {marker}" if ssh_target["os"] == "linux" else f"Write-Output {marker}"
    proc = run_tomoe(*_creds(ssh_target), "-c", cmd)
    assert marker in proc.stdout, proc.stderr
    assert "successful" in proc.stdout.lower()


def test_key_based_auth(ssh_target):
    if ssh_target["password"] is not None:
        pytest.skip("password configured; key-auth path not under test")
    # No -p at all -> Tomoe falls back to agent/~/.ssh keys.
    marker = unique_marker()
    cmd = f"echo {marker}" if ssh_target["os"] == "linux" else f"Write-Output {marker}"
    proc = run_tomoe("ssh", ssh_target["host"], "-u", ssh_target["user"],
                     "--os", ssh_target["os"], "-c", cmd)
    assert marker in proc.stdout, proc.stderr


def test_script_execution(ssh_target, tmp_path):
    marker = unique_marker()
    if ssh_target["os"] == "linux":
        script = tmp_path / "hello.sh"
        script.write_text(f"#!/bin/sh\necho {marker}\n")
    else:
        script = tmp_path / "hello.ps1"
        script.write_text(f"Write-Output {marker}\n")
    proc = run_tomoe(*_creds(ssh_target), "-s", str(script))
    assert marker in proc.stdout, proc.stderr


def test_upload_then_readback(ssh_target, tmp_path):
    if ssh_target["os"] != "linux":
        pytest.skip("read-back assertion uses a POSIX shell")
    marker = unique_marker()
    local = tmp_path / "payload.txt"
    local.write_text(marker)
    remote = f"/tmp/{marker}.txt"

    up = run_tomoe(*_creds(ssh_target), "--upload", str(local), remote)
    assert "successful" in up.stdout.lower(), up.stderr

    back = run_tomoe(*_creds(ssh_target), "-c", f"cat {remote}")
    assert marker in back.stdout, back.stderr


def test_download(ssh_target, tmp_path):
    if ssh_target["os"] != "linux":
        pytest.skip("uses a POSIX shell to seed the remote file")
    marker = unique_marker()
    remote = f"/tmp/{marker}.txt"
    seed = run_tomoe(*_creds(ssh_target), "-c", f"printf '{marker}' > {remote}")
    assert "successful" in seed.stdout.lower(), seed.stderr

    local = tmp_path / "pulled.txt"
    dl = run_tomoe(*_creds(ssh_target), "--download", remote, str(local))
    assert "successful" in dl.stdout.lower(), dl.stderr
    assert local.read_text() == marker
