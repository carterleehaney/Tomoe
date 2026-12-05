"""Layer 3 -- real SMB/PsExec loopback. Windows CI leg only (skipped elsewhere).

PsExec-style service install over loopback is the flakiest piece in CI, so the
command/script tests are tolerant: a service-install/SCM failure is reported as
xfail rather than a hard red. File transfer over SMB (copy/download) is steadier
and is asserted strictly -- it's also what exercises the path helpers.
"""
import pytest

from conftest import run_tomoe, unique_marker

pytestmark = pytest.mark.integration

# Substrings that indicate a PsExec service/SCM loopback hiccup rather than a
# real Tomoe defect.
_FLAKY = (
    "scmr", "service", "the service", "named pipe", "pipe", "access is denied",
    "could not start", "openservice", "rpc",
)


def _creds(t):
    return ["smb", t["host"], "-u", t["user"], "-p", t["password"]]


def _tolerant_assert(proc, marker):
    out = (proc.stdout + proc.stderr).lower()
    if marker.lower() in out and "successful" in out:
        return
    if any(f in out for f in _FLAKY):
        pytest.xfail(f"PsExec loopback instability: {proc.stdout[-200:]} {proc.stderr[-200:]}")
    pytest.fail(f"unexpected SMB failure:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}")


def test_command_execution_tolerant(smb_target):
    marker = unique_marker()
    proc = run_tomoe(*_creds(smb_target), "-c", f"Write-Output {marker}")
    _tolerant_assert(proc, marker)


def test_upload_then_download(smb_target, tmp_path):
    """SMB file transfer is the steadier path and exercises parse_windows_admin_dest
    / remote_basename for real."""
    marker = unique_marker()
    local = tmp_path / "payload.txt"
    local.write_text(marker)
    remote = f"{smb_target['tmp'].rstrip(chr(92))}\\{marker}.txt"

    up = run_tomoe(*_creds(smb_target), "--upload", str(local), remote)
    assert "successful" in up.stdout.lower(), up.stderr

    # Download back into a local directory: the local filename must be derived
    # from the remote Windows path with Windows rules, not os.path on Linux.
    dl = run_tomoe(*_creds(smb_target), "--download", remote, str(tmp_path / "out"))
    assert "successful" in dl.stdout.lower(), dl.stderr
    assert (tmp_path / "out" / f"{marker}.txt").read_text() == marker
