"""Layer 3 -- real WinRM loopback. Windows CI leg only (skipped elsewhere)."""
import pytest

from conftest import run_tomoe, unique_marker

pytestmark = pytest.mark.integration


def _creds(t):
    return ["winrm", t["host"], "-u", t["user"], "-p", t["password"]]


def test_command_execution(winrm_target):
    marker = unique_marker()
    proc = run_tomoe(*_creds(winrm_target), "-c", f"Write-Output {marker}")
    assert marker in proc.stdout, proc.stderr
    assert "successful" in proc.stdout.lower()


def test_script_execution(winrm_target, tmp_path):
    marker = unique_marker()
    script = tmp_path / "hello.ps1"
    script.write_text(f"Write-Output {marker}\n")
    proc = run_tomoe(*_creds(winrm_target), "-s", str(script))
    assert marker in proc.stdout, proc.stderr


def test_upload_then_readback(winrm_target, tmp_path):
    marker = unique_marker()
    local = tmp_path / "payload.txt"
    local.write_text(marker)
    remote = f"C:\\Windows\\Temp\\{marker}.txt"

    up = run_tomoe(*_creds(winrm_target), "--upload", str(local), remote)
    assert "successful" in up.stdout.lower(), up.stderr

    back = run_tomoe(*_creds(winrm_target), "-c", f"Get-Content -LiteralPath '{remote}'")
    assert marker in back.stdout, back.stderr


def test_download_into_directory(winrm_target, tmp_path):
    """Regression guard for the os.path.basename-on-a-remote-Windows-path bug:
    downloading into a local directory must land as <marker>.txt, not a file
    literally named 'C:\\Windows\\Temp\\<marker>.txt'."""
    marker = unique_marker()
    remote = f"C:\\Windows\\Temp\\{marker}.txt"
    seed = run_tomoe(*_creds(winrm_target), "-c",
                     f"Set-Content -LiteralPath '{remote}' -Value '{marker}'")
    assert "successful" in seed.stdout.lower(), seed.stderr

    dl = run_tomoe(*_creds(winrm_target), "--download", remote, str(tmp_path))
    assert "successful" in dl.stdout.lower(), dl.stderr
    assert (tmp_path / f"{marker}.txt").exists()
