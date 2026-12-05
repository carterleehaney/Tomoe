"""Layer 1 -- argument parsing and main() validation. Runner-OS independent."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

import tomoe

REPO_ROOT = Path(__file__).resolve().parents[1]


def parse(argv):
    return tomoe.build_parser().parse_args(argv)


class TestParserProtocolDispatch:
    def test_protocol_required(self):
        with pytest.raises(SystemExit):
            tomoe.build_parser().parse_args([])

    def test_unknown_protocol_rejected(self):
        with pytest.raises(SystemExit):
            parse(["telnet", "host", "-u", "a", "-p", "b", "-c", "whoami"])

    @pytest.mark.parametrize("proto", ["smb", "winrm", "ssh"])
    def test_basic_command_parse(self, proto):
        args = parse([proto, "10.0.0.1", "-u", "admin", "-p", "pw", "-c", "whoami"])
        assert args.protocol == proto
        assert args.target == "10.0.0.1"
        assert args.command == "whoami"


class TestPasswordRequirement:
    @pytest.mark.parametrize("proto", ["smb", "winrm"])
    def test_password_required_for_smb_and_winrm(self, proto):
        with pytest.raises(SystemExit):
            parse([proto, "h", "-u", "admin", "-c", "whoami"])

    def test_password_optional_for_ssh(self):
        args = parse(["ssh", "h", "-u", "admin", "-c", "whoami"])
        assert args.password is None  # signals key-based auth


class TestProtocolSpecificFlags:
    def test_shell_only_on_smb(self):
        assert parse(["smb", "h", "-u", "a", "-p", "b", "-c", "x", "--shell", "cmd"]).shell == "cmd"
        with pytest.raises(SystemExit):
            parse(["winrm", "h", "-u", "a", "-p", "b", "-c", "x", "--shell", "cmd"])

    def test_no_encrypt_only_on_smb(self):
        assert parse(["smb", "h", "-u", "a", "-p", "b", "-c", "x", "--no-encrypt"]).encrypt is False
        with pytest.raises(SystemExit):
            parse(["ssh", "h", "-u", "a", "-c", "x", "--no-encrypt"])

    def test_interactive_only_on_winrm(self):
        assert parse(["winrm", "h", "-u", "a", "-p", "b", "-i"]).interactive is True
        with pytest.raises(SystemExit):
            parse(["smb", "h", "-u", "a", "-p", "b", "-i"])

    def test_os_flag_only_on_ssh(self):
        assert parse(["ssh", "h", "-u", "a", "-c", "x", "--os", "linux"]).target_os == "linux"
        with pytest.raises(SystemExit):
            parse(["winrm", "h", "-u", "a", "-p", "b", "-c", "x", "--os", "linux"])

    def test_defaults_present_on_every_protocol(self):
        # Defaults set via set_defaults so main() can read them uniformly.
        for proto, extra in (("smb", ["-p", "b"]), ("winrm", ["-p", "b"]), ("ssh", [])):
            args = parse([proto, "h", "-u", "a", "-c", "x", *extra])
            assert hasattr(args, "target_os")
            assert hasattr(args, "shell")
            assert hasattr(args, "encrypt")
            assert hasattr(args, "interactive")


class TestMutualExclusion:
    def test_command_and_script_exclusive(self):
        with pytest.raises(SystemExit):
            parse(["ssh", "h", "-u", "a", "-c", "x", "-s", "script.sh"])

    def test_upload_and_download_exclusive(self):
        with pytest.raises(SystemExit):
            parse(["ssh", "h", "-u", "a", "--upload", "a", "b", "--download", "c", "d"])


class TestMainValidation:
    """main() performs cross-flag validation that argparse can't express."""

    def _run(self, argv, monkeypatch):
        monkeypatch.setattr("sys.argv", ["tomoe", *argv])
        with pytest.raises(SystemExit) as exc:
            tomoe.main()
        return exc.value

    def test_no_action_errors(self, monkeypatch):
        # Neither -c/-s/--upload/--download/-i provided.
        exc = self._run(["ssh", "h", "-u", "a"], monkeypatch)
        assert exc.code != 0

    def test_interactive_with_command_errors(self, monkeypatch):
        exc = self._run(["winrm", "h", "-u", "a", "-p", "b", "-i", "-c", "x"], monkeypatch)
        assert exc.code != 0

    def test_upload_missing_source_errors(self, monkeypatch):
        exc = self._run(
            ["ssh", "h", "-u", "a", "--upload", "/does/not/exist.bin", "/tmp/x"],
            monkeypatch,
        )
        assert exc.code != 0

    def test_interactive_multiple_hosts_errors(self, monkeypatch, tmp_path):
        f = tmp_path / "hosts.txt"
        f.write_text("10.0.0.1\n10.0.0.2\n")
        exc = self._run(["winrm", str(f), "-u", "a", "-p", "b", "-i"], monkeypatch)
        assert exc.code != 0


class TestUnicodeOutput:
    """Regression: the ✓/✗ status glyphs must survive even when the process
    locale can't encode them (the Windows cp1252-on-redirect crash). Reproduced
    on any OS by forcing PYTHONIOENCODING=cp1252 around a results print."""

    def test_results_print_does_not_crash_under_cp1252(self):
        code = (
            "import tomoe\n"
            "from rich.console import Console\n"
            "tomoe._force_utf8_output()\n"
            "r = tomoe.HostResult(host='h', success=True, username='u', "
            "message='ok', output='hi')\n"
            "tomoe.print_results([r], Console())\n"
        )
        env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True, text=True, env=env, cwd=str(REPO_ROOT),
        )
        assert proc.returncode == 0, proc.stderr
        assert "UnicodeEncodeError" not in proc.stderr
