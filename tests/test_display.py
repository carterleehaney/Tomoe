import io
import os
import subprocess
import sys

import pytest
from rich.console import Console

from tomoe.display import ProgressView, print_results, write_output_files
from tomoe.models import HostResult


def rendered(results, width=80):
    buffer = io.StringIO()
    print_results(results, Console(file=buffer, width=width))
    return buffer.getvalue()


@pytest.mark.parametrize(
    "output", ["see [/etc/passwd]", "[red]x[/red]", "[INFO] ok", ":smile:", "C:\\dir\\", "z" * 200]
)
def test_remote_output_is_printed_verbatim(output):
    """Regression: brackets were parsed as Rich markup, which dropped text or
    crashed the summary. Long lines were also broken at the console width."""
    assert f"    {output}\n" in rendered([HostResult("h", True, "u", "m", output)])


@pytest.mark.timeout(10)
def test_very_long_lines_print_quickly():
    """Regression: an 80 KB line (minified JSON, base64) took over 20 seconds."""
    line = "e" * 500_000
    assert line in rendered([HostResult("h", True, "u", "m", line)])


def test_summary_counts_and_failure_reason():
    text = rendered([HostResult("h1", True, "u"), HostResult("h2", False, message="Port [445] closed")])
    assert "Port [445] closed" in text
    assert "1/2 hosts successful (1 failed)" in text


def test_failed_commands_show_their_output():
    text = rendered([HostResult("h", False, "u", "Exited with code 3.", "disk full", 3)])
    assert "✗ h - Failed, exit code 3 (user: u)" in text
    assert "    disk full\n" in text


@pytest.mark.parametrize(("host_count", "compact"), [(13, False), (14, True)])
def test_compact_view_starts_when_the_table_no_longer_fits(host_count, compact):
    hosts = [f"h{n}" for n in range(host_count)]
    buffer = io.StringIO()
    console = Console(file=buffer, width=100, height=20)
    view = ProgressView(hosts, console)
    view.update("h0", "success")
    view.update("h1", "failed")
    console.print(view.render())
    assert view.compact is compact
    assert (f"[2/{host_count}]" in buffer.getvalue()) is compact


def test_output_files_for_every_host_that_ran(tmp_path):
    results = [HostResult("h1", True, "u", output="né"), HostResult("h2", False, output="x"), HostResult("h3", False)]
    write_output_files(results, str(tmp_path / "out"), Console(file=io.StringIO()))
    assert sorted(path.name for path in (tmp_path / "out").iterdir()) == ["h1.txt", "h2.txt"]
    assert (tmp_path / "out" / "h1.txt").read_text(encoding="utf-8") == "né"


def test_status_glyphs_survive_a_cp1252_pipe():
    """Regression: redirecting output on Windows raised UnicodeEncodeError."""
    code = (
        "from rich.console import Console\n"
        "from tomoe.display import force_utf8_output, print_results\n"
        "from tomoe.models import HostResult\n"
        "force_utf8_output()\n"
        "print_results([HostResult('h', True, 'u')], Console())\n"
    )
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    process = subprocess.run([sys.executable, "-c", code], capture_output=True, env=env, check=False)
    assert process.returncode == 0, process.stderr.decode()
    assert "✓" in process.stdout.decode("utf-8")
