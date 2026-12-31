import base64
import shutil
import subprocess
import sys

import pytest

from tomoe import powershell

PWSH = shutil.which("pwsh") or shutil.which("powershell")


def test_ordinary_commands_stay_readable():
    assert powershell.arguments("Get-Process | % { $_.Name }") == '-Command "Get-Process | % { $_.Name }"'


@pytest.mark.parametrize("expression", ['Write-Output "a  b"', "one\ntwo", "dir C:\\", 'Write-Output "é & | > %PATH%"'])
def test_commands_the_shells_would_mangle_are_encoded(expression):
    """Regression: 'Write-Output "a  b"' lost its quotes and printed two lines."""
    arguments = powershell.arguments(expression)
    assert not set(arguments) & set('"\r\n&|<>%')  # nothing left for cmd.exe to interpret
    assert base64.b64decode(arguments.rpartition(" ")[2]).decode("utf-16-le") == expression


@pytest.mark.skipif(PWSH is None, reason="PowerShell is not installed")
def test_real_powershell_runs_an_encoded_command():
    assert PWSH
    expression = 'Write-Output "a  b"\n[Console]::Error.WriteLine("plain error"); Write-Error "bad"'
    arguments = powershell.arguments(expression).split()
    process = subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", *arguments], capture_output=True, text=True, check=False
    )
    assert process.stdout.startswith("a  b")
    output = powershell.readable(process.stderr)
    assert "plain error" in output
    assert "bad" in output
    assert "CLIXML" not in output
    assert "<Objs" not in output


CLIXML = (
    '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
    '<Obj S="progress" RefId="0"><MS><PR N="Record"><AV>Preparing modules for first use.</AV></PR></MS></Obj>{}</Objs>'
)


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("#< CLIXML\nhello\n" + CLIXML.format(""), "hello\n"),
        (
            "plain\n#< CLIXML\nnative\n" + CLIXML.format('<S S="Error">a &lt; b_x000D__x000A_</S>'),
            "plain\nnative\na < b\n",
        ),
        ("#< CLIXML\n" + CLIXML.format('<S S="warning">careful</S>'), "WARNING: careful\n"),
        ("#< CLIXML\n<Objs broken</Objs>", "<Objs broken</Objs>"),
        ("see <Objs a='1'></Objs>", "see <Objs a='1'></Objs>"),  # the user's own XML
    ],
)
def test_clixml_becomes_text(output, expected):
    """Regression: Windows PowerShell 5.1 added '#< CLIXML' to the output of encoded commands."""
    assert powershell.readable(output) == expected


@pytest.mark.skipif(PWSH is None, reason="PowerShell is not installed")
@pytest.mark.parametrize(
    ("command", "code"),
    [
        ("Write-Output ok", 0),
        ("Get-Item missing-file", 1),
        (f"& '{sys.executable}' -c 'exit(7)'", 7),
        (f"& '{sys.executable}' -c 'exit(7)'; Write-Output ok", 7),
    ],
)
def test_exit_code_comes_back(command, code):
    """Regression: a program's exit code 7 came back as 1 over Windows SSH."""
    assert PWSH
    arguments = powershell.encoded_arguments(f"{command}; {powershell.EXIT}").split()
    process = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", *arguments], capture_output=True, check=False)
    assert process.returncode == code


def test_too_long_for_cmd():
    assert powershell.check_length("x" * 8191)
    with pytest.raises(ValueError, match="use --script"):
        powershell.check_length("x" * 8192)
