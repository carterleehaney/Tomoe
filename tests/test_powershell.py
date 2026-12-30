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
    assert "plain error" in process.stderr
    assert "CLIXML" not in process.stderr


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
