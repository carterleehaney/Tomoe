"""Command lines for powershell.exe when it is started through cmd.exe."""

from __future__ import annotations

import base64

# cmd.exe refuses longer command lines.
MAX_COMMAND_LINE = 8191
# Appended to a command so that its real exit code comes back. PowerShell alone
# reduces it to 0 or 1. $LASTEXITCODE only covers native programs, so a failed
# cmdlet counts as 1.
EXIT = "[System.Environment]::Exit($(if ($? -or $LASTEXITCODE) { $LASTEXITCODE } else { 1 }))"


def arguments(expression: str) -> str:
    r"""The powershell.exe arguments that run ``expression`` unchanged.

    ``-Command "..."`` cannot hold double quotes, line breaks, or a final
    backslash: cmd.exe and powershell.exe each parse the line, by different
    rules. Those expressions use ``-EncodedCommand``, PowerShell's own answer to
    this. Others stay readable, since encoding more than doubles their length.
    """
    if not any(character in expression for character in '"\r\n') and not expression.endswith("\\"):
        return f'-Command "{expression}"'
    return encoded_arguments(expression)


def encoded_arguments(expression: str) -> str:
    """Like ``arguments``, but safe whichever shell parses the line."""
    encoded = base64.b64encode(expression.encode("utf-16-le")).decode("ascii")
    # Without an output format, encoded commands report errors as CLIXML.
    return f"-OutputFormat Text -EncodedCommand {encoded}"


def check_length(command_line: str) -> str:
    """Fail clearly instead of letting cmd.exe reject the command line."""
    if len(command_line) > MAX_COMMAND_LINE:
        raise ValueError(
            f"Command is too long once quoted ({len(command_line)} of {MAX_COMMAND_LINE} characters); use --script"
        )
    return command_line
