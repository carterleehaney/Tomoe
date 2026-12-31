"""Command lines for powershell.exe when it is started through cmd.exe."""

from __future__ import annotations

import base64
import re
from xml.etree import ElementTree

# cmd.exe refuses longer command lines.
MAX_COMMAND_LINE = 8191
# Appended to a command so that its real exit code comes back. PowerShell alone
# reduces it to 0 or 1. $LASTEXITCODE only covers native programs, so a failed
# cmdlet counts as 1.
# "exit", not [Environment]::Exit(), which drops errors that are still buffered.
EXIT = "exit $(if ($? -or $LASTEXITCODE) { $LASTEXITCODE } else { 1 })"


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
    return f"-EncodedCommand {encoded}"


def readable(output: str) -> str:
    """Turn the CLIXML in the output of an encoded command into plain text.

    PowerShell writes errors, warnings, and progress of encoded commands as XML.
    ``-OutputFormat Text`` does not change that in Windows PowerShell 5.1.
    """
    if not re.search(r"^#< CLIXML$", output, re.MULTILINE):
        return output
    output = re.sub(r"^#< CLIXML\n?", "", output, flags=re.MULTILINE)
    return re.sub(r"<Objs .*?</Objs>", _messages, output, flags=re.DOTALL)


def _messages(document: re.Match[str]) -> str:
    try:
        root = ElementTree.fromstring(document[0])
    except ElementTree.ParseError:
        return document[0]
    text = ""
    for element in root:
        stream = element.get("S", "").lower()
        if element.tag.endswith("}S"):  # a string; the rest is progress records
            label = "" if stream == "error" else f"{stream.upper()}: "
            text += label + (element.text or "") + ("" if stream == "error" else "\n")
    text = re.sub(r"_x([0-9A-Fa-f]{4})_", lambda match: chr(int(match[1], 16)), text)
    return text.replace("\r", "")


def check_length(command_line: str) -> str:
    """Fail clearly instead of letting cmd.exe reject the command line."""
    if len(command_line) > MAX_COMMAND_LINE:
        raise ValueError(
            f"Command is too long once quoted ({len(command_line)} of {MAX_COMMAND_LINE} characters); use --script"
        )
    return command_line
