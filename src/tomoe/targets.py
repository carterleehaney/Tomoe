"""Turn command-line values into lists of hosts, usernames, and passwords."""

from __future__ import annotations

import codecs
import ipaddress
import locale
import os


def expand_target(value: str) -> list[str]:
    """Expand a /24-/26 IPv4 subnet or a last-octet range (``10.0.0.1-50``).

    Anything else, including hostnames that contain dashes, is returned as-is.
    """
    if "/" in value:
        network = ipaddress.ip_network(value, strict=False)
        if network.version != 4 or network.prefixlen not in {24, 25, 26}:
            raise ValueError(f"only /24, /25, and /26 IPv4 subnets are supported: {value}")
        return [str(ip) for ip in network.hosts()]

    prefix, _, last_octet = value.rpartition(".")
    first, dash, last = last_octet.partition("-")
    if dash:
        try:
            ipaddress.IPv4Address(f"{prefix}.{first}")
            ipaddress.IPv4Address(f"{prefix}.{last}")
        except ValueError:
            return [value]
        if int(first) <= int(last):
            return [f"{prefix}.{octet}" for octet in range(int(first), int(last) + 1)]
    return [value]


def read_text(path: str) -> str:
    """Read a user-supplied text file in whatever encoding it was saved in.

    Windows editors and PowerShell redirection commonly write UTF-8 with a BOM
    or UTF-16. Reading those with the locale encoding corrupts the first line.
    """
    with open(path, "rb") as file:
        data = file.read()
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode(locale.getpreferredencoding(False), errors="replace")


def read_entries(value: str) -> list[str]:
    """Return the non-blank lines of ``value`` if it is a file, else ``[value]``."""
    if os.path.isfile(value):
        return [line.strip() for line in read_text(value).splitlines() if line.strip()]
    return [value]


def resolve_targets(value: str) -> list[str]:
    """Return the unique hosts named by a target argument, in order."""
    return list(dict.fromkeys(host for entry in read_entries(value) for host in expand_target(entry)))
