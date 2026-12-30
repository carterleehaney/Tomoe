"""Remote-path helpers keyed to the *target* OS.

``os.path`` follows the OS Tomoe runs on, so ``os.path.basename(r"C:\\a\\b.txt")``
returns the whole string on Linux. Use ``os.path`` for local paths and these
helpers for remote ones.
"""

from __future__ import annotations

import ntpath
import os
import posixpath

WINDOWS = "windows"
LINUX = "linux"


def separator(target_os: str) -> str:
    return "/" if target_os == LINUX else "\\"


def normalize(path: str, target_os: str) -> str:
    """Rewrite separators to the ones the target uses."""
    return path.replace("\\", "/") if target_os == LINUX else path.replace("/", "\\")


def basename(path: str, target_os: str) -> str:
    """Last component of a remote path, ignoring a trailing separator."""
    module = posixpath if target_os == LINUX else ntpath
    return module.basename(path.rstrip("/" if target_os == LINUX else "\\/"))


def dirname(path: str, target_os: str) -> str:
    """Parent of a remote path; a root is its own parent."""
    return (posixpath if target_os == LINUX else ntpath).dirname(path)


def join(base: str, *parts: str, target_os: str) -> str:
    """Join remote path parts. Keeps ``/`` as the root and skips empty parts."""
    sep = separator(target_os)
    path = base
    for part in filter(None, parts):
        path = f"{path.rstrip(sep)}{sep}{part}" if path else part
    return path


def upload_target(filename: str, dest: str, target_os: str) -> str:
    """Remote path for a single uploaded file.

    ``dest`` names a directory when it is empty, ends with a separator, or is a
    bare Windows drive; otherwise it is the full path of the new file.
    """
    dest = normalize(dest, target_os)
    if target_os == WINDOWS:
        dest = dest.lstrip("\\")
    is_drive = target_os == WINDOWS and len(dest) == 2 and dest[1] == ":"
    if not dest or dest.endswith(separator(target_os)) or is_drive:
        return join(dest, filename, target_os=target_os)
    return dest


def split_admin_share(path: str) -> tuple[str, str]:
    r"""Split ``C:\Temp\x`` into its admin share and the rest: ``("C$", "Temp\x")``."""
    normalized = normalize(path, WINDOWS).lstrip("\\")
    if len(normalized) < 2 or normalized[1] != ":" or not normalized[0].isalpha():
        raise ValueError(f"Expected a Windows path like 'C:\\path\\to\\file', got: {path}")
    return f"{normalized[0].upper()}$", normalized[2:].strip("\\")


def local_path(dest: str, relative: str, target_os: str) -> str:
    """Map a path relative to a remote directory onto a path under ``dest``.

    The names come from the remote host, so anything that could escape ``dest``
    is rejected instead of being written.
    """
    parts = relative.split(separator(target_os))
    for part in parts:
        unsafe = part in ("", ".", "..") or os.path.splitdrive(part)[0]
        if unsafe or os.sep in part or (os.altsep and os.altsep in part):
            raise ValueError(f"Refusing to write unsafe remote path: {relative!r}")
    return os.path.join(dest, *parts)
