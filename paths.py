"""Pure, dependency-free remote-path helpers shared by the protocol modules.

The *remote host* OS ("windows" or "linux") decides separator and basename
rules here -- never the OS Tomoe happens to be running on. That distinction is
the whole point of this module: ``os.path.*`` follows the *runner's* OS, so
``os.path.basename("C:\\Temp\\x.exe")`` returns the entire string on Linux but
``x.exe`` on Windows. Routing every *remote* path through these helpers makes
the same Tomoe operation produce identical remote paths whether the operator is
on Windows or Linux.

Rule of thumb for the protocol modules:
  * Local paths  -> use ``os.path`` (correct: local paths match the runner OS).
  * Remote paths -> use these helpers with the target's ``target_os``.
"""

import ntpath
import posixpath

WINDOWS = "windows"
LINUX = "linux"


def _is_linux(target_os) -> bool:
    return str(target_os).lower() == LINUX


def _mod(target_os):
    """Return the stdlib path module matching the *target* OS."""
    return posixpath if _is_linux(target_os) else ntpath


def remote_sep(target_os) -> str:
    """Path separator used on the remote host."""
    return "/" if _is_linux(target_os) else "\\"


def normalize_remote(path, target_os):
    """Normalize separators in ``path`` to the remote OS's separator.

    Returns ``path`` unchanged when it is ``None`` so callers can pass through.
    """
    if path is None:
        return path
    if _is_linux(target_os):
        return path.replace("\\", "/")
    return path.replace("/", "\\")


def remote_basename(path, target_os) -> str:
    """Final component of a *remote* path, using the target OS's rules.

    Unlike ``os.path.basename``, this splits on backslashes (and drive letters)
    for Windows targets regardless of the OS Tomoe is running on.
    """
    return _mod(target_os).basename(normalize_remote(path, target_os))


def remote_dirname(path, target_os) -> str:
    """Directory component of a *remote* path, using the target OS's rules."""
    return _mod(target_os).dirname(normalize_remote(path, target_os))


def join_remote(base, *parts, target_os=WINDOWS) -> str:
    """Join ``base`` and ``parts`` with the remote OS separator.

    Separators inside the inputs are normalized first and duplicate separators
    at the seams are collapsed. Empty/``None`` parts are ignored.
    """
    sep = remote_sep(target_os)
    base = normalize_remote(base or "", target_os).rstrip(sep)
    cleaned = [
        normalize_remote(p, target_os).strip(sep)
        for p in parts
        if p not in (None, "")
    ]
    cleaned = [c for c in cleaned if c]
    if not base:
        return sep.join(cleaned)
    if not cleaned:
        return base
    return base + sep + sep.join(cleaned)


def is_dir_like_dest(dest, target_os) -> bool:
    """True when ``dest`` names a directory/drive root rather than a file.

    Directory-like means: empty, ends with a separator, or (Windows only) is a
    bare drive root such as ``C:`` or ``C:\\``.
    """
    if not dest:
        return True
    norm = normalize_remote(dest, target_os)
    sep = remote_sep(target_os)
    if norm.endswith(sep):
        return True
    if not _is_linux(target_os):
        stripped = norm.rstrip(sep)
        if len(stripped) == 2 and stripped[1] == ":" and stripped[0].isalpha():
            return True
    return False


def build_remote_upload_path(source_basename, dest, target_os) -> str:
    """Full remote path to upload a single local file to.

    When ``dest`` is directory-like the source's basename is appended; otherwise
    ``dest`` is treated as the full target path.
    """
    norm = normalize_remote(dest, target_os)
    if is_dir_like_dest(dest, target_os):
        return join_remote(norm, source_basename, target_os=target_os)
    return norm


def local_download_name(remote_source, target_os) -> str:
    """Local filename to use for a single-file download of ``remote_source``.

    Uses the *target* OS basename rules so a Windows remote path yields just the
    file name even when Tomoe runs on Linux.
    """
    return remote_basename(remote_source, target_os)


def strip_windows_drive(rel_path, sep):
    """Strip a leading Windows drive (e.g. ``C:``) from a relative path.

    Prevents a literal ``C:`` directory from being created locally when mirroring
    a Windows directory tree.
    """
    if not rel_path or not sep:
        return rel_path
    if len(rel_path) >= 2 and rel_path[0].isalpha() and rel_path[1] == ":":
        rel_path = rel_path[2:].lstrip(sep)
    return rel_path


def parse_windows_admin_dest(dest):
    """Parse a drive-qualified Windows path into ``(admin_share, base_path)``.

    ``C:\\Windows\\Temp\\x.exe`` -> ``("C$", "Windows\\Temp\\x.exe")``.
    ``C:\\`` or ``C:`` -> ``("C$", "")``. Forward slashes are accepted.
    Returns ``(None, None)`` when ``dest`` is not drive-qualified.
    """
    if not dest:
        return (None, None)
    norm = dest.replace("/", "\\").lstrip("\\")
    if len(norm) < 2 or norm[1] != ":" or not norm[0].isalpha():
        return (None, None)
    share = f"{norm[0].upper()}$"
    base = norm[3:] if len(norm) > 3 else ""
    return (share, base)


def build_smb_remote_path(source_basename, dest):
    """Return ``(admin_share, remote_path_within_share)`` for an SMB upload.

    The remote path is relative to the admin share. When ``dest`` is just a
    drive root the source basename is used. Returns ``(None, None)`` when
    ``dest`` is not a drive-qualified Windows path.
    """
    share, base = parse_windows_admin_dest(dest)
    if share is None:
        return (None, None)
    return (share, base if base else source_basename)
