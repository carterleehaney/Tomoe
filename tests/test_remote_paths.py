"""Layer 2 -- cross-platform remote-path construction.

These are the heart of the "works everywhere" guarantee. Every assertion must
hold identically on a Windows runner and a Linux runner, because the helpers
decide separator/basename rules from the *target* OS, never from the OS the
tests run on. The suite is deliberately runner-OS agnostic; running it green on
both legs of the CI matrix is the proof.
"""
import ntpath
import os
import posixpath

import pytest

import paths


class TestRemoteBasename:
    def test_windows_path_splits_on_backslash_everywhere(self):
        # The canonical runner-OS bug: os.path.basename of a Windows path on a
        # Linux runner returns the whole string. remote_basename must not.
        assert paths.remote_basename("C:\\Windows\\Temp\\agent.exe", "windows") == "agent.exe"

    def test_windows_forward_slashes_normalized(self):
        assert paths.remote_basename("C:/Windows/Temp/agent.exe", "windows") == "agent.exe"

    def test_linux_path_splits_on_forward_slash(self):
        assert paths.remote_basename("/opt/tomoe/payload.sh", "linux") == "payload.sh"

    def test_bare_filename(self):
        assert paths.remote_basename("whoami.ps1", "windows") == "whoami.ps1"
        assert paths.remote_basename("whoami.sh", "linux") == "whoami.sh"

    def test_does_not_depend_on_runner_os(self):
        # Guards against anyone reintroducing os.path on remote paths: the result
        # must match the target-OS module, not whatever os.path is on this runner.
        win = "C:\\a\\b\\c.txt"
        assert paths.remote_basename(win, "windows") == ntpath.basename(win)
        lin = "/a/b/c.txt"
        assert paths.remote_basename(lin, "linux") == posixpath.basename(lin)


class TestRemoteSepAndNormalize:
    def test_sep(self):
        assert paths.remote_sep("windows") == "\\"
        assert paths.remote_sep("linux") == "/"

    def test_normalize_windows(self):
        assert paths.normalize_remote("C:/a/b", "windows") == "C:\\a\\b"

    def test_normalize_linux(self):
        assert paths.normalize_remote("a\\b\\c", "linux") == "a/b/c"

    def test_normalize_none_passthrough(self):
        assert paths.normalize_remote(None, "windows") is None


class TestJoinRemote:
    def test_windows_join(self):
        assert paths.join_remote("C:\\Temp", "sub", "f.txt", target_os="windows") == "C:\\Temp\\sub\\f.txt"

    def test_linux_join(self):
        assert paths.join_remote("/opt", "sub", "f.txt", target_os="linux") == "/opt/sub/f.txt"

    def test_collapses_duplicate_separators(self):
        assert paths.join_remote("C:\\Temp\\", "\\sub\\", target_os="windows") == "C:\\Temp\\sub"

    def test_ignores_empty_parts(self):
        assert paths.join_remote("/opt", "", None, "x", target_os="linux") == "/opt/x"


class TestIsDirLikeDest:
    @pytest.mark.parametrize("dest", ["", "C:\\", "C:", "C:\\Temp\\", "C:/Temp/"])
    def test_windows_dir_like(self, dest):
        assert paths.is_dir_like_dest(dest, "windows") is True

    @pytest.mark.parametrize("dest", ["C:\\Temp\\f.exe", "C:\\f.exe"])
    def test_windows_file_like(self, dest):
        assert paths.is_dir_like_dest(dest, "windows") is False

    @pytest.mark.parametrize("dest", ["", "/tmp/", "/opt/x/"])
    def test_linux_dir_like(self, dest):
        assert paths.is_dir_like_dest(dest, "linux") is True

    def test_linux_file_like(self):
        assert paths.is_dir_like_dest("/tmp/f.sh", "linux") is False


class TestBuildRemoteUploadPath:
    def test_windows_full_path_kept(self):
        assert paths.build_remote_upload_path("x.exe", "C:\\Temp\\x.exe", "windows") == "C:\\Temp\\x.exe"

    def test_windows_drive_root_appends_basename(self):
        assert paths.build_remote_upload_path("x.exe", "C:\\", "windows") == "C:\\x.exe"

    def test_windows_trailing_sep_appends_basename(self):
        assert paths.build_remote_upload_path("x.exe", "C:\\Temp\\", "windows") == "C:\\Temp\\x.exe"

    def test_linux_dir_appends_basename(self):
        assert paths.build_remote_upload_path("x.sh", "/tmp/", "linux") == "/tmp/x.sh"

    def test_linux_full_path_kept(self):
        assert paths.build_remote_upload_path("x.sh", "/tmp/renamed.sh", "linux") == "/tmp/renamed.sh"


class TestLocalDownloadName:
    def test_windows_remote_source(self):
        # Downloading a Windows file while running Tomoe on Linux must still
        # yield just the file name, not "C:\Temp\report.txt".
        assert paths.local_download_name("C:\\Temp\\report.txt", "windows") == "report.txt"

    def test_linux_remote_source(self):
        assert paths.local_download_name("/var/log/app.log", "linux") == "app.log"


class TestStripWindowsDrive:
    def test_strips_leading_drive(self):
        assert paths.strip_windows_drive("C:\\Temp\\f", "\\") == "Temp\\f"

    def test_no_drive_untouched(self):
        assert paths.strip_windows_drive("Temp\\f", "\\") == "Temp\\f"

    def test_empty_untouched(self):
        assert paths.strip_windows_drive("", "\\") == ""


class TestParseWindowsAdminDest:
    def test_full_path(self):
        assert paths.parse_windows_admin_dest("C:\\Windows\\Temp\\x.exe") == ("C$", "Windows\\Temp\\x.exe")

    def test_drive_root(self):
        assert paths.parse_windows_admin_dest("C:\\") == ("C$", "")
        assert paths.parse_windows_admin_dest("D:") == ("D$", "")

    def test_forward_slashes_accepted(self):
        assert paths.parse_windows_admin_dest("E:/data/f.bin") == ("E$", "data\\f.bin")

    def test_lowercase_drive_uppercased(self):
        share, _ = paths.parse_windows_admin_dest("c:\\x")
        assert share == "C$"

    def test_non_drive_qualified_returns_none(self):
        assert paths.parse_windows_admin_dest("\\\\server\\share\\f") == (None, None)
        assert paths.parse_windows_admin_dest("relative\\path") == (None, None)
        assert paths.parse_windows_admin_dest("") == (None, None)


class TestBuildSmbRemotePath:
    def test_full_path(self):
        assert paths.build_smb_remote_path("x.exe", "C:\\Windows\\Temp\\x.exe") == ("C$", "Windows\\Temp\\x.exe")

    def test_drive_root_uses_basename(self):
        assert paths.build_smb_remote_path("x.exe", "C:\\") == ("C$", "x.exe")

    def test_invalid_dest(self):
        assert paths.build_smb_remote_path("x.exe", "notadrive") == (None, None)


def test_paths_module_has_no_os_path_dependency():
    """paths.py must stay runner-OS independent -- it may not import/use `os`.

    Checked via AST so prose in the module docstring doesn't trip the guard.
    """
    import ast

    src = open(os.path.join(os.path.dirname(__file__), "..", "paths.py")).read()
    tree = ast.parse(src)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "os" for alias in node.names), "paths.py must not import os"
        if isinstance(node, ast.ImportFrom):
            assert node.module != "os", "paths.py must not import from os"
        # No attribute access on a bare `os` name (e.g. os.path.basename).
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert node.value.id != "os", "paths.py must not use os.*"
