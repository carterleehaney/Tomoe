"""Remote paths follow the target OS, so results must match on every runner OS."""

import os

import pytest

from tomoe import paths


@pytest.mark.parametrize(
    ("path", "target_os", "expected"),
    [
        ("C:\\Windows\\Temp\\agent.exe", "windows", "agent.exe"),
        ("C:/Windows/Temp/agent.exe", "windows", "agent.exe"),
        ("C:\\Windows\\Temp\\", "windows", "Temp"),
        ("/var/log/app.log", "linux", "app.log"),
        ("/tmp/odd\\name", "linux", "odd\\name"),
    ],
)
def test_basename(path, target_os, expected):
    assert paths.basename(path, target_os) == expected


@pytest.mark.parametrize(
    ("dest", "target_os", "expected"),
    [
        ("C:\\Temp\\new.exe", "windows", "C:\\Temp\\new.exe"),
        ("C:/Temp/new.exe", "windows", "C:\\Temp\\new.exe"),
        ("C:\\Temp\\", "windows", "C:\\Temp\\x.exe"),
        ("C:\\", "windows", "C:\\x.exe"),
        ("C:", "windows", "C:\\x.exe"),
        ("/tmp/renamed", "linux", "/tmp/renamed"),
        ("/tmp/", "linux", "/tmp/x.exe"),
        ("/", "linux", "/x.exe"),
        ("", "linux", "x.exe"),
    ],
)
def test_upload_target(dest, target_os, expected):
    assert paths.upload_target("x.exe", dest, target_os) == expected


def test_join_keeps_the_root_and_skips_empty_parts():
    assert paths.join("/", "a", target_os="linux") == "/a"
    assert paths.join("C:\\", "a", "", "b", target_os="windows") == "C:\\a\\b"
    assert paths.join("", "a", target_os="linux") == "a"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("C:\\Windows\\x.exe", ("C$", "Windows\\x.exe")),
        ("d:/data/", ("D$", "data")),
        ("E:", ("E$", "")),
    ],
)
def test_split_admin_share(path, expected):
    assert paths.split_admin_share(path) == expected


@pytest.mark.parametrize("path", ["", "relative\\path", "\\\\server\\share\\f", "1:\\x"])
def test_split_admin_share_rejects_paths_without_a_drive(path):
    with pytest.raises(ValueError, match="Expected a Windows path"):
        paths.split_admin_share(path)


def test_local_path_uses_local_separators():
    assert paths.local_path("out", "a\\b\\c.txt", "windows") == os.path.join("out", "a", "b", "c.txt")
    assert paths.local_path("out", "a/b.txt", "linux") == os.path.join("out", "a", "b.txt")


@pytest.mark.parametrize(
    ("relative", "target_os"),
    [("../evil", "linux"), ("a/../../evil", "linux"), ("/etc/passwd", "linux"), ("..\\evil", "windows"), ("", "linux")],
)
def test_local_path_cannot_escape_the_destination(relative, target_os):
    with pytest.raises(ValueError, match="unsafe"):
        paths.local_path("out", relative, target_os)
