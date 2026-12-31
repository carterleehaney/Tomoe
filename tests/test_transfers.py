"""The transfer logic every protocol shares, against a directory-backed host."""

import pytest
from helpers import snapshot

from tomoe.models import Credential
from tomoe.protocols.base import RemoteTree

REMOTE = {True: "C:\\Temp\\copy", False: "/tmp/copy"}


@pytest.fixture(params=[True, False], ids=["windows-target", "linux-target"])
def session(request, fake):
    fake.windows = request.param
    return fake("host", Credential("u", "good"))


def test_directory_round_trip(session, tree, tmp_path):
    """Regression: WinRM downloads on Linux created files named 'sub\\f.txt'."""
    remote = REMOTE[session.windows]
    assert session.upload(str(tree), remote).startswith("Copied 2 file(s) (5121 bytes) to host:")
    assert session.download(remote, str(tmp_path / "back")).startswith("Downloaded 2 file(s) (5121 bytes) from")
    assert snapshot(tmp_path / "back") == snapshot(tree)


def test_single_file_into_existing_directory_keeps_its_name(session, tree, tmp_path):
    """Regression: on Linux the file was named after its whole Windows path."""
    remote = REMOTE[session.windows]
    session.upload(str(tree), remote)
    session.download(remote + ("\\" if session.windows else "/") + "a.txt", str(tmp_path))
    assert (tmp_path / "a.txt").read_text() == "a"


def test_missing_remote_path_creates_nothing_locally(session, tmp_path):
    with pytest.raises(FileNotFoundError, match="Remote path not found"):
        session.download(REMOTE[session.windows], str(tmp_path / "out"))
    assert not (tmp_path / "out").exists()


def test_hostile_listing_cannot_write_outside_the_destination(session, tree, tmp_path, monkeypatch):
    remote = REMOTE[session.windows]
    session.upload(str(tree), remote)
    escape = "..\\evil" if session.windows else "../evil"
    monkeypatch.setattr(session, "list_tree", lambda path: RemoteTree(files=[escape]))
    with pytest.raises(ValueError, match="unsafe"):
        session.download(remote, str(tmp_path / "out"))
    assert not (tmp_path / "evil").exists()


def test_skipped_items_are_reported(session, tree, tmp_path, monkeypatch):
    remote = REMOTE[session.windows]
    session.upload(str(tree), remote)
    monkeypatch.setattr(session, "list_tree", lambda path: RemoteTree(files=["a.txt"], skipped=2))
    assert "Skipped 2 item(s)" in session.download(remote, str(tmp_path / "out"))
