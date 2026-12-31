from __future__ import annotations

import pytest
from helpers import FakeSession

from tomoe import runner


@pytest.fixture
def fake(tmp_path, monkeypatch) -> type[FakeSession]:
    """A fresh FakeSession class with every port reachable."""
    root = tmp_path / "remote"
    root.mkdir()
    monkeypatch.setattr(runner, "check_port", lambda host, port: None)
    return type("Fake", (FakeSession,), {"root": str(root), "attempts": []})


@pytest.fixture
def tree(tmp_path):
    """A local directory with nesting, an empty directory, and binary data."""
    source = tmp_path / "source"
    (source / "sub" / "deep er").mkdir(parents=True)
    (source / "empty").mkdir()
    (source / "a.txt").write_text("a")
    (source / "sub" / "deep er" / "b.bin").write_bytes(bytes(range(256)) * 20)
    return source
