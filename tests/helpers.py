"""Shared by the tests: a directory-backed fake host and tree comparison."""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable

from tomoe import paths
from tomoe.errors import AuthenticationError
from tomoe.models import Execute, Outcome
from tomoe.protocols import Session
from tomoe.protocols.base import RemoteTree


class FakeSession(Session):
    """A protocol whose remote host is a local directory.

    Real Session logic (transfers, reporting, fail-over) runs unchanged on top.
    """

    name = "fake"
    default_port = 1
    root = ""
    windows = True
    accepted = "good"
    attempts: list[tuple[str, str, str | None]] = []
    on_execute: Callable[[FakeSession], str | Outcome] = staticmethod(lambda session: f"ran on {session.host}")

    @property
    def target_os(self) -> str:
        return paths.WINDOWS if self.windows else paths.LINUX

    def _real(self, remote: str) -> str:
        return os.path.join(self.root, *filter(None, remote.replace(":", "").replace("\\", "/").split("/")))

    def open(self) -> None:
        self.attempts.append((self.host, self.credential.username, self.credential.password))
        if self.credential.password != self.accepted:
            raise AuthenticationError("refused")

    def close(self) -> None:
        pass

    def execute(self, operation: Execute) -> Outcome:
        result = type(self).on_execute(self)
        return result if isinstance(result, Outcome) else Outcome(result)

    def put_file(self, local: str, remote: str) -> None:
        shutil.copyfile(local, self._real(remote))

    def get_file(self, remote: str, local: str) -> None:
        shutil.copyfile(self._real(remote), local)

    def make_dirs(self, remote_dirs: list[str]) -> None:
        for remote in remote_dirs:
            os.makedirs(self._real(remote), exist_ok=True)

    def is_dir(self, remote: str) -> bool:
        if not os.path.exists(self._real(remote)):
            raise FileNotFoundError(f"Remote path not found: {remote}")
        return os.path.isdir(self._real(remote))

    def list_tree(self, remote: str) -> RemoteTree:
        base, tree = self._real(remote), RemoteTree()
        for current, dirs, files in os.walk(base):
            for names, found in ((dirs, tree.dirs), (files, tree.files)):
                for name in names:
                    relative = os.path.relpath(os.path.join(current, name), base)
                    found.append(relative.replace(os.sep, paths.separator(self.target_os)))
        return tree


def snapshot(root) -> dict[str, bytes | None]:
    """Relative path -> content (None for directories)."""
    return {
        path.relative_to(root).as_posix(): path.read_bytes() if path.is_file() else None for path in root.rglob("*")
    }
