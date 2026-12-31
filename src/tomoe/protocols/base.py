"""The interface every protocol implements.

A protocol supplies a handful of primitives (open, run something, copy one file
each way, list a tree). Directory walking, path mapping, progress, and result
messages live here once, so they behave the same everywhere.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from threading import Event
from types import TracebackType
from typing import ClassVar, TypeVar

from tomoe import paths
from tomoe.errors import Cancelled
from tomoe.models import Credential, Download, Execute, Operation, Options, Outcome, Upload

SessionT = TypeVar("SessionT", bound="Session")


@dataclass
class RemoteTree:
    """Contents of a remote directory, as paths relative to it."""

    dirs: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    skipped: int = 0


class Session(ABC):
    """One credential's connection to one host, used as a context manager.

    ``open`` and the primitives raise ``AuthenticationError`` when the host
    refuses the credential. The runner then moves on to the next one.
    """

    name: ClassVar[str]
    default_port: ClassVar[int]

    def __init__(
        self,
        host: str,
        credential: Credential,
        options: Options | None = None,
        report: Callable[[str], None] = lambda message: None,
        cancelled: Event | None = None,
    ) -> None:
        self.host = host
        self.credential = credential
        self.options = options or Options()
        self.report = report
        self.cancelled = cancelled or Event()

    def __enter__(self: SessionT) -> SessionT:
        try:
            self.open()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    @classmethod
    def resolve_port(cls, options: Options) -> int:
        """The port to use: ``--port`` if given, else the protocol's default."""
        return options.port or cls.default_port

    @property
    def port(self) -> int:
        return self.resolve_port(self.options)

    @property
    def target_os(self) -> str:
        return paths.WINDOWS

    # Primitives

    @abstractmethod
    def open(self) -> None:
        """Connect and authenticate, or prepare to do so on first use."""

    @abstractmethod
    def close(self) -> None:
        """Release everything ``open`` acquired. Must be safe to call twice."""

    @abstractmethod
    def execute(self, operation: Execute) -> Outcome:
        """Run a command or script and return its output and exit code."""

    @abstractmethod
    def put_file(self, local: str, remote: str) -> None:
        """Upload one file."""

    @abstractmethod
    def get_file(self, remote: str, local: str) -> None:
        """Download one file."""

    @abstractmethod
    def make_dirs(self, remote_dirs: list[str]) -> None:
        """Create directories and any missing parents. Existing ones are fine."""

    @abstractmethod
    def is_dir(self, remote: str) -> bool:
        """Whether ``remote`` is a directory. Raise FileNotFoundError if missing."""

    @abstractmethod
    def list_tree(self, remote: str) -> RemoteTree:
        """Recursively list ``remote``."""

    def describe(self, remote: str) -> str:
        """How a remote path is shown to the user."""
        return f"{self.host}:{remote}"

    # Shared behaviour

    def perform(self, operation: Operation) -> Outcome:
        if isinstance(operation, Upload):
            return Outcome(self.upload(operation.source, operation.dest))
        if isinstance(operation, Download):
            return Outcome(self.download(operation.source, operation.dest))
        return self.execute(operation)

    def check_cancelled(self) -> None:
        if self.cancelled.is_set():
            raise Cancelled

    def upload(self, source: str, dest: str) -> str:
        """Copy a local file or directory to the host."""
        if os.path.isfile(source):
            name = os.path.basename(source)
            remote = paths.upload_target(name, dest, self.target_os)
            self.report("Copying 0/1 files...")
            self.put_file(source, remote)
            return f"Copied {name} ({os.path.getsize(source)} bytes) to {self.describe(remote)}"
        if not os.path.exists(source):
            raise FileNotFoundError(f"Source not found: {source}")
        if not os.path.isdir(source):
            raise ValueError(f"Source '{source}' exists but is neither a regular file nor a directory")

        root = paths.normalize(dest, self.target_os)
        dirs, files = [], []
        for current, _, names in os.walk(source):
            relative = os.path.relpath(current, source)
            parts = [] if relative == "." else relative.split(os.sep)
            remote_dir = paths.join(root, *parts, target_os=self.target_os)
            dirs.append(remote_dir)
            files += [
                (os.path.join(current, name), paths.join(remote_dir, name, target_os=self.target_os)) for name in names
            ]

        self.report("Creating directories...")
        self.make_dirs([remote_dir for remote_dir in dirs if remote_dir])
        total_bytes = 0
        for count, (local, remote) in enumerate(files, 1):
            self.check_cancelled()
            self.report(f"Copying {count}/{len(files)} files...")
            self.put_file(local, remote)
            total_bytes += os.path.getsize(local)
        return f"Copied {len(files)} file(s) ({total_bytes} bytes) to {self.describe(root)}"

    def download(self, source: str, dest: str) -> str:
        """Copy a remote file or directory to this machine."""
        if self.target_os == paths.WINDOWS:
            source = paths.normalize(source, self.target_os)
        self.report("Checking remote path...")
        if not self.is_dir(source):
            name = paths.basename(source, self.target_os)
            if os.path.isdir(dest):
                dest = paths.local_path(dest, name, self.target_os)
            os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
            self.report("Downloading 0/1 files...")
            self.get_file(source, dest)
            return f"Downloaded {name} ({os.path.getsize(dest)} bytes) from {self.describe(source)}"

        self.report("Scanning remote directory...")
        tree = self.list_tree(source)
        os.makedirs(dest, exist_ok=True)
        for relative in tree.dirs:
            os.makedirs(paths.local_path(dest, relative, self.target_os), exist_ok=True)
        total_bytes = 0
        for count, relative in enumerate(tree.files, 1):
            self.check_cancelled()
            self.report(f"Downloading {count}/{len(tree.files)} files...")
            local = paths.local_path(dest, relative, self.target_os)
            self.get_file(paths.join(source, relative, target_os=self.target_os), local)
            total_bytes += os.path.getsize(local)
        message = f"Downloaded {len(tree.files)} file(s) ({total_bytes} bytes) from {self.describe(source)}"
        if tree.skipped:
            message += f"\nSkipped {tree.skipped} item(s) that could not be read or are not regular files"
        return message


def combine_output(stdout: bytes | None, stderr: bytes | None, clean: Callable[[str], str] = str) -> str:
    """Decode and join both streams, stdout first, with Unix line endings."""
    streams = (
        clean((stream or b"").decode("utf-8", errors="replace").replace("\r", "")).strip()
        for stream in (stdout, stderr)
    )
    return "\n".join(filter(None, streams))
