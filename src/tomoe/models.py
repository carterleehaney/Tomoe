"""Plain data shared by the CLI, the runner, and the protocols."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal

Status = Literal["pending", "trying", "success", "failed"]


@dataclass(frozen=True)
class Credential:
    """One username/password pair. ``password=None`` means SSH key auth."""

    username: str
    password: str | None = None
    domain: str = ""

    @property
    def qualified(self) -> str:
        r"""``DOMAIN\user``. A domain typed in the username wins over ``-d``."""
        if self.domain and "\\" not in self.username:
            return f"{self.domain}\\{self.username}"
        return self.username


@dataclass(frozen=True)
class Options:
    """Protocol-specific switches. Each protocol reads the ones it supports."""

    target_os: str = "windows"
    shell: str = "powershell"
    encrypt: bool = True
    sudo: bool = False
    sudo_password: str | None = field(default=None, repr=False)
    port: int | None = None  # None means the protocol's default
    ssl: bool = False
    verify: bool | str = True  # or the path of a CA bundle


@dataclass(frozen=True)
class Execute:
    """Run a command, or upload and run a local script."""

    command: str | None = None
    script: str | None = None
    args: str = ""
    done: ClassVar[str] = "Command executed"


@dataclass(frozen=True)
class Upload:
    source: str
    dest: str
    done: ClassVar[str] = "File uploaded"


@dataclass(frozen=True)
class Download:
    source: str
    dest: str
    done: ClassVar[str] = "File downloaded"


Operation = Execute | Upload | Download


@dataclass(frozen=True)
class Outcome:
    """What an operation produced. File transfers have no exit code."""

    output: str
    exit_code: int | None = None


@dataclass
class HostResult:
    """Final outcome for one host."""

    host: str
    success: bool
    username: str | None = None
    message: str = ""
    output: str = ""
    exit_code: int | None = None


@dataclass
class HostStatus:
    """What the live display shows for one host."""

    host: str
    status: Status = "pending"
    current_user: str = "-"
    message: str = "Waiting..."
