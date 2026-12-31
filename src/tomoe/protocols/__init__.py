"""Protocol registry. Adding a protocol means adding a Session here."""

from tomoe.protocols.base import Session
from tomoe.protocols.smb import SMBSession
from tomoe.protocols.ssh import SSHSession
from tomoe.protocols.winrm import WinRMSession

PROTOCOLS: dict[str, type[Session]] = {session.name: session for session in (SMBSession, WinRMSession, SSHSession)}

__all__ = ["PROTOCOLS", "SMBSession", "SSHSession", "Session", "WinRMSession"]
