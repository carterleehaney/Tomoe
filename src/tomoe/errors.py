"""Errors that decide what the runner does next.

``AuthenticationError`` means "try the next credential". Every other exception
is final for the host. Protocols must therefore raise it only when the
credential itself was refused, never because some message mentions
authentication.
"""

INTERRUPTED = "Interrupted by user."


class TomoeError(Exception):
    """Base class for errors raised by Tomoe itself."""


class AuthenticationError(TomoeError):
    """The host refused this credential; another one may still work."""


class ConnectionFailed(TomoeError):
    """The host could not be reached, so no credential will work."""


class Cancelled(TomoeError):
    """The user interrupted the run."""

    def __init__(self) -> None:
        super().__init__(INTERRUPTED)
