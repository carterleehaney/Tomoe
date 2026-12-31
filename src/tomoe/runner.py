"""Credential fail-over on each host, and concurrency across hosts."""

from __future__ import annotations

import logging
import os
import queue
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from threading import Event, Thread

from tomoe.display import ProgressView
from tomoe.errors import INTERRUPTED, AuthenticationError, Cancelled, ConnectionFailed
from tomoe.models import Credential, Download, HostResult, Operation, Options, Status
from tomoe.protocols import Session

log = logging.getLogger(__name__)

PORT_CHECK_TIMEOUT = 5
SHUTDOWN_GRACE = 10  # seconds that running hosts get to clean up after Ctrl-C

StatusCallback = Callable[[Status, str, str], None]


@dataclass(frozen=True)
class Job:
    """What to do on every host."""

    protocol: type[Session]
    credentials: list[Credential]
    operation: Operation
    options: Options = field(default_factory=Options)


def check_port(host: str, port: int) -> None:
    """Fail fast when a host is down instead of waiting for protocol timeouts."""
    try:
        socket.create_connection((host, port), timeout=PORT_CHECK_TIMEOUT).close()
    except OSError as exc:
        raise ConnectionFailed(f"Port {port} not reachable on {host}") from exc


def run_host(host: str, job: Job, update: StatusCallback, cancelled: Event) -> HostResult:
    """Try each credential until one is accepted, then run the operation once."""
    update("trying", "-", "Starting...")
    username: str | None = None
    try:
        check_port(host, job.protocol.resolve_port(job.options))
        for credential in job.credentials:
            if cancelled.is_set():
                raise Cancelled
            user = username = credential.username
            update("trying", user, "Authenticating...")

            def report(message: str, user: str = user) -> None:
                update("trying", user, message)

            try:
                with job.protocol(host, credential, job.options, report, cancelled) as session:
                    outcome = session.perform(job.operation)
            except AuthenticationError as exc:
                log.info("%s", exc)
                update("trying", user, "Authentication failed, trying next.")
                continue
            if outcome.exit_code:
                message = f"Exited with code {outcome.exit_code}."
                update("failed", user, message)
                return HostResult(host, False, user, message, outcome.output, outcome.exit_code)
            done = job.operation.done
            update("success", user, f"{done}.")
            return HostResult(host, True, user, f"{done} successfully.", outcome.output, outcome.exit_code)
    except Exception as exc:
        log.info("%s failed", host, exc_info=not isinstance(exc, (Cancelled, ConnectionFailed)))
        message = str(exc) or type(exc).__name__
        update("failed", username or "-", message[:50])
        return HostResult(host, False, username, message)
    update("failed", "-", "Invalid credentials.")
    return HostResult(host, False, message="Invalid credentials.")


def for_host(operation: Operation, host: str, host_count: int) -> Operation:
    """Give each host its own download directory so results don't collide."""
    if isinstance(operation, Download) and host_count > 1:
        dest = os.path.join(operation.dest, host)
        os.makedirs(dest, exist_ok=True)
        return replace(operation, dest=dest)
    return operation


def run_hosts(hosts: list[str], job: Job, view: ProgressView, max_workers: int = 10) -> list[HostResult]:
    """Run ``job`` on all hosts at once and return results as they finished.

    ``hosts`` must be unique. Ctrl-C stops new work, gives running hosts a
    moment to clean up, and reports whatever did not finish as failed.
    """
    pending: queue.SimpleQueue[str] = queue.SimpleQueue()
    finished: queue.SimpleQueue[HostResult] = queue.SimpleQueue()
    cancelled = Event()
    for host in hosts:
        pending.put(host)

    def worker() -> None:
        while not cancelled.is_set():
            try:
                host = pending.get_nowait()
            except queue.Empty:
                return

            def update(status: Status, user: str, message: str, host: str = host) -> None:
                view.update(host, status, user, message)

            try:
                host_job = replace(job, operation=for_host(job.operation, host, len(hosts)))
                finished.put(run_host(host, host_job, update, cancelled))
            except Exception as exc:
                update("failed", "-", f"Unexpected error: {exc}"[:50])
                finished.put(HostResult(host, False, message=f"Unexpected error: {exc}"))

    results: dict[str, HostResult] = {}

    def collect(timeout: float) -> None:
        try:
            result = finished.get(timeout=timeout)
        except queue.Empty:
            return
        results[result.host] = result
        view.completed(result)

    # Daemon threads: a second Ctrl-C must be able to exit past a stuck host.
    workers = [Thread(target=worker, daemon=True) for _ in range(min(max_workers, len(hosts)))]
    with view.live():
        for thread in workers:
            thread.start()
        try:
            while len(results) < len(hosts):
                collect(timeout=0.25)  # a plain get() would block Ctrl-C on Windows
        except KeyboardInterrupt:
            cancelled.set()
            deadline = time.monotonic() + SHUTDOWN_GRACE
            while any(thread.is_alive() for thread in workers) and time.monotonic() < deadline:
                collect(timeout=0.25)
            while not finished.empty():
                collect(timeout=0)
            for host in hosts:
                if host not in results:
                    view.update(host, "failed", message=INTERRUPTED)
                    results[host] = HostResult(host, False, message=INTERRUPTED)
    return list(results.values())
