"""Terminal output: the live progress view, the results, and output files."""

from __future__ import annotations

import json
import logging
import os
import sys
from collections import Counter, deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from threading import Lock

from rich.console import Console, Group, RenderableType
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from tomoe.models import HostResult, HostStatus, Status

TABLE_OVERHEAD = 7  # title, header, and borders around the per-host rows
BAR_WIDTH = 30
RECENT_COMPLETIONS = 8

STATUS_LABELS: dict[Status, str] = {
    "pending": "[dim]Pending[/dim]",
    "trying": "[yellow]Trying...[/yellow]",
    "success": "[green]Success[/green]",
    "failed": "[red]Failed[/red]",
}

LOG_STYLES = {
    logging.WARNING: "yellow",
    logging.ERROR: "red",
    logging.CRITICAL: "bold red",
}


def force_utf8_output() -> None:
    """Emit UTF-8 whatever the locale, so status glyphs never crash a run.

    Redirected output on Windows defaults to cp1252, which cannot encode them.
    Must run before a Console is created.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass  # captured or already wrapped


class LiveLogHandler(logging.Handler):
    """Print log records above the live view instead of through it."""

    def __init__(self, console: Console) -> None:
        super().__init__()
        self.console = console

    def emit(self, record: logging.LogRecord) -> None:
        try:
            style = LOG_STYLES.get(record.levelno, "dim")
            self.console.print(Text(f"  {self.format(record)}", style=style))
        except Exception:
            self.handleError(record)


@contextmanager
def _logging_through(console: Console) -> Iterator[None]:
    """Route the root logger to ``console``, keeping its current format."""
    root = logging.getLogger()
    original = root.handlers[:]
    handler = LiveLogHandler(console)
    if original:
        handler.setFormatter(original[0].formatter)
    root.handlers = [handler]
    try:
        yield
    finally:
        root.handlers = original


class ProgressView:
    """Thread-safe per-host state and its live rendering.

    Shows a table when every host fits on screen, otherwise a progress bar with
    the most recent completions.
    """

    def __init__(self, hosts: list[str], console: Console, show_failures: bool = False) -> None:
        self.console = console
        self.compact = len(hosts) + TABLE_OVERHEAD > console.size.height
        self._show_failures = show_failures
        self._statuses = {host: HostStatus(host) for host in hosts}
        self._recent: deque[Text] = deque(maxlen=RECENT_COMPLETIONS)
        self._lock = Lock()

    @contextmanager
    def live(self) -> Iterator[None]:
        with (
            Live(get_renderable=self.render, console=self.console, refresh_per_second=4),
            _logging_through(self.console),
        ):
            yield

    def update(self, host: str, status: Status, user: str = "-", message: str = "") -> None:
        with self._lock:
            self._statuses[host] = HostStatus(host, status, user, message)

    def completed(self, result: HostResult) -> None:
        if result.success:
            line = (
                f"  [green]✓[/green] [cyan]{escape(result.host)}[/cyan] "
                f"[dim](user: {escape(str(result.username))})[/dim]"
            )
        elif self._show_failures:
            line = f"  [red]✗[/red] [cyan]{escape(result.host)}[/cyan] [dim]{escape(result.message[:60])}[/dim]"
        else:
            return
        with self._lock:
            self._recent.append(Text.from_markup(line))

    def render(self) -> RenderableType:
        with self._lock:
            statuses = list(self._statuses.values())
            recent = list(self._recent)
        if self.compact:
            return Group(*recent, self._panel(statuses))
        return self._table(statuses)

    @staticmethod
    def _table(statuses: list[HostStatus]) -> Table:
        table = Table(title="Tomoe")
        table.add_column("Host", style="cyan", no_wrap=True)
        table.add_column("Status", style="bold")
        table.add_column("Username", style="magenta")
        table.add_column("Message", style="dim")
        for status in statuses:
            table.add_row(
                escape(status.host),
                STATUS_LABELS[status.status],
                escape(status.current_user),
                escape(status.message),
            )
        return table

    @staticmethod
    def _panel(statuses: list[HostStatus]) -> Panel:
        counts = Counter(status.status for status in statuses)
        finished = counts["success"] + counts["failed"]
        filled = finished * BAR_WIDTH // len(statuses)
        summary = (
            f"  [green]{'█' * filled}[/green][dim]{'░' * (BAR_WIDTH - filled)}[/dim]"
            f"  [{finished}/{len(statuses)}]  "
            f"[green]{counts['success']} success[/green] · "
            f"[red]{counts['failed']} failed[/red] · "
            f"[yellow]{counts['trying']} active[/yellow] · "
            f"[dim]{counts['pending']} pending[/dim]"
        )
        return Panel(Group("", Text.from_markup(summary), ""), title="Tomoe", border_style="bold")


def print_results(results: list[HostResult], console: Console) -> None:
    """Print failures, then the output of every host that ran, then a summary."""
    successes = [result for result in results if result.success]
    failures = [result for result in results if not result.success]
    console.print("\nExecution Results\n")

    if failures:
        console.print(f"[red]Failed ({len(failures)}):[/red]")
        for result in failures:
            console.print(f"  [red]✗[/red] [cyan]{escape(result.host)}[/cyan] [dim]{escape(result.message)}[/dim]")
        console.print()

    for result in [*(failure for failure in failures if failure.output), *successes]:
        mark = "[green]✓[/green]" if result.success else "[red]✗[/red]"
        verdict = "Success" if result.success else f"Failed, exit code {result.exit_code}"
        console.print(f"{mark} [cyan]{escape(result.host)}[/cyan] - {verdict} (user: {escape(str(result.username))})")
        if result.output:
            console.print("  [dim]Output:[/dim]")
            for line in result.output.strip().split("\n"):
                # Remote text is data, so print it verbatim. Rich's highlighter
                # would also take quadratic time on long lines.
                console.print(f"    {line}", markup=False, emoji=False, highlight=False, soft_wrap=True)
            console.print()

    summary = f"\n[bold]Summary:[/bold] {len(successes)}/{len(results)} hosts successful"
    if failures:
        summary += f" ([red]{len(failures)} failed[/red])"
    console.print(summary)


def print_json(results: list[HostResult], protocol: str, operation: str) -> None:
    """Write one JSON document to stdout. Everything else goes to stderr."""
    document = {
        "protocol": protocol,
        "operation": operation,
        "succeeded": sum(result.success for result in results),
        "failed": sum(not result.success for result in results),
        "hosts": [asdict(result) for result in results],
    }
    json.dump(document, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


def write_output_files(results: list[HostResult], output_dir: str, console: Console) -> None:
    """Write the output of every host that ran to ``<output_dir>/<host>.txt``."""
    os.makedirs(output_dir, exist_ok=True)
    written = 0
    for result in results:
        if result.output:
            with open(os.path.join(output_dir, f"{result.host}.txt"), "w", encoding="utf-8") as file:
                file.write(result.output)
            written += 1
    console.print(f"[bold]Output:[/bold] Wrote {written} file(s) to {escape(output_dir)}/")
