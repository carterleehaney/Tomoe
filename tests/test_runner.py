"""Credential fail-over and concurrency, with a fake protocol."""

import io
import queue
import socket
import threading

import pytest
from rich.console import Console

from tomoe import runner
from tomoe.display import ProgressView
from tomoe.errors import ConnectionFailed
from tomoe.models import Credential, Download, Execute, Options, Outcome
from tomoe.runner import Job, run_host, run_hosts

COMMAND = Execute(command="whoami")


def credentials(*passwords):
    return [Credential("admin", password) for password in passwords]


def one_host(job, host="h"):
    return run_host(host, job, lambda *status: None, threading.Event())


def all_hosts(hosts, job, **kwargs):
    return run_hosts(hosts, job, ProgressView(hosts, Console(file=io.StringIO())), **kwargs)


def test_stops_at_the_first_accepted_credential(fake):
    result = one_host(Job(fake, credentials("bad", "good", "unused"), COMMAND))
    assert (result.success, result.username, result.output) == (True, "admin", "ran on h")
    assert [password for *_, password in fake.attempts] == ["bad", "good"]


def test_all_credentials_refused(fake):
    result = one_host(Job(fake, credentials("bad", "worse"), COMMAND))
    assert (result.success, result.message) == (False, "Invalid credentials.")
    assert len(fake.attempts) == 2


@pytest.mark.parametrize("message", ["authentication.log not found", "error 401", "access is denied", "rejected"])
def test_failures_that_mention_authentication_do_not_burn_credentials(fake, message):
    """Regression: matching on message text retried every password and then
    reported 'Invalid credentials'."""

    def fail(session):
        raise RuntimeError(message)

    fake.on_execute = staticmethod(fail)
    result = one_host(Job(fake, credentials("good", "other"), COMMAND))
    assert (result.success, result.message) == (False, message)
    assert len(fake.attempts) == 1


def test_a_failing_command_fails_the_host_but_keeps_its_output(fake):
    fake.on_execute = staticmethod(lambda session: Outcome("disk full", 3))
    result = one_host(Job(fake, credentials("good", "other"), COMMAND))
    assert (result.success, result.exit_code, result.output) == (False, 3, "disk full")
    assert result.message == "Exited with code 3."
    assert len(fake.attempts) == 1  # the credential worked, so don't try another


def test_unreachable_host_tries_no_credentials(fake, monkeypatch):
    def refuse(host, port):
        raise ConnectionFailed(f"Port {port} not reachable on {host}")

    monkeypatch.setattr(runner, "check_port", refuse)
    result = one_host(Job(fake, credentials("good"), COMMAND), host="srv401")
    assert result.message == "Port 1 not reachable on srv401"
    assert fake.attempts == []


def test_custom_port_is_the_one_checked(fake, monkeypatch):
    checked = []
    monkeypatch.setattr(runner, "check_port", lambda host, port: checked.append(port))
    one_host(Job(fake, credentials("good"), COMMAND))
    one_host(Job(fake, credentials("good"), COMMAND, Options(port=2222)))
    assert checked == [1, 2222]


def test_check_port_against_a_real_socket():
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        runner.check_port("127.0.0.1", port)
    with pytest.raises(ConnectionFailed, match=f"Port {port} not reachable"):
        runner.check_port("127.0.0.1", port)


def test_one_bad_host_does_not_affect_the_others(fake):
    def run(session):
        if session.host == "h3":
            raise RuntimeError("boom")
        return session.host

    fake.on_execute = staticmethod(run)
    hosts = [f"h{number}" for number in range(25)]
    results = {result.host: result for result in all_hosts(hosts, Job(fake, credentials("good"), COMMAND))}
    assert set(results) == set(hosts)
    assert {host for host, result in results.items() if not result.success} == {"h3"}
    assert all(result.output == host for host, result in results.items() if result.success)


def test_thread_limit_is_reached_but_not_exceeded(fake):
    meeting = threading.Barrier(3, timeout=10)
    active, peak, lock = 0, 0, threading.Lock()

    def run(session):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        meeting.wait()  # only passes if three hosts really run at once
        with lock:
            active -= 1
        return ""

    fake.on_execute = staticmethod(run)
    results = all_hosts([f"h{n}" for n in range(9)], Job(fake, credentials("good"), COMMAND), max_workers=3)
    assert all(result.success for result in results)
    assert peak == 3


def test_downloads_from_several_hosts_are_kept_apart(fake, tree, tmp_path):
    fake("h", Credential("u", "good")).upload(str(tree), "C:\\logs")
    job = Job(fake, credentials("good"), Download("C:\\logs\\a.txt", str(tmp_path / "out")))
    all_hosts(["h1", "h2"], job)
    assert (tmp_path / "out" / "h1" / "a.txt").exists()
    assert (tmp_path / "out" / "h2" / "a.txt").exists()

    all_hosts(["h1"], Job(fake, credentials("good"), Download("C:\\logs\\a.txt", str(tmp_path / "single.txt"))))
    assert (tmp_path / "single.txt").is_file()


def test_ctrl_c_lets_hosts_clean_up_and_reports_every_host(fake, monkeypatch):
    started = threading.Event()
    cleaned_up = []

    class InterruptedQueue(queue.SimpleQueue):
        def get(self, block=True, timeout=None):
            if started.is_set() and not interrupted.is_set():
                interrupted.set()
                raise KeyboardInterrupt
            return super().get(block, timeout)

    def run(session):
        started.set()
        assert session.cancelled.wait(10)
        cleaned_up.append(session.host)
        session.check_cancelled()

    interrupted = threading.Event()
    monkeypatch.setattr(runner.queue, "SimpleQueue", InterruptedQueue)
    fake.on_execute = staticmethod(run)
    results = all_hosts(["h1", "h2", "h3"], Job(fake, credentials("good"), COMMAND), max_workers=1)
    assert cleaned_up == ["h1"]
    assert {result.host: result.message for result in results} == dict.fromkeys(
        ["h1", "h2", "h3"], "Interrupted by user."
    )
