"""What main() accepts, rejects, and hands to the runner."""

import json

import pytest

from tomoe import cli
from tomoe.errors import INTERRUPTED
from tomoe.models import Credential, Download, Execute, HostResult, Upload

LOGIN = ["-u", "admin", "-p", "pw"]


@pytest.fixture
def run(monkeypatch):
    """Run main() without a network and return the (hosts, job, threads) it built."""
    calls = []

    def run_hosts(hosts, job, view, max_workers):
        calls.append((hosts, job, max_workers))
        return [HostResult(host, True, "admin", output="out") for host in hosts]

    monkeypatch.setattr(cli, "run_hosts", run_hosts)

    def invoke(*argv):
        monkeypatch.setattr("sys.argv", ["tomoe", *argv])
        cli.main()
        return calls[-1]

    return invoke


@pytest.fixture
def rejects(run, capsys):
    def check(argv, message):
        with pytest.raises(SystemExit) as error:
            run(*argv)
        assert error.value.code == 2
        assert message in capsys.readouterr().err

    return check


@pytest.mark.parametrize("protocol", ["smb", "winrm", "ssh"])
def test_command(run, protocol):
    hosts, job, threads = run(protocol, "10.0.0.1-2", *LOGIN, "-d", "CORP", "-c", "whoami")
    assert hosts == ["10.0.0.1", "10.0.0.2"]
    assert job.protocol.name == protocol
    assert job.operation == Execute(command="whoami")
    assert job.credentials == [Credential("admin", "pw", "CORP")]
    assert (job.options.target_os, job.options.shell, job.options.encrypt) == ("windows", "powershell", True)
    assert threads == 10


def test_protocol_options(run):
    assert run("ssh", "h", *LOGIN, "-c", "x", "--os", "linux")[1].options.target_os == "linux"
    options = run("ssh", "h", *LOGIN, "-c", "x", "--os", "linux", "--sudo", "--sudo-password", "s")[1].options
    assert (options.sudo, options.sudo_password) == (True, "s")
    options = run("smb", "h", *LOGIN, "-c", "x", "--shell", "cmd", "--no-encrypt")[1].options
    assert (options.shell, options.encrypt) == ("cmd", False)


def test_ports_and_tls(run, tmp_path):
    for argv, expected in (
        (["smb"], 445),
        (["ssh"], 22),
        (["winrm"], 5985),
        (["winrm", "--ssl"], 5986),
        (["winrm", "--ssl", "--port", "443"], 443),
        (["ssh", "--port", "2222"], 2222),
    ):
        job = run(argv[0], "h", *LOGIN, "-c", "x", *argv[1:])[1]
        assert job.protocol.resolve_port(job.options) == expected
        assert job.options.verify is True
    ca = tmp_path / "ca.pem"
    ca.touch()
    assert run("winrm", "h", *LOGIN, "-c", "x", "--ssl", "--ca-cert", str(ca))[1].options.verify == str(ca)
    assert run("winrm", "h", *LOGIN, "-c", "x", "--ssl", "--insecure")[1].options.verify is False


def test_script_and_transfers(run, tmp_path):
    script = tmp_path / "s.ps1"
    script.write_text("x")
    job = run("winrm", "h", *LOGIN, "-s", str(script), "-a=-Name x")[1]
    assert job.operation == Execute(script=str(script), args="-Name x")
    assert run("smb", "h", *LOGIN, "--upload", str(script), "C:\\")[1].operation == Upload(str(script), "C:\\")
    dest = str(tmp_path / "d")
    assert run("ssh", "h", *LOGIN, "--download", "/x", dest)[1].operation == Download("/x", dest)


def test_every_username_is_paired_with_every_password(run, tmp_path):
    (tmp_path / "users").write_text("a\nb\n")
    (tmp_path / "passwords").write_text("1\n2\n")
    job = run("smb", "h", "-u", str(tmp_path / "users"), "-p", str(tmp_path / "passwords"), "-c", "x")[1]
    assert [(c.username, c.password) for c in job.credentials] == [("a", "1"), ("a", "2"), ("b", "1"), ("b", "2")]


def test_ssh_key_auth_differs_from_an_empty_password(run):
    assert run("ssh", "h", "-u", "a", "-c", "x")[1].credentials == [Credential("a", None)]
    assert run("ssh", "h", "-u", "a", "-p", "", "-c", "x")[1].credentials == [Credential("a", "")]


def test_output_directory(run, tmp_path):
    run("ssh", "h", *LOGIN, "-c", "x", "-o", str(tmp_path / "out"))
    assert (tmp_path / "out" / "h.txt").read_text() == "out"


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["smb", "h", "-u", "a", "-c", "x"], "-p/--password"),
        (["winrm", "h", "-u", "a", "-c", "x"], "-p/--password"),
        (["winrm", "h", *LOGIN, "-c", "x", "--shell", "cmd"], "unrecognized arguments"),
        (["smb", "h", *LOGIN, "-i"], "unrecognized arguments"),
        (["winrm", "h", *LOGIN, "-c", "x", "--os", "linux"], "unrecognized arguments"),
        (["ssh", "h", *LOGIN], "is required"),
        (["ssh", "h", *LOGIN, "-c", "x", "-s", "y"], "not allowed with"),
        (["ssh", "h", *LOGIN, "-c", "x", "--upload", ".", "y"], "--upload cannot be used"),
        (["ssh", "h", *LOGIN, "-c", "x", "--download", "y", "."], "--download cannot be used"),
        (["ssh", "h", *LOGIN, "--upload", "/no/such/file", "y"], "local source not found"),
        (["ssh", "h", *LOGIN, "--download", "y", "/no/such/dir/y"], "parent directory not found"),
        (["ssh", "h", *LOGIN, "-s", "/no/such/script"], "local script not found"),
        (["ssh", "h", *LOGIN, "-c", "x", "--sudo"], "--sudo requires --os linux"),
        (["ssh", "h", *LOGIN, "--os", "linux", "--upload", ".", "y", "--sudo"], "only applies to --command"),
        (["ssh", "h", *LOGIN, "--os", "linux", "-c", "x", "--sudo-password", "y"], "requires --sudo"),
        (["smb", "h", *LOGIN, "-c", "x", "--sudo"], "unrecognized arguments"),
        (["ssh", "h", *LOGIN, "-c", "x", "--port", "65536"], "must be between 1 and 65535"),
        (["winrm", "h", *LOGIN, "-c", "x", "--insecure"], "require --ssl"),
        (["winrm", "h", *LOGIN, "-c", "x", "--ssl", "--ca-cert", "/no/such/ca"], "CA certificate not found"),
        (["winrm", "h", *LOGIN, "-c", "x", "--ssl", "--ca-cert", "x", "--insecure"], "not allowed with"),
        (["winrm", "h", *LOGIN, "-i", "-c", "x"], "--interactive cannot be combined"),
        (["winrm", "h", *LOGIN, "-i", "--json"], "--interactive cannot be combined with --json"),
        (["winrm", "10.0.0.1-2", *LOGIN, "-i"], "requires a single target host"),
        (["ssh", "10.0.0.0/8", *LOGIN, "-c", "x"], "only /24, /25, and /26"),
        (["ssh", "h", *LOGIN, "-c", "x", "-t", "0"], "must be at least 1"),
    ],
)
def test_invalid_usage(rejects, argv, message):
    rejects(argv, message)


def test_json_is_the_only_thing_on_stdout(run, monkeypatch, capsys, tmp_path):
    results = [
        HostResult("a", True, "admin", "Command executed successfully.", "né [red]x[/red]\n:smile:", 0),
        HostResult("b", False, "admin", "Exited with code 3.", "disk full", 3),
    ]
    monkeypatch.setattr(cli, "run_hosts", lambda *args, **kwargs: results)
    monkeypatch.setattr("sys.argv", ["tomoe", "ssh", "a", *LOGIN, "-c", "x", "--json", "-v", "-o", str(tmp_path / "o")])
    with pytest.raises(SystemExit) as error:
        cli.main()
    assert error.value.code == 1
    stdout, stderr = capsys.readouterr()
    assert json.loads(stdout) == {
        "protocol": "ssh",
        "operation": "execute",
        "succeeded": 1,
        "failed": 1,
        "hosts": [
            {
                "host": "a",
                "success": True,
                "username": "admin",
                "message": "Command executed successfully.",
                "output": "né [red]x[/red]\n:smile:",
                "exit_code": 0,
            },
            {
                "host": "b",
                "success": False,
                "username": "admin",
                "message": "Exited with code 3.",
                "output": "disk full",
                "exit_code": 3,
            },
        ],
    }
    assert "Targets: 1 host(s)" in stderr
    assert "Wrote 2 file(s)" in stderr
    assert "pw" not in stdout


@pytest.mark.parametrize(
    ("results", "status"),
    [
        ([HostResult("a", True), HostResult("b", True)], 0),
        ([HostResult("a", True), HostResult("b", False, message="Exited with code 3.")], 1),
        (
            [HostResult("a", False, message="Port 22 not reachable on a"), HostResult("b", False, message=INTERRUPTED)],
            130,
        ),
    ],
)
def test_exit_status(run, monkeypatch, results, status):
    """Regression: tomoe exited 0 even when every host failed."""
    monkeypatch.setattr(cli, "run_hosts", lambda *args, **kwargs: results)
    monkeypatch.setattr("sys.argv", ["tomoe", "ssh", "h", *LOGIN, "-c", "x"])
    if status == 0:
        cli.main()
    else:
        with pytest.raises(SystemExit) as error:
            cli.main()
        assert error.value.code == status


@pytest.mark.parametrize("option", ["hosts", "usernames", "passwords"])
def test_empty_files_are_rejected(rejects, tmp_path, option):
    empty = tmp_path / "empty"
    empty.write_text("\n  \n")
    values = {"hosts": "h", "usernames": "u", "passwords": "p", option: str(empty)}
    argv = ["ssh", values["hosts"], "-u", values["usernames"], "-p", values["passwords"], "-c", "x"]
    rejects(argv, f"no {option} found")
