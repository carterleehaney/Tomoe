"""Command-line interface."""

from __future__ import annotations

import argparse
import logging
import os

from rich.console import Console

from tomoe.display import ProgressView, force_utf8_output, print_json, print_results, write_output_files
from tomoe.errors import INTERRUPTED
from tomoe.models import Credential, Download, Execute, HostResult, Operation, Options, Upload
from tomoe.protocols import PROTOCOLS
from tomoe.runner import Job, run_hosts
from tomoe.targets import read_entries, resolve_targets


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def port_number(value: str) -> int:
    number = int(value)
    if not 1 <= number <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return number


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level parser with one subparser per protocol.

    Common options live on a hidden parent parser that each subparser inherits.
    Protocol-specific flags (--shell/--no-encrypt for smb, -i for winrm, --os for
    ssh) are registered only on their owning subparser, so argparse rejects them
    on the wrong protocol at parse time.
    """
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument(
        "target", metavar="IP", help="target host IP/hostname or path to file with targets (one per line)"
    )
    shared.add_argument("-d", "--domain", default="", help="domain of selected user")
    shared.add_argument(
        "-u", "--username", required=True, help="username or path to file with usernames (one per line)"
    )

    exec_group = shared.add_mutually_exclusive_group(required=False)
    exec_group.add_argument("-s", "--script", help="local path to a script to execute on the remote host")
    exec_group.add_argument("-c", "--command", help="command to execute on the remote host")

    transfer_group = shared.add_mutually_exclusive_group(required=False)
    transfer_group.add_argument(
        "--upload", nargs=2, metavar=("SOURCE", "DEST"), help="upload local SOURCE to remote DEST"
    )
    transfer_group.add_argument(
        "--download", nargs=2, metavar=("SOURCE", "DEST"), help="download remote SOURCE to local DEST"
    )

    shared.add_argument("-a", "--args", default="", help="arguments to pass to the script")
    shared.add_argument("-v", "--verbose", action="store_true", help="show verbose status messages")
    shared.add_argument(
        "--show-failures", action="store_true", help="show failed hosts in the compact-mode completion log"
    )
    shared.add_argument(
        "-t", "--threads", type=positive_int, default=10, help="maximum concurrent threads (default: 10)"
    )
    shared.add_argument("-o", "--output", metavar="DIR", help="output directory to create for per-host result files")
    shared.add_argument("--json", action="store_true", help="print results as JSON on stdout and progress on stderr")
    shared.add_argument(
        "--port", type=port_number, help="port to connect to (default: 445 smb, 22 ssh, 5985 winrm, 5986 winrm --ssl)"
    )

    epilog = (
        "Common options (accepted by every protocol):\n"
        "  IP                  target host — IP, hostname, CIDR (/24-/26),\n"
        "                      dash-range (e.g. 10.0.0.1-50), or file with one per line\n"
        "  -u USERNAME         username or path to file with usernames\n"
        "  -d DOMAIN           domain of selected user\n"
        "  -c COMMAND          command to execute        (mutually exclusive with -s)\n"
        "  -s SCRIPT           local script path         (mutually exclusive with -c)\n"
        "  --upload SRC DST    upload SRC to remote DST\n"
        "  --download SRC DST  download remote SRC to local DST\n"
        "  -a ARGS             arguments to pass to the script\n"
        "  -t THREADS          maximum concurrent threads (default: 10)\n"
        "  -o DIR              per-host output directory\n"
        "  --json              results as JSON on stdout, progress on stderr\n"
        "  --port PORT         connect to a non-standard port\n"
        "  -v                  verbose status messages\n"
        "  --show-failures     show failed hosts in compact-mode log\n"
        "\n"
        "Exit status: 0 if every host succeeded, 1 if any failed, 2 for invalid usage,\n"
        "130 if interrupted.\n"
        "\n"
        "Run 'tomoe {smb,winrm,ssh} -h' for protocol-specific options."
    )

    parser = argparse.ArgumentParser(
        prog="tomoe",
        description="Tomoe is a python utility for remote administration over multiple protocols in case of fail-over.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="protocol", required=True, metavar="{smb,winrm,ssh}")

    smb_parser = subparsers.add_parser(
        "smb", parents=[shared], help="SMB/PsExec remote execution (runs as NT AUTHORITY\\SYSTEM)"
    )
    smb_parser.add_argument(
        "-p", "--password", required=True, help="password or path to file with passwords (one per line)"
    )
    smb_parser.add_argument(
        "--shell",
        choices=["powershell", "cmd"],
        default="powershell",
        help="shell type for SMB protocol (default: powershell)",
    )
    smb_parser.add_argument(
        "--no-encrypt",
        dest="encrypt",
        action="store_false",
        default=True,
        help="disable SMB encryption (encryption is enabled by default)",
    )
    smb_parser.set_defaults(sudo=False, sudo_password=None, target_os="windows", interactive=False)
    smb_parser.set_defaults(ssl=False, ca_cert=None, insecure=False, target_os="windows", interactive=False)

    winrm_parser = subparsers.add_parser("winrm", parents=[shared], help="WinRM remote execution (PowerShell)")
    winrm_parser.add_argument(
        "-p", "--password", required=True, help="password or path to file with passwords (one per line)"
    )
    winrm_parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="drop into an interactive PowerShell session on the remote host (single host only)",
    )
    winrm_parser.set_defaults(sudo=False, sudo_password=None, target_os="windows", shell="powershell", encrypt=True)
    winrm_parser.add_argument("--ssl", action="store_true", help="connect over HTTPS")
    trust = winrm_parser.add_mutually_exclusive_group()
    trust.add_argument("--ca-cert", metavar="FILE", help="trust certificates signed by this CA (PEM), with --ssl")
    trust.add_argument("--insecure", action="store_true", help="do not verify the certificate, with --ssl")
    winrm_parser.set_defaults(target_os="windows", shell="powershell", encrypt=True)

    ssh_parser = subparsers.add_parser("ssh", parents=[shared], help="SSH remote execution (Windows or Linux targets)")
    ssh_parser.add_argument(
        "-p",
        "--password",
        default=None,
        help="password or path to file with passwords (one per line). "
        "Optional: if omitted, SSH key-based auth is used (agent + ~/.ssh/ keys).",
    )
    ssh_parser.add_argument(
        "--os",
        choices=["windows", "linux"],
        default="windows",
        dest="target_os",
        help="target host OS (default: windows)",
    )
    ssh_parser.add_argument(
        "--sudo", action="store_true", help="run the command or script as root with sudo (requires --os linux)"
    )
    ssh_parser.add_argument(
        "--sudo-password",
        help="password for sudo (default: the login password; with key auth, passwordless sudo is expected)",
    )
    ssh_parser.set_defaults(shell="powershell", encrypt=True, interactive=False)
    ssh_parser.set_defaults(
        ssl=False, ca_cert=None, insecure=False, shell="powershell", encrypt=True, interactive=False
    )

    return parser


def parse_operation(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Operation | None:
    """Validate the requested action. ``None`` means an interactive shell."""
    executing = args.command or args.script
    if args.interactive:
        if executing or args.upload or args.download:
            parser.error("--interactive cannot be combined with --command, --script, --upload, or --download")
        if args.json:
            parser.error("--interactive cannot be combined with --json")
        return None
    if args.sudo_password is not None and not args.sudo:
        parser.error("--sudo-password requires --sudo")
    if args.sudo and args.target_os != "linux":
        parser.error("--sudo requires --os linux")
    if args.sudo and not executing:
        parser.error("--sudo only applies to --command and --script")
    if args.upload:
        if executing:
            parser.error("--upload cannot be used with --script or --command")
        source, dest = args.upload
        if not os.path.exists(source):
            parser.error(f"local source not found: {source}")
        return Upload(source, dest)
    if args.download:
        if executing:
            parser.error("--download cannot be used with --script or --command")
        source, dest = args.download
        parent = os.path.dirname(os.path.abspath(dest))
        if not os.path.exists(parent):
            parser.error(f"local destination parent directory not found: {parent}")
        return Download(source, dest)
    if not executing:
        parser.error("either --script, --command, --upload, --download, or --interactive is required")
    if args.script and not os.path.isfile(args.script):
        parser.error(f"local script not found: {args.script}")
    return Execute(command=args.command, script=args.script, args=args.args)


def parse_options(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Options:
    if (args.ca_cert or args.insecure) and not args.ssl:
        parser.error("--ca-cert and --insecure require --ssl")
    if args.ca_cert and not os.path.isfile(args.ca_cert):
        parser.error(f"CA certificate not found: {args.ca_cert}")
    return Options(
        target_os=args.target_os,
        shell=args.shell,
        encrypt=args.encrypt,
        sudo=args.sudo,
        sudo_password=args.sudo_password,
        port=args.port,
        ssl=args.ssl,
        verify=args.ca_cert or not args.insecure,
    )


def read_required(parser: argparse.ArgumentParser, kind: str, value: str) -> list[str]:
    entries = read_entries(value)
    if not entries:
        parser.error(f"no {kind} found in '{value}' (file is empty or contains only whitespace)")
    return entries


def print_plan(
    console: Console,
    args: argparse.Namespace,
    hosts: int,
    users: int,
    passwords: int,
    operation: Operation | None,
) -> None:
    secret = "SSH key auth" if args.password is None else f"{passwords} password(s)"
    console.print()
    console.print(f"  Targets: {hosts} host(s)")
    console.print(f"  Credentials: {users} user(s) x {secret}")
    console.print(f"  Protocol: {args.protocol}")
    if isinstance(operation, (Upload, Download)):
        verb = type(operation).__name__
        console.print(f"  Operation: {verb} {operation.source} -> {operation.dest}", markup=False)
        if isinstance(operation, Download) and hosts > 1:
            console.print(f"  Note: Per-host subdirectories will be created under {operation.dest}", markup=False)
    console.print()


def exit_status(results: list[HostResult]) -> int:
    """0 if every host succeeded, 1 if any failed, 130 after Ctrl-C.

    argparse already uses 2 for invalid usage.
    """
    if any(result.message == INTERRUPTED for result in results):
        return 130
    return 0 if all(result.success for result in results) else 1


def main() -> None:
    force_utf8_output()
    parser = build_parser()
    args = parser.parse_args()
    operation = parse_operation(parser, args)
    options = parse_options(parser, args)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.CRITICAL)

    try:
        hosts = resolve_targets(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    if not hosts:
        parser.error(f"no hosts found in '{args.target}' (file is empty or contains only whitespace)")
    if args.interactive and len(hosts) > 1:
        parser.error(f"--interactive requires a single target host (got {len(hosts)})")

    usernames = read_required(parser, "usernames", args.username)
    # Only ssh allows no password, which means key auth. "" is a real password.
    passwords: list[str | None] = [None]
    if args.password is not None:
        passwords = [*read_required(parser, "passwords", args.password)]
    credentials = [Credential(username, password, args.domain) for username in usernames for password in passwords]

    console = Console(stderr=args.json)
    print_plan(console, args, len(hosts), len(usernames), len(passwords), operation)

    if operation is None:
        # Imported on demand: loading readline can print to a redirected stdout.
        from tomoe.shell import run_interactive_shell

        raise SystemExit(run_interactive_shell(hosts[0], credentials, options, console))

    job = Job(
        protocol=PROTOCOLS[args.protocol],
        credentials=credentials,
        operation=operation,
        options=options,
    )
    view = ProgressView(hosts, console, show_failures=args.show_failures or args.verbose)
    results = run_hosts(hosts, job, view, max_workers=args.threads)
    if args.json:
        print_json(results, args.protocol, type(operation).__name__.lower())
    else:
        print_results(results, console)
    if args.output:
        write_output_files(results, args.output, console)
    if status := exit_status(results):
        raise SystemExit(status)
