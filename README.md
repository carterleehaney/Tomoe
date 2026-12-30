## Tomoe

Tomoe is a python utility for remote administration over multiple protocols with credential fail-over across hosts.

- **WinRM** — [pypsrp](https://pypi.org/project/pypsrp/)
- **SMB** — [pypsexec](https://pypi.org/project/pypsexec/)
- **SSH** — [paramiko](https://pypi.org/project/paramiko/)

## Installation

Tomoe is now on PyPI! Installation is as easy as:

```
pipx install tomoe-exec
```

---

```PowerShell
PS C:\Users\carte\Documents\GitHub\Tomoe> tomoe winrm .\Credentials\hosts -u .\Credentials\usernames -p .\Credentials\passwords --command "whoami"

  Targets: 5 host(s)
  Credentials: 4 user(s) x 4 password(s)
  Protocol: winrm

                             Tomoe
┏━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┓
┃ Host          ┃ Status  ┃ Username      ┃ Message           ┃
┡━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━┩
│ 192.168.56.10 │ Success │ Administrator │ Command executed. │
│ 192.168.56.11 │ Success │ Administrator │ Command executed. │
│ 192.168.56.12 │ Success │ Administrator │ Command executed. │
│ 192.168.56.22 │ Success │ Administrator │ Command executed. │
│ 192.168.56.23 │ Success │ Administrator │ Command executed. │
└───────────────┴─────────┴───────────────┴───────────────────┘

Execution Results

✓ 192.168.56.11 - Success (user: Administrator)
  Output:
    north\administrator

✓ 192.168.56.23 - Success (user: Administrator)
  Output:
    braavos\administrator

✓ 192.168.56.12 - Success (user: Administrator)
  Output:
    essos\administrator

✓ 192.168.56.10 - Success (user: Administrator)
  Output:
    sevenkingdoms\administrator

✓ 192.168.56.22 - Success (user: Administrator)
  Output:
    castelblack\administrator


Summary: 5/5 hosts successful
```

## Usage

Requires **Python 3.10 or higher**. After installing, run `tomoe` or `python -m tomoe`.

```
usage: tomoe [-h] {smb,winrm,ssh} ...

Tomoe is a python utility for remote administration over multiple protocols in case of fail-over.

positional arguments:
  {smb,winrm,ssh}
    smb            SMB/PsExec remote execution (runs as NT AUTHORITY\SYSTEM)
    winrm          WinRM remote execution (PowerShell)
    ssh            SSH remote execution (Windows or Linux targets)

options:
  -h, --help       show this help message and exit

Common options (accepted by every protocol):
  IP                  target host — IP, hostname, CIDR (/24-/26),
                      dash-range (e.g. 10.0.0.1-50), or file with one per line
  -u USERNAME         username or path to file with usernames
  -d DOMAIN           domain of selected user
  -c COMMAND          command to execute        (mutually exclusive with -s)
  -s SCRIPT           local script path         (mutually exclusive with -c)
  --upload SRC DST    upload SRC to remote DST
  --download SRC DST  download remote SRC to local DST
  -a ARGS             arguments to pass to the script
  -t THREADS          maximum concurrent threads (default: 10)
  -o DIR              per-host output directory
  --json              results as JSON on stdout, progress on stderr

  --port PORT         connect to a non-standard port
  -v                  verbose status messages
  --show-failures     show failed hosts in compact-mode log

Exit status: 0 if every host succeeded, 1 if any failed, 2 for invalid usage,
130 if interrupted.

Run 'tomoe {smb,winrm,ssh} -h' for protocol-specific options.
```

## Features

#### Target Specification

Tomoe accepts targets as a positional argument. You can specify:

- **Single IP or hostname** — `192.168.1.100` or `server.example.com`
- **CIDR notation** — `192.168.1.0/24`, `/25`, or `/26` (expands to all usable host addresses)
- **IP range** — `192.168.1.1-50` (dash notation in the last octet)
- **File** — path to a file with one target per line (supports CIDR and ranges within the file)

Only `/24`, `/25`, and `/26` IPv4 subnets are accepted for CIDR expansion. A host that is listed more than once is only used once.

```PowerShell
tomoe winrm 192.168.56.0/24 -u admin -p password --command "whoami"
tomoe winrm 192.168.56.10-25 -u admin -p password --command "whoami"
```

#### Protocols

- **WinRM** — Remote PowerShell; commands and scripts run in the context of the authenticated user. Use `-i` for an interactive session on a single host, with built-in `upload <local>` and `download <remote>` commands.
- **SMB** — PsExec-style execution; commands and scripts run as `NT Authority\SYSTEM`. Supports `--shell powershell|cmd`. SMB encryption is required for commands and file transfers; use `--no-encrypt` for hosts that don't support it.
- **SSH** — Remote shell and file transfer for Windows or Linux (`--os windows|linux`). Uses Paramiko; PowerShell on Windows, bash on Linux.

#### Ports and WinRM over HTTPS

Use `--port` when a service listens somewhere else, or to go through a tunnel. It applies to every target in the run.

Use `--ssl` to reach WinRM over HTTPS (port 5986 by default). The certificate is verified. For an internal CA pass `--ca-cert FILE`; `--insecure` turns verification off, which lets anyone in the network path impersonate the host.

```
tomoe winrm hosts -u admin -p passwords --ssl --ca-cert corp-ca.pem -c "whoami"
tomoe ssh 127.0.0.1 --port 2222 -u admin --os linux -c "uptime"
```

#### Command & Script Execution

Tomoe supports command execution and script execution. When using the SMB protocol, commands and scripts run as `NT Authority\SYSTEM`.

```PowerShell
✓ 192.168.56.23 - Success (user: Administrator)
Output:
nt authority\system
```

When using the WinRM protocol option, commands and scripts run in the context of the current user.

```PowerShell
✓ 192.168.56.11 - Success (user: Administrator)
  Output:
    north\administrator
```

Arguments have a small quirk to make note of. When passing arguments to a script, please add a `=` character after your -a/--args argument. For example, the script being executed will execute a command passed to the "-Command" argument. You can wrap your arguments in either `'` or `"` characters, depending on if your arguments for the actual script require one or the other.

```PowerShell
tomoe winrm .\Credentials\hosts -u .\Credentials\usernames -p .\Credentials\passwords -s .\Scripts\Command.ps1 -a='-Command "whoami"'
```

```PowerShell
✓ 192.168.56.12 - Success (user: Administrator)
  Output:
    essos\administrator
```

Commands can contain double quotes, line breaks, and characters such as `&` or `|`:

```
tomoe smb hosts -u admin -p passwords -c 'Write-Output "free: $((Get-PSDrive C).Free)"'
```

Over SMB and Windows SSH, commands are limited to 8,191 characters after quoting. Use a script for anything longer.

#### Exit Status

A host counts as failed when the remote command exits with a non-zero code, and its output is still shown. `tomoe` itself exits with:

| Code | Meaning |
| --- | --- |
| 0 | Every host succeeded |
| 1 | At least one host failed |
| 2 | Invalid usage |
| 130 | Interrupted with Ctrl-C |

A failed PowerShell cmdlet counts as exit code 1. WinRM has no exit codes of its own, so Tomoe uses `$LASTEXITCODE` and the error stream; a script's own `exit 3` is not visible there.

#### Running as Root on Linux

Add `--sudo` to run an SSH command or script as root:

```
tomoe ssh hosts -u admin -p passwords --os linux --sudo -c "systemctl restart nginx"
```

The login password is used for sudo, or pass a different one with `--sudo-password`. With key auth and no `--sudo-password`, sudo must not require a password. The password is sent over the encrypted connection's stdin and never appears in the remote process list. The command runs with an empty stdin.

#### File Upload

Use `--upload SOURCE DEST` to copy files or directories from your machine to the remote host(s). Supported with WinRM, SMB, and SSH. SMB uses the administrative C$ share by default and is typically faster for Windows targets.

Single file:

```PowerShell
tomoe smb .\Credentials\hosts -u .\Credentials\usernames -p .\Credentials\passwords --upload .\test.txt C:\test.txt
```

```PowerShell
✓ 192.168.56.12 - Success (user: Administrator)
  Output:
    Copied test.txt (13 bytes) to \\192.168.56.12\C$\test.txt
```

Directory (recursive):

```PowerShell
tomoe smb .\Credentials\hosts -u .\Credentials\usernames -p .\Credentials\passwords --upload .\Test\ C:\
```

```PowerShell
✓ 192.168.56.22 - Success (user: Administrator)
  Output:
    Copied 2 file(s) (26 bytes) to \\192.168.56.22\C$\
```

Creating a new directory on the remote host (e.g. `C:\Test2`) works with SMB, WinRM, and SSH:

```PowerShell
tomoe winrm .\Credentials\hosts -u .\Credentials\usernames -p .\Credentials\passwords --upload .\Test\ C:\Test2
```

```PowerShell
✓ 192.168.56.23 - Success (user: Administrator)
  Output:
    Copied 2 file(s) (26 bytes) to 192.168.56.23:C:\Test2
```

#### File Download

Use `--download SOURCE DEST` to pull files or directories from the remote host(s) to your machine. Supported with WinRM, SMB, and SSH. When targeting multiple hosts, Tomoe creates per-host subdirectories under the local `DEST` so results do not overwrite each other.

```PowerShell
tomoe winrm .\Credentials\hosts -u .\Credentials\usernames -p .\Credentials\passwords --download C:\logs\app.log .\results
```

For SSH on Linux targets, use `--os linux` and remote paths as on the server (e.g. `/var/log/app.log`).

#### Output Files

Use `-o DIR` to write each host's command or script output to a file under `DIR` (e.g. `DIR\<host>.txt`).

<img width="1406" height="791" alt="image" src="https://github.com/user-attachments/assets/47e15031-5cd7-4ac7-b4af-3bcb40e060ec" />

#### JSON Output

Use `--json` to get machine-readable results. Stdout carries a single JSON document; progress and logs go to stderr, so piping is safe:

```
tomoe ssh hosts -u admin --os linux -c "df -h /" --json | jq -r '.hosts[] | select(.success | not) | .host'
```

Each entry in `hosts` has `host`, `success`, `username`, `message`, `output`, and `exit_code` (`null` when nothing ran or for file transfers). Passwords are never included.

#### Compact Mode

When Tomoe detects that there are more hosts then would be suitable for your terminal, it enters compact mode. Compact mode will show you successes directly at the bottom of the output, so you can quickly see what succeeded and what results are printed by hosts. 

<img width="1470" height="298" alt="image" src="https://github.com/user-attachments/assets/b64eabc5-3790-4ec9-bd3c-94d2684a0b43" />

<img width="463" height="630" alt="image" src="https://github.com/user-attachments/assets/f8b9ba72-6487-4c89-b1bc-645fc600c9e5" />

## Development

```
git clone https://github.com/carterleehaney/Tomoe
cd Tomoe
uv venv && uv pip install -e . --group dev
```

Run the same checks as CI:

```
uv run --no-project ruff check . && uv run --no-project ruff format --check .
uv run --no-project mypy
uv run --no-project pytest
```

The integration tests drive the real CLI against local SSH, WinRM, or SMB servers. They are skipped unless configured; see `tests/test_integration.py`.

| Module | Responsibility |
| --- | --- |
| `cli.py` | Arguments and validation |
| `targets.py` | Expanding targets and reading credential files |
| `runner.py` | Credential fail-over and concurrency |
| `protocols/base.py` | The `Session` interface, plus the transfer logic all protocols share |
| `protocols/{smb,ssh,winrm}.py` | One `Session` per protocol |
| `shell.py` | Interactive WinRM session |
| `display.py` | Live progress, results, and output files |

To add a protocol, implement `Session`, register it in `protocols/__init__.py`, and add its subcommand in `cli.py`. Raise `AuthenticationError` only when the host refuses a credential: it makes Tomoe try the next one, while any other error ends the attempt on that host.
