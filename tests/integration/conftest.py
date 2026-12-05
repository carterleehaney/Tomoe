"""Shared fixtures/helpers for the live loopback integration tests.

Each protocol's tests are skipped unless the corresponding loopback target has
been configured via environment variables (the CI workflow sets these up per
runner OS). This keeps `pytest` green on a developer machine with no servers
running, while exercising real connections in CI.

Environment variables:
  SSH:
    TOMOE_IT_SSH_HOST      (default 127.0.0.1)
    TOMOE_IT_SSH_USER      (required to enable SSH tests)
    TOMOE_IT_SSH_PASSWORD  (optional; omit to use key-based auth)
    TOMOE_IT_SSH_OS        (linux|windows, default linux)
  WinRM:
    TOMOE_IT_WINRM_HOST / _USER / _PASSWORD   (all required to enable)
  SMB:
    TOMOE_IT_SMB_HOST / _USER / _PASSWORD     (all required to enable)
    TOMOE_IT_SMB_TMP      (remote dir for transfers, default C:\\Windows\\Temp)
"""
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOMOE = REPO_ROOT / "tomoe.py"


def run_tomoe(*args, timeout=90):
    """Invoke the Tomoe CLI as a subprocess and return the CompletedProcess.

    Exercises the real entry point (argument parsing + execution) rather than
    calling internal functions, so this is a true end-to-end check.
    """
    cmd = [sys.executable, str(TOMOE), *[str(a) for a in args]]
    # Tomoe emits UTF-8 on every platform (it reconfigures its own streams), so
    # decode its output as UTF-8 here rather than letting subprocess fall back to
    # the locale codepage -- on Windows cp1252 would mis-decode the status glyphs
    # and leave stdout as None.
    return subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def unique_marker(prefix="TOMOE_IT"):
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


@pytest.fixture
def ssh_target():
    user = os.environ.get("TOMOE_IT_SSH_USER")
    if not user:
        pytest.skip("SSH loopback not configured (set TOMOE_IT_SSH_USER)")
    return {
        "host": os.environ.get("TOMOE_IT_SSH_HOST", "127.0.0.1"),
        "user": user,
        "password": os.environ.get("TOMOE_IT_SSH_PASSWORD"),
        "os": os.environ.get("TOMOE_IT_SSH_OS", "linux"),
    }


@pytest.fixture
def winrm_target():
    user = os.environ.get("TOMOE_IT_WINRM_USER")
    host = os.environ.get("TOMOE_IT_WINRM_HOST")
    password = os.environ.get("TOMOE_IT_WINRM_PASSWORD")
    if not (user and host and password):
        pytest.skip("WinRM loopback not configured")
    return {"host": host, "user": user, "password": password}


@pytest.fixture
def smb_target():
    user = os.environ.get("TOMOE_IT_SMB_USER")
    host = os.environ.get("TOMOE_IT_SMB_HOST")
    password = os.environ.get("TOMOE_IT_SMB_PASSWORD")
    if not (user and host and password):
        pytest.skip("SMB loopback not configured")
    return {
        "host": host,
        "user": user,
        "password": password,
        "tmp": os.environ.get("TOMOE_IT_SMB_TMP", "C:\\Windows\\Temp"),
    }
