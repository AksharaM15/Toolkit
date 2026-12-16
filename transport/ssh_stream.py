from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Callable

HOST_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
REMOTE_BIN_PATTERN = re.compile(r"^(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+$")


def build_remote_collector_command(
    remote_bin: str,
    profile: str,
    case_id: str,
    examiner: str,
    authority: str,
    tlp: str,
    max_bytes: int | None = None,
) -> str:
    """Build a POSIX-shell-safe command for SSH's remote command interface."""
    if not remote_bin or remote_bin.startswith("-") or not REMOTE_BIN_PATTERN.fullmatch(remote_bin):
        raise ValueError("Remote collector must be a simple executable path without shell syntax")

    argv = [
        remote_bin,
        "--profile", profile,
        "--case-id", case_id,
        "--examiner", examiner,
        "--authority", authority,
        "--tlp", tlp,
        "--stdout",
    ]
    if max_bytes is not None:
        if max_bytes <= 0:
            raise ValueError("Remote collection byte limit must be positive")
        argv.extend(["--max-bytes", str(max_bytes)])
    return " ".join(shlex.quote(arg) for arg in argv)


def validate_host(host: str) -> str:
    """Reject empty strings or option-like strings starting with '-'."""
    if not host or host.startswith("-") or not HOST_PATTERN.match(host):
        raise ValueError(f"Invalid or unsafe SSH target host: {host!r}")
    return host


def parse_ssh_target(target: str) -> str:
    """Validate `[user@]host` safely, blocking option injection on user or host."""
    if "@" in target:
        user, host = target.split("@", 1)
        if not user or user.startswith("-") or not HOST_PATTERN.match(user):
            raise ValueError(f"Invalid SSH username: {user!r}")
        validate_host(host)
        return f"{user}@{host}"
    return validate_host(target)


def stream_remote_collector(
    target: str,
    remote_command: str,
    output_tar_path: Path,
    max_bytes: int = 512 * 1024 * 1024,  # 512 MB cap by default
    known_hosts_file: Path | None = None,
    identity_file: Path | None = None,
    connect_timeout: int = 15,
) -> int:
    """
    Stream archive bytes from a remote host over SSH into output_tar_path.
    Keep all diagnostic messages on sys.stderr so stdout stays uncorrupted.
    Return total bytes written.
    """
    safe_target = parse_ssh_target(target)

    ssh_cmd = [
        "ssh",
        "-a",  # Disable agent forwarding
        "-T",  # Disable pseudo-TTY allocation so stdout stays binary-clean
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={connect_timeout}",
        "-o",
        "StrictHostKeyChecking=yes",
    ]

    if known_hosts_file is not None:
        ssh_cmd.extend(["-o", f"UserKnownHostsFile={known_hosts_file}"])
    if identity_file is not None:
        ssh_cmd.extend(["-i", str(identity_file)])

    # '--' prevents target/command option injection
    ssh_cmd.extend(["--", safe_target, remote_command])

    output_tar_path.parent.mkdir(parents=True, exist_ok=True)
    bytes_written = 0

    print(f"[*] Starting SSH stream from {safe_target}...", file=sys.stderr)

    proc = subprocess.Popen(
        ssh_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        assert proc.stdout is not None
        with open(output_tar_path, "wb") as out_f:
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                bytes_written += len(chunk)
                if bytes_written > max_bytes:
                    proc.kill()
                    raise RuntimeError(f"SSH stream exceeded max_bytes limit ({max_bytes})")
                out_f.write(chunk)

        stderr_output = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        returncode = proc.wait()

        if stderr_output.strip():
            print(f"[ssh-stderr] {stderr_output.strip()}", file=sys.stderr)

        if returncode != 0:
            raise RuntimeError(f"SSH collector exited with status {returncode}")

    except Exception:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        raise

    print(f"[+] Stream complete ({bytes_written} bytes) -> {output_tar_path}", file=sys.stderr)
    return bytes_written
