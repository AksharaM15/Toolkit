from __future__ import annotations

import os
import re
import selectors
import shlex
import subprocess
import sys
import time
from pathlib import Path
from tempfile import NamedTemporaryFile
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
    max_bytes: int = 512 * 1024 * 1024,
    known_hosts_file: Path | None = None,
    identity_file: Path | None = None,
    connect_timeout: int = 15,
    execution_timeout: int = 300,
) -> int:
    """Stream an SSH archive without pipe deadlocks; publish only complete output."""
    safe_target = parse_ssh_target(target)
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    if connect_timeout <= 0 or execution_timeout <= 0:
        raise ValueError("SSH timeouts must be positive")

    ssh_cmd = [
        "ssh", "-a", "-T", "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "StrictHostKeyChecking=yes",
    ]
    if known_hosts_file is not None:
        ssh_cmd.extend(["-o", f"UserKnownHostsFile={known_hosts_file}"])
    if identity_file is not None:
        ssh_cmd.extend(["-i", str(identity_file)])
    ssh_cmd.extend(["--", safe_target, remote_command])

    output_tar_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[*] Starting SSH stream from {safe_target}...", file=sys.stderr)
    proc = subprocess.Popen(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    assert proc.stdout is not None and proc.stderr is not None
    bytes_written = 0
    stderr_chunks: list[bytes] = []
    stderr_size = 0
    deadline = time.monotonic() + execution_timeout
    temp_path: Path | None = None

    try:
        with NamedTemporaryFile(mode="wb", dir=output_tar_path.parent,
                                prefix=output_tar_path.name + ".", suffix=".partial",
                                delete=False) as out_f:
            temp_path = Path(out_f.name)
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
                selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError(f"SSH collection exceeded {execution_timeout}s timeout")
                    events = selector.select(timeout=min(remaining, 1.0))
                    if not events and proc.poll() is not None:
                        # Drain any bytes still buffered after process exit.
                        for key in list(selector.get_map().values()):
                            data = os.read(key.fd, 65536)
                            if data:
                                if key.data == "stdout":
                                    bytes_written += len(data)
                                    if bytes_written > max_bytes:
                                        raise RuntimeError(f"SSH stream exceeded max_bytes limit ({max_bytes})")
                                    out_f.write(data)
                                else:
                                    stderr_size += len(data)
                                    if stderr_size <= 1024 *  1024:
                                        stderr_chunks.append(data)
                            else:
                                selector.unregister(key.fileobj)
                        continue
                    for key, _ in events:
                        data = os.read(key.fd, 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data == "stdout":
                            bytes_written += len(data)
                            if bytes_written > max_bytes:
                                raise RuntimeError(f"SSH stream exceeded max_bytes limit ({max_bytes})")
                            out_f.write(data)
                        else:
                            stderr_size += len(data)
                            if stderr_size <= 1024 * 1024:
                                stderr_chunks.append(data)
            out_f.flush()
            os.fsync(out_f.fileno())

        returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
        stderr_output = b"".join(stderr_chunks).decode("utf-8", errors="replace")
        if stderr_output.strip():
            print(f"[ssh-stderr] {stderr_output.strip()}", file=sys.stderr)
        if returncode != 0:
            raise RuntimeError(f"SSH collector exited with status {returncode}")
        os.replace(temp_path, output_tar_path)
        temp_path = None
    except Exception:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        raise
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    print(f"[+] Stream complete ({bytes_written} bytes) -> {output_tar_path}", file=sys.stderr)
    return bytes_written
