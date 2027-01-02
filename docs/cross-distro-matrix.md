# Cross-Distribution Compatibility & Integrity Matrix

Measured natively via [`lab/validate_cross_distro.py`](../lab/validate_cross_distro.py) comparing `toolkit-collect-static`, `ptrace_write_audit`, unprivileged UID 65534 fallback, and pre/post host file SHA-256 hashes against OS native tools (`ps`, `ss`, `dpkg-query`, `rpm`, `apk`, `pacman`, `getent`, `journalctl`).

## Native vs Toolkit Count Verification

| Distro | Procs (OS vs Toolkit) | Pkgs (OS vs Toolkit) | Users | Sockets | Unpriv Fallback | Pre/Post Hash + `ptrace` Zero-Write |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | `5` vs `3` | `92` vs `92` | `19/19` | `0` (`tcp=1`) | `exit=0` | `hash_ok=True, open_w=0, mut=0` |
| `debian-12` | `5` vs `3` | `88` vs `88` | `18/18` | `0` (`tcp=1`) | `exit=0` | `hash_ok=True, open_w=0, mut=0` |
| `fedora-41` | `4` vs `2` | `125` vs `125` | `13/13` | `0` (`tcp=1`) | `exit=0` | `hash_ok=True, open_w=0, mut=0` |
| `alpine-3.21` | `5` vs `2` | `15` vs `15` | `17/17` | `0` (`tcp=1`) | `exit=0` | `hash_ok=True, open_w=0, mut=0` |
| `arch-omarchy-host` | `488` vs `489` | `1503` vs `1503` | `37/37` | `61` (`tcp=35`) | `euid=1000` | `host Landlock+seccomp` |

## Per-Domain Compatibility Matrix (`WORKS` / `PARTIAL` / `DOES_NOT_WORK`)

| Distro | Processes | Sockets | Users | Services | Packages | Logs | Zero-Mutation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | WORKS | WORKS (non-TCP/netns delta) | WORKS | WORKS (cron + systemd files) | WORKS | PARTIAL (container has minimal /var/log; auditd/journald absent in base image) | WORKS |
| `debian-12` | WORKS | WORKS (non-TCP/netns delta) | WORKS | WORKS (cron + systemd files) | WORKS | PARTIAL (container has minimal /var/log; auditd/journald absent in base image) | WORKS |
| `fedora-41` | WORKS | WORKS (non-TCP/netns delta) | WORKS | WORKS (cron + systemd files) | WORKS | PARTIAL (container has minimal /var/log; auditd/journald absent in base image) | WORKS |
| `alpine-3.21` | WORKS | WORKS (non-TCP/netns delta) | WORKS | PARTIAL (OpenRC /etc/init.d not parsed; cron works) | WORKS | PARTIAL (container has minimal /var/log; auditd/journald absent in base image) | WORKS |
| `arch-omarchy-host` | WORKS | WORKS (TCP/UDP /proc/net; root adds inode->PID) | WORKS (local /etc/passwd matches getent) | WORKS (systemd unit files + cron captured) | WORKS | WORKS via `journalctl -o json` | WORKS (Landlock ABI + seccomp-bpf + ptrace 0-write) |

## Distribution Differences & Permission Notes

- **Containers vs live VMs/hosts:** Minimal container images omit active `systemd`, `journald`, and `/var/log/audit/audit.log` (`status=MISSING`), whereas live hosts/VMs export full `journald` records via `journalctl -o json`.
- **Alpine Linux (`musl` + OpenRC):** Static binary runs cleanly (`ptrace_write_audit` & `toolkit-collect-static` built with `-static`) and parses `/lib/apk/db/installed` 1:1 with `apk info`; OpenRC `/etc/init.d` runlevels are not parsed beyond standard `/etc/cron.*` and systemd paths (`PARTIAL`).
- **Privileged vs Unprivileged:** Unprivileged runs automatically fall back (`O_NOATIME` `EPERM` -> standard `O_RDONLY`, `--seccomp-only` skips Landlock if nested or blocked), while root is required for `/var/log/audit/audit.log`, `/etc/shadow` absence check, and full socket inode-to-PID mapping.
