# 25-Scenario Real ATT&CK Linux Emulation Report

Executed live OS actions inside fresh isolated `ubuntu:24.04` containers via [`lab/emulate_25_attacks.py`](../lab/emulate_25_attacks.py) (zero manual auth/audit log fabrication).

- **Scenarios:** `25` | **Detected (TP):** `23` | **Missed (FN):** `2` | **Clean Control High/Med FP:** `3`
- **Measured Precision:** `88.46%` | **Measured Recall:** `92.00%`

| ID | MITRE | Emulated Activity | Status | Triggered Rules |
| :--- | :--- | :--- | :--- | :--- |
| `ATK-01` | `T1053.003` | Cron job in /etc/cron.d executing /tmp binary | **DETECTED** | `HOST-RECENT-CHANGE, HOST-TEMP-EXEC, M3-SIGMA-PERSIST-001, PERSISTENCE_LEAD` |
| `ATK-02` | `T1543.002` | Rogue systemd unit executing /tmp payload | **DETECTED** | `HOST-RECENT-CHANGE, HOST-TEMP-EXEC, M3-SIGMA-PERSIST-001, PERSISTENCE_LEAD` |
| `ATK-03` | `T1098.004` | Forced command in /root/.ssh/authorized_keys | **DETECTED** | `CHAIN-AUTH-PRIVESC, HOST-TEMP-EXEC, M3-SIGMA-PERSIST-001, M3-SIGMA-SSH-FORCED-001, PERSISTENCE_LEAD` |
| `ATK-04` | `T1136.001` | Backdoor non-root UID 0 account in /etc/passwd | **DETECTED** | `HOST-EXTRA-UID0` |
| `ATK-05` | `T1548.001` | Unusual SUID binary dropped in /tmp | **DETECTED** | `HOST-SUID-UNUSUAL` |
| `ATK-06` | `T1070.004` | Running unlinked (deleted) binary in /tmp | **DETECTED** | `CHAIN-EVASION-IMPLANT, M3-SIGMA-VOLATILE-001` |
| `ATK-07` | `T1620` | Active binary execution from /dev/shm | **MISSED** | `-` |
| `ATK-08` | `T1562.003` | HISTFILE=/dev/null active process evasion | **DETECTED** | `M3-SIGMA-ENV-STEALTH-001, M3-SIGMA-VOLATILE-001` |
| `ATK-09` | `T1562.003` | /root/.bash_history symlinked to /dev/null | **DETECTED** | `STEALTH-SHELL_HISTORY` |
| `ATK-10` | `T1574.006` | Malicious /etc/ld.so.preload hook entry | **DETECTED** | `M3-SIGMA-PERSIST-001, PERSISTENCE_LEAD` |
| `ATK-11` | `T1505.003` | PHP web shell planted under /var/www/html | **DETECTED** | `HOST-RECENT-CHANGE, STEALTH-WEBSHELL` |
| `ATK-12` | `T1565.001` | Rogue /etc/hosts domain hijack entry | **DETECTED** | `STEALTH-DNS_HIJACK` |
| `ATK-13` | `T1584.002` | Rogue public DNS resolver override in /etc/resolv.conf | **DETECTED** | `STEALTH-DNS_HIJACK` |
| `ATK-14` | `T1059.004` | curl-pipe-sh hook in /root/.bashrc | **DETECTED** | `HOST-BAD-COMMAND` |
| `ATK-15` | `T1037.004` | Executable /etc/rc.local invoking /tmp script | **DETECTED** | `HOST-TEMP-EXEC` |
| `ATK-16` | `T1546.004` | base64 -d payload in /etc/profile.d/attk16.sh | **DETECTED** | `HOST-BAD-COMMAND, PERSISTENCE_LEAD` |
| `ATK-17` | `T1070.002` | Zero-byte truncated /var/log/auth.log | **DETECTED** | `M3-SIGMA-TIMESTOMP-001, TRUNCATED_OR_ZERO_BYTE_LOG` |
| `ATK-18` | `T1546.004` | Reverse shell /dev/tcp line in /root/.bash_profile | **DETECTED** | `HOST-BAD-COMMAND` |
| `ATK-19` | `T1571` | Active /tmp binary bound to TCP listener socket | **DETECTED** | `CHAIN-EVASION-IMPLANT, M3-SIGMA-VOLATILE-001` |
| `ATK-20` | `T1070.006` | Timestomped file in /usr/local/bin (mtime backdated 2y) | **DETECTED** | `HOST-RECENT-CHANGE` |
| `ATK-21` | `T1548.003` | Permissive NOPASSWD sudoers drop in /etc/sudoers.d | **MISSED** | `-` |
| `ATK-22` | `T1053.003` | User spool crontab using /dev/tcp beacon | **DETECTED** | `HOST-BAD-COMMAND, PERSISTENCE_LEAD` |
| `ATK-23` | `T1543.002` | User systemd persistence unit running /dev/shm payload | **DETECTED** | `HOST-TEMP-EXEC` |
| `ATK-24` | `T1105` | wget-pipe-sh script inside /etc/cron.daily/attk24 | **DETECTED** | `HOST-BAD-COMMAND, HOST-RECENT-CHANGE, M3-SIGMA-PERSIST-001, PERSISTENCE_LEAD` |
| `ATK-25` | `T1059.004` | Netcat reverse shell (-e) placed in /etc/anacrontab | **DETECTED** | `HOST-BAD-COMMAND, PERSISTENCE_LEAD` |

## Clean Negative Control Unexpected Findings

- `STEALTH-DNS_HIJACK: /etc/hosts`
- `STEALTH-DNS_HIJACK: /etc/hosts`
- `STEALTH-DNS_HIJACK: /etc/hosts`

## Five Real Detection & Environment Gaps Observed

1. **`NOPASSWD: ALL` sudoers rule gap (`ATK-21`):** Files under `/etc/sudoers.d/` are copied into `host/`, yet no host or Sigma rule currently parses permissive `NOPASSWD` privilege-escalation directives.
2. **`/dev/shm` `noexec` container boundary (`ATK-07`):** Default Docker mounts `/dev/shm` `noexec` (`Permission denied` at launch), so executing directly from `/dev/shm` must be demonstrated on the full QEMU KVM VM (`lab/setup_ubuntu_vm.sh`).
3. **Clean-container `/etc/hosts` false positives (`FP=3`):** Default container bridge mappings in `/etc/hosts` repeatedly trigger `STEALTH-DNS_HIJACK` without container-hostname allowlisting.
4. **Kernel daemon parity (`auditd` / `journald`):** Containers share the host kernel and omit live `auditd` netlink rules; genuine end-to-end `auditd` + `sshd` + `cron` validation requires the booted QEMU guest or bare-metal Linux.
5. **Text-log vs. binary-journal split:** Distributions logging solely to binary `journald` (Arch, Fedora defaults) require exporting `journalctl -o json` alongside target acquisition for full SSH/sudo attribution.
