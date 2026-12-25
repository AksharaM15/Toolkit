# Cross-Distribution Compatibility & Integrity Matrix

Measured natively via [`lab/validate_cross_distro.py`](../lab/validate_cross_distro.py) comparing `toolkit-collect-static` + `ptrace_write_audit` against OS tools.

| Distro | Native Procs vs Toolkit | Native Pkgs vs Toolkit | Users | Zero-Write `ptrace` | Log & Service Coverage |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | `6` vs `3` | `92` vs `92` | `19/19` | `open_w=0, mut=0` | PARTIAL (container has minimal /var/log; native journald/secure checked on live host/VM) |
| `debian-12` | `6` vs `3` | `88` vs `88` | `18/18` | `open_w=0, mut=0` | PARTIAL (container has minimal /var/log; native journald/secure checked on live host/VM) |
| `fedora-41` | `5` vs `2` | `125` vs `125` | `13/13` | `open_w=0, mut=0` | PARTIAL (container has minimal /var/log; native journald/secure checked on live host/VM) |
| `alpine-3.21` | `5` vs `2` | `15` vs `15` | `17/17` | `open_w=0, mut=0` | PARTIAL (container has minimal /var/log; native journald/secure checked on live host/VM) |
| `arch-omarchy-host` | `513` vs `513` | `1503` vs `1503` | `-` | `host` | PARTIAL (journald binary only; requires journalctl -o json export) |
