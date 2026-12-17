rule TK_YARA_REVERSE_SHELL_OR_PRELOAD {
  meta:
    description = "Detects common reverse-shell and LD_PRELOAD command patterns in collected artifacts"
    severity = "high"
    attack = "attack.execution,attack.t1059.004,attack.defense_evasion,attack.t1574.006"
  strings:
    $devtcp = "/dev/tcp/" nocase
    $bash_i = "bash -i" nocase
    $nc_e = "nc -e " nocase
    $preload = "ld.so.preload" nocase
  condition:
    any of them
}
