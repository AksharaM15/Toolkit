rule M3_YARA_SUSPICIOUS_DOWNLOAD {
  meta:
    description = "Download piped straight into a shell"
    severity = "high"
    attack = "attack.execution,attack.t1105,attack.t1059.004"
    scope = "line"
  strings:
    $download = "curl " nocase
    $pipe = "| sh" nocase
  condition:
    all of them
}
