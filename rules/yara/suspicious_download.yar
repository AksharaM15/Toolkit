rule M3_YARA_SUSPICIOUS_DOWNLOAD {
  meta:
    description = "Synthetic text indicators for suspicious persistence content"
    severity = "high"
  strings:
    $download = "curl " nocase
    $pipe = "| sh" nocase
    $temporary = "/dev/shm/" nocase
    $temporary2 = "/tmp/" nocase
  condition:
    any of them
}
