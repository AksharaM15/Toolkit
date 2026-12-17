import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from analysis.derive import derive_host_records  # noqa: E402


class DeriveTests(unittest.TestCase):
    def test_raw_files_become_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp)
            for rel, text in {
                "host/etc/cron.d/x": "* * * * * root /tmp/a.sh\n",
                "host/var/log/auth.log": "Jan  2 03:04:05 h sshd[1]: Failed password for root from 1.2.3.4 port 1\n",
            }.items():
                (art / rel).parent.mkdir(parents=True, exist_ok=True)
                (art / rel).write_text(text)
            derive_host_records(art, 1_800_000_000)
            items = json.loads((art / "persistence/persistence.json").read_text())["items"]
            cron = [i for i in items if i["path"] == "/etc/cron.d/x"]
            self.assertTrue(cron and cron[0]["suspicious"])
            logs = json.loads((art / "logs/logs_and_files.json").read_text())
            self.assertEqual(logs["auth_events"][0]["timestamp_utc"], "2027-01-02T03:04:05Z")


if __name__ == "__main__":
    unittest.main()
