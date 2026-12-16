import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))


def _load_signing_module():
    try:
        from evidence import signing as signing_mod  # type: ignore
        return signing_mod
    except ImportError:
        # Load evidence/manifest.py and evidence/signing.py directly when evidence/__init__.py has stale exports
        ev_pkg = types.ModuleType("evidence")
        ev_pkg.__path__ = [str(REPO_ROOT / "evidence")]
        sys.modules.setdefault("evidence", ev_pkg)

        m_spec = importlib.util.spec_from_file_location("evidence.manifest", REPO_ROOT / "evidence" / "manifest.py")
        m_mod = importlib.util.module_from_spec(m_spec)
        assert m_spec and m_spec.loader
        m_spec.loader.exec_module(m_mod)
        sys.modules["evidence.manifest"] = m_mod

        s_spec = importlib.util.spec_from_file_location("evidence.signing", REPO_ROOT / "evidence" / "signing.py")
        s_mod = importlib.util.module_from_spec(s_spec)
        assert s_spec and s_spec.loader
        s_spec.loader.exec_module(s_mod)
        return s_mod


_SIGNING = _load_signing_module()
generate_ed25519_keypair = _SIGNING.generate_ed25519_keypair
sign_manifest = _SIGNING.sign_manifest
verify_tar_against_manifest = _SIGNING.verify_tar_against_manifest

from detection.replay import replay_case  # noqa: E402
from cli import _extract_tar_safely  # noqa: E402

COLLECTOR_STATIC = REPO_ROOT / "collector-c" / "bin" / "toolkit-collect-static"
PTRACE_AUDITOR = REPO_ROOT / "collector-c" / "bin" / "ptrace_write_audit"
PRELOAD_SO = REPO_ROOT / "collector-c" / "bin" / "fake_l3_preload.so"
DELETED_PROBE = REPO_ROOT / "collector-c" / "bin" / "deleted_probe"


class TestMember1Collector(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["make", "-C", str(REPO_ROOT / "collector-c"), "all", "static", "test-helpers"],
            check=True,
        )

    def test_01_dry_run_and_stdev_refusal(self) -> None:
        dry = subprocess.run(
            [str(COLLECTOR_STATIC), "--dry-run"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("no_new_privs=true", dry.stderr)
        self.assertIn("seccomp=true", dry.stderr)

        refuse = subprocess.run(
            [str(COLLECTOR_STATIC), "--output", "/var/tmp/must_refuse.tar"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(refuse.returncode, 3, refuse.stderr)
        self.assertIn("REFUSED", refuse.stderr)
        self.assertFalse(Path("/var/tmp/must_refuse.tar").exists())

    def test_02_ptrace_zero_write_syscalls(self) -> None:
        audit = subprocess.run(
            [str(PTRACE_AUDITOR), str(COLLECTOR_STATIC), "--profile", "quick", "--stdout"],
            capture_output=True,
            text=True,
        )
        if audit.returncode != 0 and "Operation not permitted" in audit.stderr:
            self.skipTest("host kernel policy does not permit ptrace auditing")
        self.assertEqual(audit.returncode, 0, f"stdout={audit.stdout}\nstderr={audit.stderr}")
        report = json.loads(audit.stdout.strip())
        self.assertEqual(report["child_exit"], 0)
        self.assertGreater(report["total_syscalls"], 50)
        self.assertEqual(report["open_write_count"], 0)
        self.assertEqual(report["write_non_stdio_count"], 0)
        self.assertEqual(report["fs_mutate_count"], 0)

    def test_03_deleted_exe_recovery_and_signing_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            self.assertTrue(DELETED_PROBE.exists())

            # Copy binary into /tmp and unlink while running to simulate deleted payload
            payload_path = Path(f"/tmp/tk_deleted_probe_{os.getpid()}")
            shutil.copy2(DELETED_PROBE, payload_path)
            payload_sha256 = hashlib.sha256(payload_path.read_bytes()).hexdigest()

            proc = subprocess.Popen(
                [str(payload_path)],
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                ready_line = proc.stdout.readline().strip()
                self.assertEqual(ready_line, "READY")
                payload_path.unlink()

                tar_path = td / "bundle.tar"
                manifest_path = td / "manifest.json"
                cmd = [
                    str(COLLECTOR_STATIC),
                    "--profile",
                    "standard",
                    "--stdout",
                    "--manifest-out",
                    str(manifest_path),
                    "--allow-same-dev",
                ]
                if os.geteuid() != 0:
                    cmd.append("--seccomp-only")
                with open(tar_path, "wb") as tf_out:
                    res = subprocess.run(
                        cmd,
                        stdout=tf_out,
                        stderr=subprocess.PIPE,
                        check=True,
                    )
                self.assertEqual(res.returncode, 0)

                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                priv_pem = td / "priv.pem"
                pub_pem = td / "pub.pem"
                sig_path = td / "manifest.sig"
                generate_ed25519_keypair(priv_pem, pub_pem)
                sig_bytes = sign_manifest(manifest, priv_pem, sig_path)

                verify_res = verify_tar_against_manifest(
                    tar_path=tar_path,
                    manifest=manifest,
                    signature_bytes=sig_bytes,
                    pub_key_path=pub_pem,
                )
                self.assertTrue(verify_res["signature_valid"], verify_res)
                self.assertTrue(verify_res["all_hashes_match"], verify_res)
                self.assertEqual(verify_res["mismatches"], [])
                self.assertEqual(verify_res["missing_in_tar"], [])
                self.assertEqual(verify_res["extra_in_tar"], [])

                with tarfile.open(tar_path, "r:*") as tf:
                    procs_raw = tf.extractfile("volatile/processes.jsonl").read().decode("utf-8")
                    found = None
                    for line in procs_raw.splitlines():
                        obj = json.loads(line)
                        if obj["pid"] == proc.pid:
                            found = obj
                            break

                    self.assertIsNotNone(found, "Deleted running PID not captured")
                    self.assertTrue(found["flags"]["exe_deleted"], found)
                    self.assertGreaterEqual(found["flags"]["anon_rwx_count"], 1, found)
                    self.assertGreater(found["namespaces"]["mnt"], 0, found)
                    self.assertGreater(found["start_time_ticks"], 0, found)
                    self.assertEqual(found["exe_sha256"], payload_sha256)
                    rec_path = found["recovered_artifact_path"]
                    self.assertTrue(rec_path and rec_path.startswith("recovered/"))
                    rec_bytes = tf.extractfile(rec_path).read()
                    self.assertEqual(hashlib.sha256(rec_bytes).hexdigest(), payload_sha256)
            finally:
                if proc.stdout:
                    proc.stdout.close()
                proc.kill()
                proc.wait()
                if payload_path.exists():
                    payload_path.unlink()

    def test_04_ld_preload_tier3_immunity(self) -> None:
        sleeper = subprocess.Popen(["sleep", "30"])
        try:
            env = os.environ.copy()
            env["LD_PRELOAD"] = str(PRELOAD_SO)
            env["HIDE_PID"] = str(sleeper.pid)

            # Confirm ps under LD_PRELOAD cannot see sleeper via libc readdir
            ls_proc = subprocess.run(["ls", "/proc"], env=env, capture_output=True, text=True)
            self.assertNotIn(f"\n{sleeper.pid}\n", f"\n{ls_proc.stdout}\n")

            with tempfile.TemporaryDirectory() as tmpdir:
                tar_path = Path(tmpdir) / "preload.tar"
                with open(tar_path, "wb") as tf_out:
                    subprocess.run(
                        [str(COLLECTOR_STATIC), "--profile", "quick", "--stdout"],
                        env=env,
                        stdout=tf_out,
                        stderr=subprocess.PIPE,
                        check=True,
                    )
                with tarfile.open(tar_path, "r:*") as tf:
                    procs_raw = tf.extractfile("volatile/processes.jsonl").read().decode("utf-8")
                    pids = {json.loads(line)["pid"] for line in procs_raw.splitlines()}
                    self.assertIn(sleeper.pid, pids)
        finally:
            sleeper.kill()
            sleeper.wait()

    def test_05_high_churn_process_load_and_schema_validation(self) -> None:
        # Spawn rapid short-lived processes to exercise concurrent churn/RACED safety
        churn = []
        for _ in range(40):
            churn.append(subprocess.Popen(["/bin/true"]))

        with tempfile.TemporaryDirectory() as tmpdir:
            tar_path = Path(tmpdir) / "churn.tar"
            with open(tar_path, "wb") as tf_out:
                subprocess.run(
                    [str(COLLECTOR_STATIC), "--profile", "quick", "--stdout"],
                    stdout=tf_out,
                    stderr=subprocess.PIPE,
                    check=True,
                )
            for p in churn:
                p.wait()

            with tarfile.open(tar_path, "r:*") as tf:
                names = set(tf.getnames())
                expected = {
                    "crossview/checks.jsonl",
                    "ledger/impact_ledger.jsonl",
                    "volatile/host_info.json",
                    "volatile/processes.jsonl",
                    "volatile/sockets.jsonl",
                }
                self.assertTrue(expected.issubset(names), f"missing={expected - names}")
                self.assertTrue(
                    all(name.startswith("recovered/pid_") and name.endswith("_exe.bin") for name in names - expected),
                    f"unexpected tar members: {names - expected}",
                )
                host_info = json.loads(tf.extractfile("volatile/host_info.json").read())
                self.assertEqual(host_info["schema_version"], "1.0.0")
                self.assertFalse(host_info["memory_imaging_performed"])

                checks = [
                    json.loads(line)
                    for line in tf.extractfile("crossview/checks.jsonl").read().decode().splitlines()
                ]
                self.assertEqual(
                    {c["domain"] for c in checks},
                    {"processes", "network_sockets", "kernel_modules", "filesystem_entries", "ebpf_programs"},
                )
                for c in checks:
                    self.assertIn(c["status"], {"CONSISTENT", "OBSERVATION_TAMPERED", "UNAVAILABLE"})
                    self.assertIn(c["consistency"], {"CONSISTENT", "PARTIAL", "RACED", "UNVERIFIED"})

                ledger = [
                    json.loads(line)
                    for line in tf.extractfile("ledger/impact_ledger.jsonl").read().decode().splitlines()
                ]
                self.assertGreaterEqual(len(ledger), 4)
                for entry in ledger:
                    self.assertIn(entry["impact_level"], {"MINIMIZED_IMPACT", "DOCUMENTED_IMPACT", "UNSUPPORTED"})
                    self.assertIn(entry["collector_activity"]["tag"], {"COLLECTOR_ACTIVITY", "NONE"})

    def test_06_member3_replay_and_sigma_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            payload_path = Path(f"/tmp/tk_m3_probe_{os.getpid()}")
            shutil.copy2(DELETED_PROBE, payload_path)

            proc = subprocess.Popen([str(payload_path)], stdout=subprocess.PIPE, text=True)
            try:
                self.assertEqual(proc.stdout.readline().strip(), "READY")
                payload_path.unlink()

                tar_path = td / "bundle.tar"
                manifest_path = td / "manifest.json"
                cmd = [
                    str(COLLECTOR_STATIC),
                    "--profile",
                    "quick",
                    "--stdout",
                    "--manifest-out",
                    str(manifest_path),
                    "--allow-same-dev",
                ]
                if os.geteuid() != 0:
                    cmd.append("--seccomp-only")
                with open(tar_path, "wb") as tf_out:
                    subprocess.run(cmd, stdout=tf_out, stderr=subprocess.PIPE, check=True)

                case_dir = td / "case"
                case_dir.mkdir()
                with tarfile.open(tar_path, "r:*") as tf:
                    _extract_tar_safely(tf, case_dir)

                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                priv = td / "priv.pem"
                pub = td / "pub.pem"
                sig = case_dir / "manifest.sig"
                generate_ed25519_keypair(priv, pub)
                sign_manifest(manifest, priv, sig)
                (case_dir / "manifest.json").write_bytes(manifest_path.read_bytes())

                report = replay_case(case_dir, public_key_path=pub)
                self.assertTrue(report["integrity"]["manifest"]["valid"], report["integrity"])
                self.assertTrue(report["integrity"]["manifest"]["signature"]["valid"], report["integrity"])
                sigma_ids = {f.get("id") for f in report["findings"]}
                self.assertIn("M3-SIGMA-VOLATILE-001", sigma_ids, report["findings"])
            finally:
                if proc.stdout:
                    proc.stdout.close()
                proc.kill()
                proc.wait()
                if payload_path.exists():
                    payload_path.unlink()


if __name__ == "__main__":
    unittest.main(verbosity=2)
