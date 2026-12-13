import ipaddress
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

from web import probe


TARGET = ipaddress.ip_address("185.15.59.224")
PAIR = ("www.wikipedia.org", "rutracker.org")
LAUNCHER = Path(__file__).resolve().parents[1] / "scripts" / "calibrate-raw.py"


class HomeCalibrationTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall)
        patch.object(Path, "is_file", lambda path: path != probe.DPI_ICMP_HELPER).start()
        self.run = patch.object(probe.subprocess, "run").start()

    def test_measurement_requires_consistent_evidence(self):
        self.run.return_value = subprocess.CompletedProcess(
            [], 0, b'{"calibration":"measured","first_drop_ttl":4,"last_clear_ttl":3,"control_witness_ttl":6}', b"")
        self.assertEqual(probe.measure_dpi(TARGET, *PAIR), {"hop": 4, "last_clear": 3})
        self.assertEqual(self.run.call_args.args[0], ["sudo", "-n", str(probe.DPI_RAW_HELPER), str(TARGET), *PAIR])
        self.run.return_value.stdout = self.run.return_value.stdout.replace(b'ttl":6', b'ttl":4')
        self.assertNotIn("hop", probe.measure_dpi(TARGET, *PAIR))

    def test_tls_verification_stays_unprivileged(self):
        self.run.return_value = subprocess.CompletedProcess([], 0, b'{"control":"verified"}', b"")
        self.assertTrue(probe.measure_dpi(TARGET, *PAIR, verify_only=True)["verified"])
        cmd = self.run.call_args.args[0]
        self.assertIn("--check-only", cmd)
        self.assertNotIn("sudo", cmd)

    def test_denial_does_not_retry_with_root_python(self):
        self.run.return_value = subprocess.CompletedProcess([], 1, b"", b"sudo: a password is required")
        self.assertTrue(probe.measure_dpi(TARGET, *PAIR)["needs_icmp"])
        self.run.assert_called_once()

    def test_node_without_launcher_keeps_its_existing_command(self):
        with patch.object(Path, "is_file", lambda path: path == probe.DPI_HELPER):
            self.run.return_value = subprocess.CompletedProcess([], 0, b'{"calibration":"unavailable"}', b"")
            probe.measure_dpi(TARGET, *PAIR)
        self.assertEqual(self.run.call_args.args[0][:4], ["/usr/bin/python3", "-I", "-B", str(probe.DPI_HELPER)])


class LauncherTests(unittest.TestCase):
    def test_invalid_requests_stop_before_launch(self):
        for args in [("127.0.0.1", *PAIR), ("10.0.0.1", *PAIR), ("ff02::1", *PAIR),
                     ("224.0.0.1", *PAIR), (str(TARGET), *PAIR, "--scan"), (str(TARGET), "bad", "pair")]:
            with self.subTest(args=args), patch("sys.argv", ["launcher", *args]), patch("os.execve") as execute:
                with self.assertRaises(SystemExit):
                    runpy.run_path(str(LAUNCHER), run_name="__main__")
                execute.assert_not_called()

    def test_fixed_capabilities_and_command(self):
        with patch("sys.argv", ["launcher", str(TARGET), *PAIR]), patch("os.chdir"), patch("os.execve") as execute:
            runpy.run_path(str(LAUNCHER), run_name="__main__")
        program, argv, env = execute.call_args.args
        self.assertEqual(program, "/usr/bin/setpriv")
        self.assertIn("--reuid=nobody", argv)
        self.assertIn("--bounding-set=-all,+net_raw", argv)
        self.assertIn("--no-new-privs", argv)
        self.assertEqual(argv[argv.index("--") + 1:], [
            "/usr/bin/python3", "-I", "-B", str(probe.DPI_HELPER).replace("\\", "/"),
            str(TARGET), *PAIR, "--max-ttl", "12", "--timeout", "0.6"])
        self.assertNotIn("PYTHONPATH", env)
