#!/usr/bin/env python3
"""Check delivery and readiness failures without changing the dev instance."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / "temp")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for directory in ["scripts", "fakebin", "bin", "web/dist", "internal/webembed"]:
            (self.root / directory).mkdir(parents=True, exist_ok=True)
        for script in ["ship.sh", "dev.sh"]:
            shutil.copy2(Path(__file__).with_name(script), self.root / "scripts" / script)
        self.stub("git", ':')
        self.stub("go", '[ "${FAIL_GO:-}" != "$1" ]')
        self.stub("npm", ':')
        self.stub("make", ':')
        self.stub("curl", 'echo "$HEALTH"')
        self.stub("sleep", ':')
        self.env = dict(os.environ, PATH=str(self.root / "fakebin") + os.pathsep + os.environ["PATH"], PUBLIC_HOST="127.0.0.1", BIND="127.0.0.1", HEALTH="{}")

    def stub(self, name, body):
        path = self.root / "fakebin" / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)

    def run_script(self, script, *args, **env):
        return subprocess.run(["bash", str(self.root / "scripts" / script), *args], env=self.env | env, capture_output=True, text=True)

    def test_failed_checks_stop_before_restart(self):
        dev = self.root / "scripts/dev.sh"
        dev.write_text('#!/bin/sh\ntouch "temp/restarted"\n')
        for step in ["vet", "test"]:
            with self.subTest(step=step):
                result = self.run_script("ship.sh", "test delivery", FAIL_GO=step)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse((self.root / "temp/restarted").exists())

    def prepare_server(self):
        binary = self.root / "bin/shellgate"
        binary.write_text('#!/bin/sh\nif [ "$1" = version ]; then echo test-version; else exec python3 -c "import signal; signal.pause()"; fi\n')
        binary.chmod(0o755)
        self.addCleanup(lambda: self.run_script("dev.sh", "stop"))

    def test_dev_start_rejects_stale_and_unhealthy_responses(self):
        self.prepare_server()
        for health in ['{"ok":true,"version":"old"}', '{"ok":false,"version":"test-version"}']:
            with self.subTest(health=health):
                result = self.run_script("dev.sh", "start", HEALTH=health)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("test-version", result.stderr)
                self.assertFalse((self.root / "temp/dev/pid").exists())

    def test_dev_start_accepts_the_expected_healthy_version(self):
        self.prepare_server()
        result = self.run_script("dev.sh", "start", HEALTH='{"ok":true,"version":"test-version"}')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("started pid", result.stdout)


if __name__ == "__main__":
    unittest.main()
