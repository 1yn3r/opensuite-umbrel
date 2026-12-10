#!/usr/bin/env python3
"""Regression checks for the standalone community store generator (stdlib only)."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'tools/prepare-umbrel-store.py'


class StoreTests(unittest.TestCase):
    def generate(self, output, image='ghcr.io/example/opensuite:1.0.0', repository='https://github.com/example/store'):
        return subprocess.run([sys.executable, str(SCRIPT), '--output', str(output),
                               '--image', image, '--repository', repository],
                              capture_output=True, text=True)

    def test_store_generation(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.generate(temp)
            self.assertEqual(result.returncode, 0, result.stderr)
            output = Path(temp)
            compose = (output / 'opensuite-desktop/docker-compose.yml').read_text()
            manifest = (output / 'opensuite-desktop/umbrel-app.yml').read_text()
            self.assertIn('image: ghcr.io/example/opensuite:1.0.0', compose)
            self.assertIn('${APP_DATA_DIR}/data:/data', compose)
            self.assertIn('APP_HOST: opensuite-desktop_server_1', compose)
            self.assertNotIn('ports:', compose)
            self.assertNotIn('privileged:', compose)
            self.assertIn('repo: https://github.com/example/store', manifest)
            self.assertIn('id: opensuite-desktop', manifest)
            self.assertIn('id: opensuite', (output / 'umbrel-app-store.yml').read_text())
            self.assertTrue((output / 'LICENSE').is_file())
            self.assertNotEqual(self.generate(temp).returncode, 0)

    def test_digest(self):
        with tempfile.TemporaryDirectory() as temp:
            result = self.generate(temp, image='ghcr.io/example/app@sha256:' + 'a' * 64)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_inputs(self):
        for image in ['example/app', 'example/app:latest', 'example/app:1\nprivileged: true']:
            with self.subTest(image=image), tempfile.TemporaryDirectory() as temp:
                self.assertNotEqual(self.generate(temp, image=image).returncode, 0)
        with tempfile.TemporaryDirectory() as temp:
            self.assertNotEqual(self.generate(temp, repository='http://example.com/store').returncode, 0)

    def test_source_cannot_be_overwritten(self):
        self.assertNotEqual(self.generate(ROOT).returncode, 0)


if __name__ == '__main__':
    unittest.main()