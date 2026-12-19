"""Credential-free checks of the protected Auth preview shell entry points."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "scripts/ci/build_auth_preview.sh"
RUN = ROOT / "scripts/ci/run_auth_preview.sh"


class AuthPreviewScriptContract(unittest.TestCase):
    def test_shell_sources_parse(self):
        for script in (BUILD, RUN):
            with self.subTest(script=script.name):
                subprocess.run(["bash", "-n", str(script)], check=True)

    def test_build_rejects_untrusted_events_before_registry_operations(self):
        valid = {
            "GITHUB_REPOSITORY": "ElevenID/marty-ui",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_RUN_ATTEMPT": "1",
            "AUTH_PREVIEW_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / "docker"
            docker.write_text("#!/bin/sh\ntouch \"$MARKER\"\nexit 99\n")
            docker.chmod(0o755)
            marker = root / "docker-called"
            work = root / "work"
            env = {**os.environ, **valid, "PATH": f"{root}:{os.environ['PATH']}",
                   "MARKER": str(marker)}
            for key, value in {
                "GITHUB_REPOSITORY": "other/repo",
                "GITHUB_REF": "refs/heads/feature",
                "GITHUB_REF_PROTECTED": "false",
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_RUN_ATTEMPT": "2",
                "AUTH_PREVIEW_SHA": "not-a-sha",
                "GITHUB_RUN_ID": "0",
            }.items():
                with self.subTest(key=key):
                    result = subprocess.run(
                        ["bash", str(BUILD), "start", str(work)],
                        env={**env, key: value}, capture_output=True, timeout=10,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(work.exists())
                    self.assertFalse(marker.exists())
            result = subprocess.run(
                ["bash", str(BUILD), "unknown-operation", str(work)],
                env=env, capture_output=True, timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(marker.exists())

    def test_run_rejects_mismatched_docker_engines_before_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, body in {
                "docker": "printf 'ordinary-engine\\n'",
                "sudo": "printf 'different-root-engine\\n'",
            }.items():
                stub = root / name
                stub.write_text("#!/bin/sh\n" + body + "\n")
                stub.chmod(0o755)
            work = root / "work"
            result = subprocess.run(
                ["bash", str(RUN), str(ROOT), str(work)],
                env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}"},
                capture_output=True, timeout=10,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(work.exists())


if __name__ == "__main__":
    unittest.main()
