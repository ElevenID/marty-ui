"""Verify the fork image identity gate without starting any containers."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts/check_keycloak_fork_image.sh"


class KeycloakForkImageTest(unittest.TestCase):
    def test_image_identity_must_match_the_pinned_build_input(self):
        pin = subprocess.check_output(["bash", str(CHECK), "--pin"], text=True).strip()
        self.assertRegex(pin, r"^[0-9a-f]{40}$")
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / "docker"
            docker.write_text(
                '#!/bin/sh\ncase "$4" in\n'
                '*fork.repository*) printf "%s\\n" "$TEST_REPOSITORY";;\n'
                '*fork.revision*) printf "%s\\n" "$TEST_REVISION";;\n'
                '*) exit 1;;\nesac\n',
                encoding="utf-8",
            )
            docker.chmod(0o755)
            for repo, rev, accepted in (
                ("https://github.com/ElevenID/keycloak", pin, True),
                ("https://github.com/keycloak/keycloak", pin, False),
                ("https://github.com/ElevenID/keycloak", "0" * 40, False),
                ("", "", False),
            ):
                with self.subTest(repo=repo, revision=rev):
                    env = {**os.environ, "PATH": directory + os.pathsep + os.environ["PATH"],
                           "TEST_REPOSITORY": repo, "TEST_REVISION": rev}
                    result = subprocess.run(["bash", str(CHECK), "candidate:local"],
                                            env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)
                    if accepted:
                        self.assertEqual(result.stdout.strip(), pin)
