"""Exercise the canonical shell contract without compiling anything."""
import os
import re
from pathlib import Path
import subprocess
import shutil
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/build-rust-service-binaries.sh"
DOCKERFILE = SCRIPT.parents[1] / "services" / "Dockerfile"
SHELL = Path(shutil.which("sh") or "C:/Program Files/Git/usr/bin/sh.exe")


@unittest.skipUnless(SHELL.is_file(), "A POSIX shell is required for this local contract")
class CanonicalNativeBuildOptionsTests(unittest.TestCase):
    def invoke(self, *args):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stub = root / "cargo"
            capture = root / "capture.txt"
            stub.write_text('#!/bin/sh\nprintf "%s\\n" "$@" "--end" >> "$CAPTURE"\n', encoding="utf-8")
            stub.chmod(0o700)
            environment = dict(os.environ, PATH=str(root) + os.pathsep + os.environ["PATH"],
                               CAPTURE=str(capture))
            result = subprocess.run([str(SHELL), str(SCRIPT), *args], env=environment,
                                    capture_output=True, text=True)
            calls = capture.read_text().split("--end\n")[:-1] if capture.exists() else []
            return result.returncode, [call.splitlines() for call in calls]

    def test_default_forwards_only_safe_offline_telemetry_options(self):
        code, (arguments, authority, delegated_use) = self.invoke("default", "--offline", "-j1", "--message-format=json")
        self.assertEqual(code, 0)
        self.assertEqual(arguments[:5], ["build", "--locked", "--release", "--offline", "-j1"])
        self.assertIn("--message-format=json", arguments)
        self.assertEqual(arguments.count("--bin"), 30)
        self.assertIn("marty-acme-http01", arguments)
        self.assertIn("marty-feature-identity-bootstrap", arguments)
        self.assertEqual(authority, ["build", "--locked", "--release", "--offline", "-j1", "--message-format=json",
                                    "-p", "marty-delegated-authority", "--bin", "marty-delegation-approval",
                                    "--bin", "marty-delegation-commands"])
        self.assertEqual(delegated_use, ["build", "--locked", "--release", "--offline", "-j1", "--message-format=json",
                                         "-p", "marty-delegated-use", "--bin", "marty-delegated-use"])

    def test_default_without_options_still_builds_same_set(self):
        code, (arguments, authority, delegated_use) = self.invoke("default")
        self.assertEqual(code, 0)
        self.assertEqual(arguments[:3], ["build", "--locked", "--release"])
        self.assertEqual(arguments.count("--bin"), 30)
        self.assertIn("marty-acme-http01", arguments)
        self.assertIn("marty-feature-identity-bootstrap", arguments)
        self.assertEqual(authority, ["build", "--locked", "--release", "-p", "marty-delegated-authority",
                                    "--bin", "marty-delegation-approval", "--bin", "marty-delegation-commands"])
        self.assertEqual(delegated_use, ["build", "--locked", "--release",
                                         "-p", "marty-delegated-use", "--bin", "marty-delegated-use"])

    def test_primary_export_builds_only_the_docker_export_binaries(self):
        code, (arguments,) = self.invoke("primary-export", "--offline")
        self.assertEqual(code, 0)
        self.assertEqual(arguments[:4], ["build", "--locked", "--release", "--offline"])
        stage = DOCKERFILE.read_text(encoding="utf-8").split(
            "FROM scratch AS rust-service-ci-primary-export\n", 1
        )[1].split("\nFROM ", 1)[0]
        expected = re.findall(r"/target/release/(marty-[a-z0-9-]+)", stage)
        actual = [arguments[index + 1] for index, item in enumerate(arguments) if item == "--bin"]
        self.assertEqual(sorted(actual), sorted(expected))
        self.assertEqual(len(actual), len(set(actual)))
        dedicated = (DOCKERFILE.parents[1] / "rust/services/Dockerfile.ci").read_text(encoding="utf-8")
        packages = [arguments[index + 1] for index, item in enumerate(arguments) if item == "-p"]
        self.assertEqual(set(packages), set(re.findall(r"-p (marty-[a-z0-9-]+)", dedicated)))
        self.assertEqual(len(packages), len(set(packages)))
        self.assertEqual(len(actual), 10)
        self.assertIn("COPY --from=rust-service-ci-primary-builder", stage)

    def test_primary_library_and_binary_builds_keep_identical_package_selectors(self):
        primary_code, (primary,) = self.invoke("primary", "--offline")
        library_code, (libraries,) = self.invoke("primary-libraries", "--offline")
        self.assertEqual((primary_code, library_code), (0, 0))
        self.assertEqual(libraries[:5], ["build", "--locked", "--release", "--offline", "--lib"])
        self.assertNotIn("--bin", libraries)
        self.assertNotIn("--lib", primary)
        def packages(arguments):
            return [arguments[index + 1] for index, argument in enumerate(arguments) if argument == "-p"]
        self.assertEqual(packages(primary), packages(libraries))
        self.assertEqual(len(packages(libraries)), 19)
        self.assertEqual(primary.count("--bin"), 30)

    def test_feature_package_and_profile_overrides_are_rejected_before_cargo(self):
        for option in ("--features=local-key-operations", "--no-default-features", "-p", "--debug"):
            with self.subTest(option=option):
                code, arguments = self.invoke("default", option)
                self.assertEqual(code, 2)
                self.assertFalse(arguments)


if __name__ == "__main__":
    unittest.main()
