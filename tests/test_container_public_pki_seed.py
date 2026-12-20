"""Container-only wrapper and credential boundary regressions."""

from pathlib import Path
import os
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/ci/seed-container-public-pki.py"
MAIN = runpy.run_path(str(SCRIPT))["main"]


class ContainerPublicPkiSeedTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "private-cargo"
        self.secret = Path(tmp.name) / "secret"
        self.lock = Path(tmp.name) / "Cargo.lock"
        self.helper = {
            "validate_lock": Mock(),
            "public_environment": Mock(return_value={"CARGO_HOME": str(self.home)}),
            "run": Mock(return_value="cargo 1.95.0 (reviewed)"),
            "seed": Mock(return_value=True),
        }
        patches = (
            patch.dict(MAIN.__globals__, HOME=self.home, SECRET=self.secret, LOCK=self.lock),
            patch.dict(os.environ, {}, clear=True),
            patch("platform.system", return_value="Linux"),
            patch("platform.machine", return_value="x86_64"),
            patch("runpy.run_path", return_value=self.helper),
        )
        for fixture in patches:
            fixture.start()
            self.addCleanup(fixture.stop)

    def test_reviewed_seed_runs_with_exact_home_and_lock(self):
        MAIN()
        self.helper["validate_lock"].assert_called_once_with(self.lock)
        self.helper["public_environment"].assert_called_once_with(self.home)
        self.helper["run"].assert_called_once_with(
            ["cargo", "--version"], {"CARGO_HOME": str(self.home)}
        )
        self.helper["seed"].assert_called_once_with(
            self.home, {"CARGO_HOME": str(self.home)}
        )

    def test_secret_file_or_environment_stops_before_loading_helper(self):
        for name in ("PRIVATE_FORKS_READ_TOKEN", "PRIVATE_FORKS_TOKEN_FILE"):
            with self.subTest(name=name), patch.dict(os.environ, {name: ""}):
                with self.assertRaises(SystemExit):
                    MAIN()
        self.secret.symlink_to(self.secret.with_name("missing"))
        with self.assertRaises(SystemExit):
            MAIN()
        self.secret.unlink()
        self.secret.touch()
        with self.assertRaises(SystemExit):
            MAIN()
        runpy.run_path.assert_not_called()
        self.helper["seed"].assert_not_called()

    def test_unqualified_platform_and_cargo_skip_seed(self):
        with patch("platform.machine", return_value="aarch64"):
            MAIN()
        runpy.run_path.assert_not_called()
        self.helper["run"].return_value = "cargo 1.96.0 (unreviewed)"
        MAIN()
        self.helper["seed"].assert_not_called()

    def test_lock_mismatch_skips_seed(self):
        self.helper["validate_lock"].side_effect = ValueError("wrong lock")
        MAIN()
        self.helper["seed"].assert_not_called()

    def test_network_timeout_uses_normal_fetch_and_rollback_failure_is_fatal(self):
        self.helper["seed"].side_effect = subprocess.TimeoutExpired("git", 40)
        MAIN()
        self.helper["seed"].side_effect = SystemExit("rollback failed")
        with self.assertRaises(SystemExit):
            MAIN()


class ContainerPublicPkiRecipeTests(unittest.TestCase):
    def test_seed_before_credentialed_fetch_without_any_mount(self):
        recipe = (ROOT / "services/Dockerfile").read_text()
        stage = recipe.split("FROM rust-service-cache AS rust-service-dependencies", 1)[1]
        seed = stage.split("COPY --from=rust-service-planner", 1)[0]
        self.assertIn('RUN if [ "$PRIVATE_FORKS_ENABLED" = true ]', seed)
        self.assertIn("python3 -I /usr/local/bin/seed-container-public-pki.py", seed)
        self.assertIn("COPY rust/Cargo.lock /tmp/marty-public-pki-Cargo.lock", seed)
        self.assertNotIn("--mount", seed)
        self.assertIn("&& rm /tmp/marty-public-pki-Cargo.lock", seed)
        self.assertEqual(recipe.count("--mount=type=secret,id=private_forks_read_token"), 1)
        self.assertLess(stage.index("seed-container-public-pki.py"), stage.index("--mount=type=secret,id=private_forks_read_token"))
        self.assertIn("CARGO_HOME=/opt/private-cargo python3 /usr/local/lib/marty-private-forks.py", stage)
        ignored = (ROOT / "services/Dockerfile.dockerignore").read_text().splitlines()
        for path in ("ci_seed_public_pki.py", "seed-container-public-pki.py"):
            self.assertIn("!scripts/ci/" + path, ignored)


if __name__ == "__main__":
    unittest.main()
