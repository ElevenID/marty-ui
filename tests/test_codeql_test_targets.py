"""Execute the real Git test-only proof against exact synthetic merge commits."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts/ci"))
from codeql_test_targets import prove
sys.path.pop(0)


class CodeQLTestTargetProofTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "CI fixture")
        self.git("config", "user.email", "ci@example.invalid")
        self.pkg = "rust/services/example"
        self.target = self.pkg + "/tests/behavior.rs"
        self.extra = self.pkg + "/tests/other.rs"
        self.manifest = self.pkg + "/Cargo.toml"
        self.build = self.pkg + "/build.rs"
        self.src = self.pkg + "/src/main.rs"
        self.write(self.target, "#[test] fn example() {}\n")
        self.write(self.extra, "#[test] fn other() {}\n")
        self.write(self.manifest, '[package]\nname = "example"\nversion = "0.1.0"\n')
        self.write(self.build, "fn main() {}\n")
        self.write(self.src, "fn main() {}\n")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def write(self, path, content):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def candidate(self, mutation="test"):
        if mutation == "reference":
            self.write(self.src, 'include!("../tests/behavior.rs");\n')
        elif mutation == "similar-reference":
            self.write(self.src, 'include!("../tests/api_behavior.rs");\n')
        elif mutation == "manifest-reference":
            self.write("rust/services/other/Cargo.toml",
                       '[[bin]]\npath = "../example/tests/behavior.rs"\n')
        elif mutation == "changed-manifest":
            self.write(self.manifest, '[package]\nname = "changed"\nversion = "0.1.0"\n')
        elif mutation == "changed-build":
            self.write(self.build, "fn main() { println!(\"different\"); }\n")
        elif mutation == "no-build":
            (self.root / self.build).unlink()
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        base = self.git("rev-parse", "HEAD")
        manifest = self.git("rev-parse", base + ":" + self.manifest)
        build = None if mutation == "no-build" else self.git("rev-parse", base + ":" + self.build)
        # Pins stand in for a prior review, not the manifest/build introduced
        # by a later dependency PR.
        if mutation == "changed-manifest":
            manifest = "0" * 40
        if mutation == "changed-build":
            build = "0" * 40
        reviewed = {self.pkg: (manifest, build, ("behavior.rs",))}
        self.write(self.target, "#[test] fn example() { assert!(true); }\n")
        if mutation == "mixed":
            self.write(self.src, "fn main() { println!(\"changed\"); }\n")
        elif mutation == "new":
            self.write(self.pkg + "/tests/new.rs", "#[test] fn new() {}\n")
        elif mutation == "unknown":
            self.write(self.extra, "#[test] fn other() { assert!(true); }\n")
        elif mutation == "mode":
            (self.root / self.target).chmod(0o755)
        elif mutation == "symlink":
            (self.root / self.target).unlink()
            (self.root / self.target).symlink_to("other.rs")
        elif mutation == "deleted":
            (self.root / self.target).unlink()
        self.git("add", "-A")
        self.git("commit", "-qm", "candidate")
        head = self.git("rev-parse", "HEAD")
        source = self.git("commit-tree", "HEAD^{tree}", "-p", base, "-p", head, "-m", "PR merge")
        self.git("reset", "--hard", source)
        return {"event": "pull_request", "base_sha": base, "head_sha": head,
                "source_sha": source}, reviewed

    def test_accepts_exact_reviewed_target(self):
        binding, reviewed = self.candidate()
        self.assertEqual(prove(self.root, binding, reviewed), [self.target])

    def test_shallow_checkout_with_exact_base(self):
        binding, reviewed = self.candidate()
        self.git("branch", "-f", "candidate", binding["source_sha"])
        with tempfile.TemporaryDirectory() as td:
            checkout = Path(td) / "checkout"
            subprocess.run(["git", "clone", "--quiet", "--depth=1", "--branch", "candidate",
                            self.root.as_uri(), str(checkout)], check=True)
            subprocess.run(["git", "fetch", "--quiet", "--depth=1", "origin",
                            binding["base_sha"]], cwd=checkout, check=True)
            self.assertEqual(prove(checkout, binding, reviewed), [self.target])

    def test_accepts_without_build_script(self):
        binding, reviewed = self.candidate("no-build")
        self.assertEqual(prove(self.root, binding, reviewed), [self.target])

    def test_filename_boundary(self):
        binding, reviewed = self.candidate("similar-reference")
        self.assertEqual(prove(self.root, binding, reviewed), [self.target])

    def test_direct_production_source_reference(self):
        binding, reviewed = self.candidate("reference")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_manifest_reference(self):
        binding, reviewed = self.candidate("manifest-reference")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_changed_reviewed_manifest(self):
        binding, reviewed = self.candidate("changed-manifest")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_changed_reviewed_build(self):
        binding, reviewed = self.candidate("changed-build")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_mixed_production_change(self):
        binding, reviewed = self.candidate("mixed")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_new_test_target(self):
        binding, reviewed = self.candidate("new")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_unreviewed_target(self):
        binding, reviewed = self.candidate("unknown")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_mode_change(self):
        binding, reviewed = self.candidate("mode")
        with self.assertRaises(ValueError):
            prove(self.root, binding, reviewed)

    def test_symlink_change(self):
        binding, reviewed = self.candidate("symlink")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_removed_test(self):
        binding, reviewed = self.candidate("deleted")
        self.assertEqual(prove(self.root, binding, reviewed), [])

    def test_protected_and_unbound(self):
        binding, reviewed = self.candidate()
        for event in ("merge_group", "schedule", "workflow_dispatch"):
            self.assertEqual(prove(self.root, {**binding, "event": event}, reviewed), [])
        self.assertEqual(prove(self.root, {**binding, "head_sha": binding["source_sha"]}, reviewed), [])
        self.assertEqual(prove(self.root, {**binding, "source_sha": binding["head_sha"]}, reviewed), [])


if __name__ == "__main__":
    unittest.main()
