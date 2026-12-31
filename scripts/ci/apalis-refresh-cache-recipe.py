#!/usr/bin/env python3
"""One-time public-cache recipe refresh. No private credentials or sources."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import tomllib

cache = runpy.run_path("scripts/ci/public_rust_cache.py")
lock_path = Path("rust/Cargo.lock")
app = tomllib.loads(lock_path.read_text())["package"]
registry = cache["REGISTRY"]
allowed = set(cache["registry_packages"]({"package": [p for p in app if p.get("source") == registry]}))
versions = {}
for n, v, _, _ in allowed:
    versions.setdefault(n, []).append(v)
output = Path(os.environ["RUNNER_TEMP"]) / "refreshed-recipes"
output.mkdir()
uid = f"{os.getuid()}:{os.getgid()}"
for filename in ("recipe.json", "release-recipe.json"):
    recipe = json.loads((Path(".github/rust-public-cache") / filename).read_text())
    release = filename.startswith("release")
    image = recipe["compiler_image"]
    subprocess.run(["docker", "pull", "--platform", "linux/amd64", image], check=True)
    cargo_home = cache["RELEASE_CARGO_HOME"] if release else cache["CARGO_HOME"]
    fixture_dir = cache["RELEASE_WORKSPACE"] if release else "/fixture"
    command = ["build", "--release"] if release else ["test", "--no-run"]
    environment = [] if release else ["--env", "CARGO_INCREMENTAL=0", "--env", "CARGO_PROFILE_DEV_DEBUG=0", "--env", "CARGO_PROFILE_TEST_DEBUG=0", "--env", "CARGO_TERM_COLOR=always"]
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        scratch = Path(tmp)
        cargo = scratch / "cargo"
        cargo.mkdir()
        common = ["docker", "run", "--rm", "--platform", "linux/amd64", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", uid, "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m", "--env", "HOME=/tmp", "--env", f"CARGO_HOME={cargo_home}", "--env", f"RUSTFLAGS={cache['SEED_RUSTFLAGS']}", *environment,
                  "--mount", f"type=bind,source={cargo},target={cargo_home}", "--entrypoint", "cargo"]
        for i, group in enumerate(recipe["groups"]):
            print(f"Refreshing {filename} group {i}", flush=True)
            fixture = scratch / f"group-{i}"
            (fixture / "src").mkdir(parents=True)
            (fixture / "src/main.rs").write_text("fn main() {}\n")
            (fixture / "build.rs").write_text("fn main() {}\n")
            lines = []
            for line in group["cargo_toml"].splitlines():
                match = re.search(r'package = "([^"]+)", version = "=([^"]+)"', line)
                if match:
                    name, old = match.groups()
                    if old not in versions.get(name, []):
                        if not versions.get(name):
                            continue
                        candidates = [v for v in versions[name] if v.split(".")[0] == old.split(".")[0]]
                        if len(candidates) != 1:
                            raise ValueError((name, old, candidates))
                        line = line.replace(f'version = "={old}"', f'version = "={candidates[0]}"')
                        if name == "uuid":
                            line = line.replace('"atomic", ', "")
                lines.append(line)
            (fixture / "Cargo.toml").write_text("\n".join(lines) + "\n")
            (fixture / "Cargo.lock").write_text(group["cargo_lock"])
            docker = [*common[:-2], "--mount", f"type=bind,source={fixture},target={fixture_dir}", "--workdir", fixture_dir]
            subprocess.run([*docker, *common[-2:], image, "update", "--workspace"], check=True)
            actual = set(cache["registry_packages"](tomllib.loads((fixture / "Cargo.lock").read_text())))
            missing = actual - allowed
            if missing:
                raise ValueError(f"{filename} group {i}: nonmatching registry packages {sorted(missing)}")
            subprocess.run([*docker, *common[-2:], image, "fetch", "--locked", *(["--target","x86_64-unknown-linux-gnu"] if release else [])], check=True)
            plan = subprocess.check_output([*docker, "--network", "none", "--env", "RUSTC_BOOTSTRAP=1", *common[-2:], image, *command, "--locked", "--offline", "--unit-graph", "-Z", "unstable-options"])
            group["cargo_toml"] = (fixture / "Cargo.toml").read_text()
            group["cargo_lock"] = (fixture / "Cargo.lock").read_text()
            group["public_unit_keys"] = sorted(cache["public_unit_keys"](json.loads(plan), cargo_home=cargo_home))
            print(f"Validated {len(group['public_unit_keys'])} exact public units", flush=True)
    recipe["application_lock_sha256"] = hashlib.sha256(lock_path.read_bytes()).hexdigest()
    (output / filename).write_text(json.dumps(recipe, indent=2) + "\n")
    print(f"{filename}: {len(set().union(*(set(g['public_unit_keys']) for g in recipe['groups'])))} unique public units", flush=True)
