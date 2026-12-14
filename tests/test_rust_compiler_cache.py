from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("rust_compiler_cache", ROOT / "scripts/ci/rust_compiler_cache.py")
KEY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(KEY)


def key_fixture(tmp_path):
    names = ["services/Dockerfile", "rust/Cargo.lock", "rust/Cargo.toml", ".github/workflows/ci.yml",
             "scripts/ci/rust_compiler_cache.py", "scripts/ci/rust-compiler-cache-env.sh"]
    for name in names:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    return names


@pytest.mark.parametrize("changed", ["services/Dockerfile", "rust/Cargo.lock", "rust/Cargo.toml",
                                     ".github/workflows/ci.yml", "scripts/ci/rust-compiler-cache-env.sh"])
def test_key_binds_compiler_dependencies_profiles_and_recipe(tmp_path, changed):
    key_fixture(tmp_path)
    initial = KEY.cache_key(tmp_path, "flow", "x86_64")
    path = tmp_path / changed
    if changed == "services/Dockerfile":
        source = path.read_text()
        marker = "FROM ghcr.io/elevenid/marty-ui-oss/rust-build-base@sha256:"
        start = source.index(marker) + len(marker)
        path.write_text(source[:start] + "f" * 64 + source[start + 64:])
    else:
        path.write_text(path.read_text() + "\n# changed compiler input\n")
    assert KEY.cache_key(tmp_path, "flow", "x86_64") != initial


def test_amd64_scopes_share_trusted_objects(tmp_path):
    key_fixture(tmp_path)
    keys = {KEY.cache_key(tmp_path, lane, "x86_64") for lane in ("flow", "selfhost")}
    assert len(keys) == 1  # sccache itself keys compiler arguments/features per object.
    with pytest.raises(ValueError):
        KEY.cache_key(tmp_path, "flow", "aarch64")
    for retired in ("canvas", "worker", "contracts"):
        with pytest.raises(ValueError): KEY.cache_key(tmp_path, retired, "x86_64")


@pytest.mark.parametrize("cache_exit", [0, 1])
@pytest.mark.parametrize("rustup_available", [True, False])
def test_container_wrapper_probes_actual_pinned_compiler_and_falls_back(tmp_path, cache_exit, rustup_available):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    compiler = bindir / ("actual-ubuntu-rustc" if rustup_available else "rustc")
    compiler.write_text("#!/bin/sh\nprintf 'rustc 1.95.0 (fixture)\\n'\n")
    if rustup_available:
        rustup = bindir / "rustup"
        rustup.write_text(f'#!/bin/sh\ntest "$*" = "which rustc --toolchain 1.95.0" || exit 9\nprintf "%s\\n" "{compiler}"\n')
        rustup.chmod(0o755)
    for tool in ("grep", "timeout"):
        (bindir / tool).symlink_to(shutil.which(tool))
    cache = bindir / "sccache"
    cache.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" > "{tmp_path / "probe"}"\nexit {cache_exit}\n')
    for path in (compiler, cache): path.chmod(0o755)
    disk = tmp_path / "cache"
    disk.mkdir()
    env = {**os.environ, "PATH": str(bindir),
           "MARTY_OFFLINE_SCCACHE": str(cache), "SCCACHE_DIR": str(disk),
           "RUSTC_WRAPPER": "untrusted-host-wrapper", "SCCACHE_GHA_ENABLED": "true",
           "ACTIONS_RUNTIME_TOKEN": "fixture", "SCCACHE_GHA_RUNTIME_TOKEN": "fixture"}
    script = f'. "{ROOT / "scripts/ci/rust-compiler-cache-env.sh"}"\nprintf "%s\\n%s\\n%s\\n%s\\n" "$RUSTC" "${{RUSTC_WRAPPER:-}}" "${{SCCACHE_GHA_ENABLED:-}}" "${{ACTIONS_RUNTIME_TOKEN:-}}"'
    result = subprocess.run(["/bin/sh", "-ceu", script], env=env, capture_output=True, text=True, check=True)
    assert result.stdout.splitlines() == [str(compiler), str(cache) if cache_exit == 0 else "", "", ""]
    assert (tmp_path / "probe").read_text().strip() == f"{compiler} -vV"


def test_workflow_mounts_actual_cache_and_only_trusted_full_runs_publish():
    job = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["test-rust-services"]
    steps = {step.get("name"): step for step in job["steps"]}
    compile = steps["Compile reusable Rust test executables"]["run"]
    assert compile.count('"${compiler_cache_args[@]}"') == 1
    assert compile.count(". ../scripts/ci/rust-compiler-cache-env.sh") == 1
    assert compile.count("--network none --read-only") == 1
    assert '--volume "$cache_dir:/opt/marty-cache/data:rw"' in compile
    assert "SCCACHE_GHA_RUNTIME_TOKEN" not in compile and "ACTIONS_RUNTIME_TOKEN" not in compile
    restore = steps["Restore trusted offline compiler objects"]
    save = steps["Save successful trusted-main offline compiler objects"]
    assert "actions/cache/restore@" in restore["uses"]
    assert "actions/cache/save@" in save["uses"]
    assert restore["continue-on-error"] and save["continue-on-error"]
    save_condition = " ".join(save["if"].split())
    trusted_repository = (
        "(github.repository == 'ElevenID/marty-ui' || github.repository == 'ElevenID/application') "
        "&& github.repository_id == '1140864197'"
    )
    for restriction in ("vars.PRIVATE_FORKS_ENABLED != 'true'", "success()", trusted_repository,
                        "github.ref == 'refs/heads/main'", "github.event_name == 'schedule'",
                        "github.event_name == 'workflow_dispatch'", "matrix.lane == 'flow'"):
        assert restriction in save_condition
    assert "pull_request" not in save["if"] and "merge_group" not in save["if"]
    assert job["env"]["SCCACHE_GHA_RW_MODE"] == "READ_ONLY"

@pytest.mark.parametrize("replacement", [
    "rust:1.95-bookworm@sha256:" + "1" * 64,
    "ghcr.io/elevenid/marty-ui-oss/rust-build-base:latest",
    "ghcr.io/other/rust-build-base@sha256:" + "1" * 64,
])
def test_only_the_pinned_organization_compiler_is_accepted(tmp_path, replacement):
    key_fixture(tmp_path)
    recipe = tmp_path / "services/Dockerfile"
    original = KEY.builder_reference(tmp_path)
    recipe.write_text(recipe.read_text().replace(original, replacement))
    with pytest.raises(ValueError, match="exact shared Ubuntu compiler digest"):
        KEY.builder_reference(tmp_path)
