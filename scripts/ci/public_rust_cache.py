#!/usr/bin/env python3
"""Publish compiler objects from an isolated public build and restore verified seeds."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import functools
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from urllib.parse import urlencode
import zipfile


RECIPE = Path(".github/rust-public-cache/recipe.json")
RELEASE_RECIPE = Path(".github/rust-public-cache/release-recipe.json")
WORKFLOW = ".github/workflows/warm-dependency-caches.yml"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CARGO_HOME = "/home/runner/.cargo"
RELEASE_CARGO_HOME = "/opt/private-cargo"
RELEASE_WORKSPACE = "/build/rust"
RELEASE_TARGET_DIR = f"{RELEASE_WORKSPACE}/target"
SEED_RUSTFLAGS = "-C link-arg=-fuse-ld=mold"
SEED_CARGO_TERM_COLOR = "always"
IMAGE_COMPILER_DIGEST = '''if command -v rustup >/dev/null; then
    compiler=$(rustup which rustc --toolchain 1.95.0)
else
    compiler=$(command -v rustc)
fi
test -x "$compiler"
sha256sum "$compiler"
'''
CANONICAL_REGISTRY = "/usr/local/cargo/registry/"
IMAGE_RE = re.compile(r"ghcr\.io/elevenid/marty-ui-oss/rust-build-base@sha256:[0-9a-f]{64}")
OBJECT_RE = re.compile(r"([0-9a-f])/([0-9a-f])/([0-9a-f]{64})")
SHA_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
MAX_SEED = 1024**3
MAX_OBJECTS = 4096
SEED_DOWNLOAD_TIMEOUT_SECONDS = 30
SCCACHE_RELEASE = "sccache-v0.16.0-x86_64-unknown-linux-musl"
SCCACHE_ARCHIVE_SHA256 = "aec995a83ad3dff3d14b6314e08858b7b73d35ca85a5bcf3d3a9ec07dee35588"


class IncompatibleRecipe(ValueError):
    """The current Application dependencies or compiler no longer match the seed."""


class SeedRestoreTimeout(ValueError):
    """A named, optional compiler-cache restore operation timed out."""


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def run(*args, timeout=120, env=None):
    return subprocess.check_output([str(arg) for arg in args], timeout=timeout, env=env)


def restore_phase(name, operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except subprocess.TimeoutExpired as error:
        raise SeedRestoreTimeout(f"{name} exceeded {error.timeout:g}s") from error


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def registry_packages(document):
    packages = []
    for package in document["package"]:
        source = package.get("source")
        if source is None:
            continue
        require(source == REGISTRY and SHA_RE.fullmatch(package.get("checksum", "")),
                "seed recipe contains a dependency outside the pinned public registry")
        packages.append((package["name"], package["version"], source, package["checksum"]))
    return packages


def read_recipe(path=RECIPE):
    recipe = json.loads(path.read_bytes())
    require(recipe["schema"] == 1, "unsupported seed recipe")
    require(SHA_RE.fullmatch(recipe["application_lock_sha256"]),
            "invalid source lockfile digest in the seed recipe")
    image = recipe["compiler_image"]
    require(IMAGE_RE.fullmatch(image), "invalid pinned compiler image")
    packages = set()
    for group in recipe["groups"]:
        manifest = tomllib.loads(group["cargo_toml"])
        for section in ("dependencies", "build-dependencies"):
            for dependency in manifest.get(section, {}).values():
                require(set(dependency) == {"package", "version", "default-features", "features"},
                        "unexpected dependency fields in the public seed manifest")
                require(dependency["version"].startswith("="), "unpinned seed dependency")
        require(set(manifest) <= {"package", "dependencies", "build-dependencies"},
                "unexpected public seed manifest section")
        lock = tomllib.loads(group["cargo_lock"])
        require(sum("source" not in p for p in lock["package"]) == 1,
                "unexpected workspace packages in the public seed lockfile")
        packages.update(registry_packages(lock))
        require(group["public_unit_keys"] and all(SHA_RE.fullmatch(k) for k in group["public_unit_keys"]),
                "invalid public unit keys")
    return recipe, digest(path), packages


def load_recipe(path=RECIPE):
    recipe, recipe_digest, packages = read_recipe(path)
    dockerfile = Path("services/Dockerfile").read_text()
    if f'FROM {recipe["compiler_image"]} AS rust-service-base' not in dockerfile.splitlines():
        raise IncompatibleRecipe("the pinned compiler image changed")
    application = tomllib.loads(Path("rust/Cargo.lock").read_text())
    allowed = set(registry_packages({"package": [p for p in application["package"]
                                                if p.get("source") == REGISTRY]}))
    if not packages <= allowed:
        raise IncompatibleRecipe("a pinned public seed dependency changed")
    return recipe, recipe_digest


def public_unit_keys(graph, *, cargo_home=CARGO_HOME):
    units = graph["units"]

    @functools.cache
    def key(index):
        unit = units[index]
        require(unit["pkg_id"].startswith(REGISTRY + "#"), "nonpublic unit in seed dependency closure")
        value = {name: item for name, item in unit.items() if name != "dependencies"}
        target = value["target"] = dict(value["target"])
        target["src_path"] = target["src_path"].replace(cargo_home + "/registry/", CANONICAL_REGISTRY, 1)
        value["dependencies"] = sorted(
            json.dumps({**{k: v for k, v in edge.items() if k != "index"}, "unitKey": key(edge["index"])},
                       sort_keys=True)
            for edge in unit["dependencies"]
        )
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()

    return {key(i) for i, unit in enumerate(units) if unit["pkg_id"].startswith("registry+")}


def object_name(name):
    match = OBJECT_RE.fullmatch(name)
    require(match and match[3].startswith(match[1] + match[2]), "invalid compiler object path")


def pack_seed(output, objects, metadata):
    files = []
    for path in objects.rglob("*"):
        require(not path.is_symlink(), "symlink in object seed")
        if path.is_dir():
            continue
        name = path.relative_to(objects).as_posix()
        object_name(name)
        require(path.is_file(), "nonregular object")
        files.append((name, path))
    require(0 < len(files) <= MAX_OBJECTS and sum(p.stat().st_size for _, p in files) < MAX_SEED,
            "object seed exceeds the artifact budget")
    with tarfile.open(output, "w") as seed:
        body = json.dumps(metadata, sort_keys=True).encode()
        header = tarfile.TarInfo("seed.json")
        header.size = len(body)
        seed.addfile(header, io.BytesIO(body))
        for name, path in sorted(files):
            header = tarfile.TarInfo("objects/" + name)
            header.size = path.stat().st_size
            with path.open("rb") as handle:
                seed.addfile(header, handle)


def unpack_seed(path, destination, metadata):
    with tarfile.open(path, "r:") as seed:
        first = seed.next()
        require(first is not None and first.name == "seed.json" and first.isfile()
                and 0 < first.size <= 8192, "invalid seed metadata member")
        require(json.load(seed.extractfile(first)) == metadata, "compiler or seed identity mismatch")
        seen = set()
        total = 0
        for member in iter(seed.next, None):
            require(member.isfile() and member.name.startswith("objects/"), "unexpected cache member")
            name = member.name.removeprefix("objects/")
            object_name(name)
            total += member.size
            require(name not in seen and member.size > 0 and total < MAX_SEED
                    and len(seen) < MAX_OBJECTS, "invalid cache inventory")
            seen.add(name)
            path = destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with seed.extractfile(member) as origin, path.open("xb") as handle:
                shutil.copyfileobj(origin, handle)
        require(seen, "empty compiler seed")


def hosted_target_dir():
    workspace = os.environ.get("GITHUB_WORKSPACE", "")
    require(re.fullmatch(r"/home/runner/work/([A-Za-z0-9][A-Za-z0-9_.-]*)/\1", workspace),
            "the public seed requires the standard hosted checkout path")
    return workspace + "/rust/target"


def seed_identity(recipe_digest, target_dir, *, cargo_term_color=SEED_CARGO_TERM_COLOR):
    # sccache keys depend on both the Rust target path and Cargo environment.
    material = f"{recipe_digest}\n{target_dir}\nCARGO_TERM_COLOR={cargo_term_color}"
    return hashlib.sha256(material.encode()).hexdigest()


def release_seed_identity(recipe_digest):
    identity = seed_identity(recipe_digest, RELEASE_TARGET_DIR, cargo_term_color="")
    # sccache includes Cargo's environment in its key. Keep objects produced
    # with the earlier explicit target and incremental settings in a separate namespace.
    return hashlib.sha256(f"{identity}\nproduction-cargo-environment-v2".encode()).hexdigest()


def metadata(recipe, recipe_digest, compiler_hash, target_dir, *, cargo_home=CARGO_HOME,
             cargo_term_color=SEED_CARGO_TERM_COLOR):
    return {"schema": 1, "recipe_sha256": recipe_digest, "lock_sha256": recipe["application_lock_sha256"],
            "image": recipe["compiler_image"], "cargo_home": cargo_home, "rustc_sha256": compiler_hash,
            "target_dir": target_dir, "cargo_term_color": cargo_term_color}


def gh_json(endpoint):
    return json.loads(run("gh", "api", endpoint, timeout=12))


def seed_artifact(repository, identity):
    name = f"rust-public-compiler-seed-{identity}"
    query = urlencode({"name": name, "per_page": 5})
    listing = gh_json(f"repos/{repository}/actions/artifacts?{query}")
    for artifact in listing["artifacts"]:
        source = artifact.get("workflow_run") or {}
        if artifact["name"] != name or artifact["expired"] or not 0 < artifact["size_in_bytes"] <= MAX_SEED:
            continue
        if source.get("repository_id") != 1140864197 or source.get("head_repository_id") != 1140864197:
            continue
        manifest = gh_json(f"repos/{repository}/actions/runs/{source['id']}")
        if (manifest["path"] == WORKFLOW and manifest["head_branch"] == "main"
                and manifest["event"] in {"push", "workflow_dispatch"} and manifest["conclusion"] == "success"
                and manifest["head_sha"] == source.get("head_sha") and COMMIT_RE.fullmatch(manifest["head_sha"])):
            return artifact, manifest["head_sha"]
    return None


def install_sccache(scratch, binary):
    archive = scratch / "sccache.tar.gz"
    url = f"https://github.com/mozilla/sccache/releases/download/v0.16.0/{SCCACHE_RELEASE}.tar.gz"
    run("curl", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
        "--max-filesize", "33554432", "--max-time", "35", "--output", archive, url, timeout=40)
    require(digest(archive) == SCCACHE_ARCHIVE_SHA256, "the sccache release archive digest differs")
    with tarfile.open(archive, "r:gz") as tar:
        member = tar.getmember(f"{SCCACHE_RELEASE}/sccache")
        require(member.isfile() and 0 < member.size <= 64 * 1024**2, "invalid sccache executable")
        with tar.extractfile(member) as origin, binary.open("xb") as destination:
            shutil.copyfileobj(origin, destination)
    # The archive digest pins the release. Restore probes it with the actual compiler.
    binary.chmod(0o755)


def registry_wrapper(binary: str, *, cargo_home=CARGO_HOME) -> str:
    cache = shlex.quote(binary)
    registry = shlex.quote(f"{cargo_home}/registry/src/")
    return (
        # Bash preserves Cargo environment keys such as CARGO_BIN_EXE_my-service.
        "#!/bin/bash\nset -eu\n"
        f'case "$1" in --show-stats) exec {cache} "$@";; esac\n'
        "compiler=$1\nshift\n"
        f'for arg do case "$arg" in {registry}*/*.rs) '
        f'exec {cache} "$compiler" "$@";; esac; done\n'
        'exec "$compiler" "$@"\n'
    )


def produce(repository, output, *, release_profile=False):
    recipe_path = RELEASE_RECIPE if release_profile else RECIPE
    try:
        recipe, recipe_digest = load_recipe(recipe_path)
    except IncompatibleRecipe as error:
        print(f"Skipping the public compiler seed until the recipe is refreshed: {error}.")
        return
    if release_profile:
        cargo_home, target_dir = RELEASE_CARGO_HOME, RELEASE_TARGET_DIR
        # Keep the compiler image's default non-interactive color behavior.
        term_color = ""
        cargo_command = ("build", "--release")
        fixture_dir = RELEASE_WORKSPACE
        environment = []
        # Match the private Docker build: Cargo defaults to the workspace
        # target directory and release incremental compilation is disabled by default.
        compile_environment = ["--env", "CARGO_NET_OFFLINE=true"]
        fetch_target = ("--target", "x86_64-unknown-linux-gnu")
        cache_size, compile_timeout = "768M", 1500
    else:
        cargo_home, target_dir = CARGO_HOME, hosted_target_dir()
        term_color = SEED_CARGO_TERM_COLOR
        cargo_command = ("test", "--no-run")
        fixture_dir = "/fixture"
        environment = ["--env", "CARGO_INCREMENTAL=0", "--env", "CARGO_PROFILE_DEV_DEBUG=0", "--env", "CARGO_PROFILE_TEST_DEBUG=0",
                       "--env", f"CARGO_TERM_COLOR={term_color}"]
        compile_environment = ["--env", f"CARGO_TARGET_DIR={target_dir}"]
        fetch_target = ()
        cache_size, compile_timeout = "1024M", 900
    identity = (release_seed_identity(recipe_digest) if release_profile
                else seed_identity(recipe_digest, target_dir, cargo_term_color=term_color))
    if seed_artifact(repository, identity):
        print("The protected branch already has an eligible public compiler seed.")
        return
    image = recipe["compiler_image"]
    runtime_temp = Path(os.environ["RUNNER_TEMP"])
    run("docker", "pull", "--platform", "linux/amd64", image)
    with tempfile.TemporaryDirectory(prefix="public-compiler-producer-", dir=runtime_temp) as temp:
        scratch = Path(temp)
        registry = scratch / "cargo-home"
        objects = scratch / "objects"
        registry.mkdir()
        objects.mkdir()
        wrapper = scratch / "registry-rustc"
        wrapper.write_text(registry_wrapper("/usr/local/bin/sccache", cargo_home=cargo_home), encoding="utf-8")
        wrapper.chmod(0o755)
        common = ["docker", "run", "--rm", "--platform", "linux/amd64", "--read-only",
                  "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                  "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m",
                  "--env", "HOME=/tmp", "--env", f"CARGO_HOME={cargo_home}",
                  "--env", f"RUSTFLAGS={SEED_RUSTFLAGS}",
                  *environment]
        compiler_hash = run(*common, "--network", "none", "--entrypoint", "sh", image, "-ec",
                            IMAGE_COMPILER_DIGEST).decode().split()[0]
        require(SHA_RE.fullmatch(compiler_hash), "invalid compiler digest")
        for group in recipe["groups"]:
            with tempfile.TemporaryDirectory(prefix="group-", dir=scratch) as group_dir:
                build = Path(group_dir)
                fixture, target = build / "fixture", build / "target"
                (fixture / "src").mkdir(parents=True)
                target.mkdir()
                if release_profile:
                    # Docker needs the nested mount point in the read-only workspace.
                    (fixture / "target").mkdir()
                (fixture / "Cargo.toml").write_bytes(group["cargo_toml"].encode())
                (fixture / "Cargo.lock").write_bytes(group["cargo_lock"].encode())
                (fixture / "build.rs").write_text("fn main() {}\n")
                (fixture / "src/main.rs").write_text("fn main() {}\n")
                original_lock = digest(fixture / "Cargo.lock")
                mounts = ["--mount", f"type=bind,source={fixture},target={fixture_dir},readonly",
                          "--workdir", fixture_dir]
                registry_mount = f"type=bind,source={registry},target={cargo_home}"
                run(*common, *mounts, "--mount", registry_mount, "--entrypoint", "cargo",
                    image, "fetch", "--locked", *fetch_target, timeout=420)
                local = [*common, *mounts, "--mount", registry_mount + ",readonly", "--network", "none"]
                plan = run(*common, *mounts, "--mount", registry_mount, "--network", "none",
                           "--env", "RUSTC_BOOTSTRAP=1", "--entrypoint", "cargo", image,
                           *cargo_command, "--locked", "--offline", "--unit-graph", "-Z", "unstable-options")
                require(public_unit_keys(json.loads(plan), cargo_home=cargo_home) == set(group["public_unit_keys"]),
                        "isolated producer unit graph diverged from the approved public group")
                run(*local, "--mount", f"type=bind,source={target},target={target_dir}",
                    "--mount", f"type=bind,source={wrapper},target=/registry-rustc,readonly",
                    "--mount", f"type=bind,source={objects},target=/objects",
                    *compile_environment, "--env", "RUSTC_WRAPPER=/registry-rustc",
                    "--env", "SCCACHE_DIR=/objects", "--env", "SCCACHE_GHA_ENABLED=false",
                    "--env", f"SCCACHE_CACHE_SIZE={cache_size}", "--entrypoint", "cargo", image,
                    *cargo_command, "--locked", "--offline", "-j", "2", timeout=compile_timeout)
                require(digest(fixture / "Cargo.lock") == original_lock, "seed build changed the lockfile")
        pack_seed(output, objects, metadata(recipe, recipe_digest, compiler_hash, target_dir,
                                            cargo_home=cargo_home, cargo_term_color=term_color))
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(f"artifact_name=rust-public-compiler-seed-{identity}\n")



@contextmanager
def verified_seed(repository, artifact, commit, runtime_temp):
    with tempfile.TemporaryDirectory(prefix="public-seed-download-", dir=runtime_temp) as scratch:
        scratch = Path(scratch)
        wrapper = scratch / "artifact.zip"
        with wrapper.open("wb") as handle:
            restore_phase("download", subprocess.run,
                          ["gh", "api", f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"],
                          stdout=handle, check=True, timeout=SEED_DOWNLOAD_TIMEOUT_SECONDS)
        require(wrapper.stat().st_size <= MAX_SEED, "public compiler seed archive exceeds the budget")
        if artifact.get("digest"):
            require(artifact["digest"] == "sha256:" + digest(wrapper), "artifact archive digest mismatch")
        seed = scratch / "compiler-cache.tar"
        with zipfile.ZipFile(wrapper) as outer:
            files = outer.infolist()
            require(len(files) == 1 and files[0].filename == seed.name and 0 < files[0].file_size <= MAX_SEED,
                    "unexpected public compiler seed artifact contents")
            with outer.open(files[0]) as raw, seed.open("xb") as handle:
                shutil.copyfileobj(raw, handle)
        restore_phase("attestation verification", run,
                      "gh", "attestation", "verify", seed, "--repo", repository, "--deny-self-hosted-runners",
                      "--signer-workflow", f"{repository}/{WORKFLOW}", "--source-ref", "refs/heads/main",
                      "--source-digest", commit, timeout=45)
        yield seed, scratch


def restore(repository):
    recipe, recipe_digest = load_recipe()
    target_dir = hosted_target_dir()
    require(os.environ.get("CARGO_TARGET_DIR", target_dir) == target_dir,
            "the configured Cargo target directory does not match the public seed")
    # The runner uses the same mold release via ld. Match the producer's
    # explicit argument as well because sccache hashes the Rust command line.
    require(os.environ.get("RUSTFLAGS", SEED_RUSTFLAGS) in ("", SEED_RUSTFLAGS)
            and not os.environ.get("CARGO_ENCODED_RUSTFLAGS"),
            "existing Rust compiler flags do not match the public seed")
    require(os.environ.get("CARGO_TERM_COLOR") == SEED_CARGO_TERM_COLOR,
            "runner Cargo color does not match the public seed")
    identity = seed_identity(recipe_digest, target_dir)
    require(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")) == CARGO_HOME,
            "runner Cargo home does not match the public seed")
    found = restore_phase("artifact metadata lookup", seed_artifact, repository, identity)
    if found is None:
        print("No completed public compiler seed for this recipe.")
        return
    artifact, commit = found
    require(type(artifact["id"]) is int, "invalid artifact id")
    compiler = Path(restore_phase("compiler lookup", run, "rustup", "which", "rustc",
                                  "--toolchain", "1.95.0").decode().strip())
    runtime_temp = Path(os.environ["RUNNER_TEMP"])
    with verified_seed(repository, artifact, commit, runtime_temp) as (seed, scratch):
        cache = runtime_temp / "verified-public-rust-objects"
        staged = scratch / "objects"
        unpack_seed(seed, staged, metadata(recipe, recipe_digest, digest(compiler), target_dir))
        # sccache interprets a renamed executable as a compiler alias.
        binary = runtime_temp / "marty-public-cache-tool" / "sccache"
        binary.parent.mkdir()
        restore_phase("pinned cache tool installation", install_sccache, scratch, binary)
        require(not cache.exists(), "job already has a populated public seed directory")
        staged.rename(cache)
        local_env = {**os.environ, "CARGO_TARGET_DIR": target_dir, "RUSTFLAGS": SEED_RUSTFLAGS,
                     "SCCACHE_DIR": str(cache), "SCCACHE_GHA_ENABLED": "false",
                     "SCCACHE_CACHE_SIZE": "1024M", "SCCACHE_IGNORE_SERVER_IO_ERROR": "1"}
        restore_phase("compiler wrapper startup", run, binary, compiler, "-vV", env=local_env, timeout=10)
        wrapper = binary.parent / "registry-rustc"
        wrapper.write_text(registry_wrapper(str(binary)), encoding="utf-8")
        wrapper.chmod(0o755)
        with Path(os.environ["GITHUB_ENV"]).open("a", encoding="utf-8") as stream:
            stream.write(f"RUSTC_WRAPPER={wrapper}\nSCCACHE_DIR={cache}\nSCCACHE_GHA_ENABLED=false\n"
                         f"CARGO_TARGET_DIR={target_dir}\nRUSTFLAGS={SEED_RUSTFLAGS}\n"
                         "SCCACHE_CACHE_SIZE=1024M\nSCCACHE_IGNORE_SERVER_IO_ERROR=1\n")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
            stream.write("restored=true\n")
        print("Restored the authenticated public seed into job-local compiler storage.")



def restore_release_context(repository, output):
    recipe, recipe_digest = load_recipe(RELEASE_RECIPE)
    identity = release_seed_identity(recipe_digest)
    found = restore_phase("release artifact metadata lookup", seed_artifact, repository, identity)
    if found is None:
        print("No completed public release compiler seed for this recipe.")
        return
    artifact, commit = found
    require(type(artifact["id"]) is int, "invalid release seed artifact id")
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest") or ""),
            "release seed artifact digest missing")
    runtime_temp = Path(os.environ["RUNNER_TEMP"]).resolve()
    require(output.parent.resolve() == runtime_temp and not output.exists() and not output.is_symlink(),
            "release seed context must be new and local to runner scratch")
    with verified_seed(repository, artifact, commit, runtime_temp) as (seed, scratch):
        # The signed metadata identifies the compiler. BuildKit verifies that
        # its actual compiler has this digest before using any cached object.
        with tarfile.open(seed, "r:") as archive:
            first = archive.next()
            require(first is not None and first.name == "seed.json" and first.isfile()
                    and 0 < first.size <= 8192, "invalid release seed metadata member")
            declared = json.load(archive.extractfile(first))
        compiler_digest = declared.get("rustc_sha256") if type(declared) is dict else None
        require(isinstance(compiler_digest, str) and SHA_RE.fullmatch(compiler_digest),
                "invalid signed release compiler digest")
        expected = metadata(recipe, recipe_digest, compiler_digest, RELEASE_TARGET_DIR,
                            cargo_home=RELEASE_CARGO_HOME, cargo_term_color="")
        staged = scratch / "context"
        unpack_seed(seed, staged / "objects", expected)
        (staged / "seed.json").write_text(json.dumps(expected, sort_keys=True), encoding="utf-8")
        staged.rename(output)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write("restored=true\n")
    print("Restored the authenticated release seed into the local BuildKit context.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("produce", "restore", "restore-release-context"))
    parser.add_argument("--repository", required=True, choices=("ElevenID/marty-ui", "ElevenID/application"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--release-profile", action="store_true")
    args = parser.parse_args()
    if args.action == "produce":
        require(args.output is not None, "--output is required for produce")
        produce(args.repository, args.output, release_profile=args.release_profile)
        return
    if args.release_profile:
        parser.error("--release-profile is supported only for produce")
    if args.action == "restore-release-context":
        require(args.output is not None, "--output is required for restore-release-context")
    try:
        if args.action == "restore-release-context":
            restore_release_context(args.repository, args.output)
        else:
            restore(args.repository)
    except SeedRestoreTimeout as error:
        print(f"Public compiler seed {error}. Running the normal build.")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        print(f"Public compiler seed unavailable ({type(error).__name__}). Running the normal build.")


if __name__ == "__main__":
    main()
