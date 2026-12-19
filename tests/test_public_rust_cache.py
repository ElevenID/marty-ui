import hashlib
import io
import json
import os
import runpy
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
import zipfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
CACHE = runpy.run_path(str(ROOT / "scripts/ci/public_rust_cache.py"))
OBJECT = "a/b/" + "ab" + "1" * 62
WORKSPACE = "/home/runner/work/marty-ui/marty-ui"
TARGET = WORKSPACE + "/rust/target"


def put(archive, name, data):
    header = tarfile.TarInfo(name)
    header.size = len(data)
    archive.addfile(header, io.BytesIO(data))


@pytest.mark.parametrize("archive_matches", [True, False])
def test_cache_tool_install_requires_exact_archive_without_launching_it(
    tmp_path, monkeypatch, archive_matches
):
    install = CACHE["install_sccache"]
    state = install.__globals__
    fixture = tmp_path / "fixture.tar.gz"
    executable = tmp_path / "sccache"
    payload = b"pinned executable"
    with tarfile.open(fixture, "w:gz") as archive:
        put(archive, f'{state["SCCACHE_RELEASE"]}/sccache', payload)

    def download(*args, **kwargs):
        assert args[0] == "curl"
        assert kwargs["timeout"] == 40
        args[args.index("--output") + 1].write_bytes(fixture.read_bytes())

    monkeypatch.setitem(state, "run", download)
    monkeypatch.setitem(
        state, "SCCACHE_ARCHIVE_SHA256",
        CACHE["digest"](fixture) if archive_matches else "0" * 64,
    )
    if archive_matches:
        install(tmp_path, executable)
        assert executable.read_bytes() == payload
    else:
        with pytest.raises(ValueError, match="release archive digest differs"):
            install(tmp_path, executable)
        assert not executable.exists()


def test_registry_wrapper_routes_only_public_rust_sources_and_exposes_counters(tmp_path):
    shell = shutil.which("bash")
    if shell is None:
        pytest.skip("a shell is required to exercise the Linux compiler dispatcher")
    cache = tmp_path / "cache tool"
    compiler = tmp_path / "compiler"
    cache.write_text("#!/bin/sh\nprintf 'cached:%s\\n' \"$*\"\n")
    compiler.write_text("#!/bin/sh\nprintf 'direct:%s\\n' \"$*\"\n")
    for binary in (cache, compiler):
        binary.chmod(0o755)
    wrapper = tmp_path / "registry-rustc"
    wrapper.write_text(CACHE["registry_wrapper"](str(cache)))

    public = "/home/runner/.cargo/registry/src/index.test/fixture/src/lib.rs"
    private = "/home/runner/.cargo/git/checkouts/private/fixture/src/lib.rs"
    for args, prefix in (
        ([str(compiler), public], "cached:"),
        ([str(compiler), private], "direct:"),
        ([str(compiler), "/workspace/service/src/lib.rs"], "direct:"),
        ([str(compiler), "/workspace/service/build.c"], "direct:"),
        (["--show-stats"], "cached:"),
    ):
        assert subprocess.check_output([shell, str(wrapper), *args], text=True).startswith(prefix)


@pytest.mark.skipif(sys.platform != "linux", reason="generated compiler wrapper is Linux-only")
def test_registry_wrapper_preserves_cargo_binary_path_environment(tmp_path):
    wrapper = tmp_path / "registry-rustc"
    wrapper.write_text(CACHE["registry_wrapper"]("/unneeded/cache"))
    wrapper.chmod(0o755)
    key = "CARGO_BIN_EXE_marty-revocation-profile"
    result = subprocess.check_output(
        [str(wrapper), sys.executable, "-c", f"import os; print(os.environ[{key!r}])"],
        env={**os.environ, key: "/candidate/bin/marty-revocation-profile"},
        text=True,
    )
    assert result.strip() == "/candidate/bin/marty-revocation-profile"


@pytest.mark.skipif(sys.platform != "linux", reason="compiler image uses Linux sh")
@pytest.mark.parametrize("rustup_mode", ["absent", "installed", "broken"])
def test_image_compiler_digest_resolves_the_actual_compiler(tmp_path, rustup_mode):
    toolchain = tmp_path / "toolchain" / "rustc"
    toolchain.parent.mkdir()
    toolchain.write_bytes(b"compiler binary")
    toolchain.chmod(0o755)
    entry = tmp_path / "rustc"
    if rustup_mode == "absent":
        entry.symlink_to(toolchain)
    else:
        entry.write_bytes(b"rustup proxy")
        entry.chmod(0o755)
        rustup = tmp_path / "rustup"
        command = 'printf "%s\n" "$MARTY_FIXTURE_COMPILER"' if rustup_mode == "installed" else "exit 1"
        rustup.write_text(f"#!/bin/sh\n{command}\n")
        rustup.chmod(0o755)

    checksum = tmp_path / "sha256sum"
    checksum.symlink_to(shutil.which("sha256sum"))
    result = subprocess.run(
        ["/bin/sh", "-ec", CACHE["IMAGE_COMPILER_DIGEST"]],
        env={"PATH": str(tmp_path), "MARTY_FIXTURE_COMPILER": str(toolchain)},
        capture_output=True,
        text=True,
    )
    if rustup_mode == "broken":
        assert result.returncode != 0
        assert result.stdout == ""
    else:
        result.check_returncode()
        assert result.stdout.split()[0] == hashlib.sha256(toolchain.read_bytes()).hexdigest()


def test_reviewed_recipe_has_verified_public_groups(monkeypatch):
    monkeypatch.chdir(ROOT)
    recipe, identity, packages = CACHE["read_recipe"]()
    assert len(identity) == 64
    assert packages
    assert len(set().union(*(set(g["public_unit_keys"]) for g in recipe["groups"]))) == 792


def test_release_recipe_matches_the_pinned_compiler_and_public_dependencies(monkeypatch):
    monkeypatch.chdir(ROOT)
    recipe, identity = CACHE["load_recipe"](CACHE["RELEASE_RECIPE"])
    group, = recipe["groups"]
    assert len(group["public_unit_keys"]) == len(set(group["public_unit_keys"])) == 739
    assert identity != CACHE["load_recipe"]()[1]


def test_release_cache_seed_has_a_separate_production_identity(monkeypatch, tmp_path):
    monkeypatch.chdir(ROOT)
    recipe, digest = CACHE["load_recipe"](CACHE["RELEASE_RECIPE"])
    output = tmp_path / "compiler-cache.tar"
    state = CACHE["produce"].__globals__
    asked = []

    def existing(repository, identity):
        asked.append((repository, identity))
        return True

    monkeypatch.setitem(state, "seed_artifact", existing)
    CACHE["produce"]("ElevenID/marty-ui", output, release_profile=True)
    identity = CACHE["release_seed_identity"](digest)
    assert identity != CACHE["seed_identity"](digest, "/build/rust/target", cargo_term_color="")
    assert asked == [("ElevenID/marty-ui", identity)]
    assert not output.exists()
    assert CACHE["seed_identity"](digest, TARGET) != identity
    assert CACHE["metadata"](
        recipe, digest, "a" * 64, "/build/rust/target",
        cargo_home="/opt/private-cargo", cargo_term_color="",
    )["cargo_home"] == "/opt/private-cargo"
    wrapper = CACHE["registry_wrapper"]("/usr/local/bin/sccache", cargo_home="/opt/private-cargo")
    assert "/opt/private-cargo/registry/src/" in wrapper


@pytest.mark.parametrize("release_profile", [False, True])
def test_producer_compiler_environment_matches_its_consumer(monkeypatch, tmp_path, release_profile):
    monkeypatch.chdir(ROOT)
    namespace = CACHE["produce"].__globals__
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    monkeypatch.setenv("GITHUB_WORKSPACE", "/home/runner/work/marty-ui/marty-ui")
    monkeypatch.setattr(os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(os, "getgid", lambda: 1000, raising=False)
    monkeypatch.setitem(namespace, "seed_artifact", lambda *args: None)
    monkeypatch.setitem(namespace, "public_unit_keys", lambda *args, **kwargs: {"key"})
    monkeypatch.setitem(namespace, "load_recipe", lambda path: (
        {"compiler_image": "pinned-image", "groups": [
            {"cargo_toml": "manifest", "cargo_lock": "lock", "public_unit_keys": ["key"]}
        ]}, "recipe"
    ))
    monkeypatch.setitem(namespace, "metadata", lambda *args, **kwargs: {})
    monkeypatch.setitem(namespace, "pack_seed", lambda *args: None)
    commands = []

    def operation(*args, **kwargs):
        commands.append(args)
        if "-ec" in args:
            return b"a" * 64
        return b"{}"

    monkeypatch.setitem(namespace, "run", operation)
    CACHE["produce"]("ElevenID/marty-ui", tmp_path / "seed.tar", release_profile=release_profile)
    fetch, = [args for args in commands if "fetch" in args]
    compile, = [args for args in commands if "RUSTC_WRAPPER=/registry-rustc" in args]
    assert "CARGO_NET_OFFLINE=true" not in fetch
    if release_profile:
        assert compile[compile.index("--workdir") + 1] == "/build/rust"
        assert "CARGO_NET_OFFLINE=true" in compile
        assert not any(arg.startswith(("CARGO_TARGET_DIR=", "CARGO_INCREMENTAL=")) for arg in compile)
        assert any(arg.endswith("target=/build/rust/target") for arg in compile)
    else:
        assert compile[compile.index("--workdir") + 1] == "/fixture"
        assert {"CARGO_INCREMENTAL=0", "CARGO_TARGET_DIR=" + TARGET} <= set(compile)
        assert "CARGO_NET_OFFLINE=true" not in compile

@pytest.fixture
def projected_lock(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    recipe, _, packages = CACHE["read_recipe"]()
    source_recipe = Path(".github/rust-public-cache/recipe.json")
    recipe_path = tmp_path / source_recipe
    recipe_path.parent.mkdir(parents=True)
    recipe_path.write_bytes(source_recipe.read_bytes())
    monkeypatch.chdir(tmp_path)
    dockerfile = Path("services/Dockerfile")
    dockerfile.parent.mkdir()
    dockerfile.write_text(f'FROM {recipe["compiler_image"]} AS rust-service-base\n')
    lock = Path("rust/Cargo.lock")
    lock.parent.mkdir()
    lock.write_text("".join(
        "[[package]]\n"
        + "".join(
            f"{key} = {json.dumps(value)}\n"
            for key, value in zip(("name", "version", "source", "checksum"), package)
        )
        for package in sorted(packages)
    ))
    return lock


def test_unrelated_lockfile_update_keeps_the_same_seed_identity(projected_lock):
    recipe, identity = CACHE["load_recipe"]()
    with projected_lock.open("a", encoding="utf-8") as stream:
        stream.write(
            '\n[[package]]\nname = "test-unrelated-cache-dependency"\nversion = "0.1.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{"9" * 64}"\n'
        )

    assert CACHE["load_recipe"]() == (recipe, identity)


def test_lockfile_newline_changes_keep_the_same_seed_identity(projected_lock):
    recipe, identity = CACHE["load_recipe"]()
    canonical = projected_lock.read_bytes().replace(b"\r\n", b"\n")
    projected_lock.write_bytes(canonical.replace(b"\n", b"\r\n"))

    assert CACHE["load_recipe"]() == (recipe, identity)


def test_changed_public_dependency_uses_cold_build(projected_lock, monkeypatch, capsys):
    import tomllib

    recipe, _ = CACHE["load_recipe"]()
    checksum = next(
        package["checksum"]
        for package in tomllib.loads(recipe["groups"][0]["cargo_lock"])["package"]
        if "checksum" in package
    )
    lock = projected_lock.read_text()
    assert lock.count(f'checksum = "{checksum}"') == 1
    projected_lock.write_text(lock.replace(f'checksum = "{checksum}"', f'checksum = "{"0" * 64}"'))

    with pytest.raises(CACHE["IncompatibleRecipe"], match="public seed dependency changed"):
        CACHE["load_recipe"]()

    def unexpected_call(*args, **kwargs):
        pytest.fail("the stale recipe attempted to contact a remote")

    monkeypatch.setitem(CACHE["produce"].__globals__, "run", unexpected_call)
    monkeypatch.setitem(CACHE["restore"].__globals__, "seed_artifact", unexpected_call)
    CACHE["produce"]("ElevenID/marty-ui", Path("seed.tar"))
    assert "until the recipe is refreshed" in capsys.readouterr().out
    assert not Path("seed.tar").exists()
    monkeypatch.setenv("GITHUB_ENV", str(Path.cwd() / "github-env"))
    monkeypatch.setenv("GITHUB_OUTPUT", str(Path.cwd() / "github-output"))
    monkeypatch.setattr(sys, "argv", ["public_rust_cache.py", "restore", "--repository", "ElevenID/marty-ui"])
    CACHE["main"]()
    assert "Running the normal build." in capsys.readouterr().out
    assert not Path("github-env").exists()
    assert not Path("github-output").exists()


def test_seed_round_trip_keeps_compiler_identity_and_copies_only_objects(tmp_path):
    objects = tmp_path / "objects"
    record = objects / OBJECT
    record.parent.mkdir(parents=True)
    record.write_bytes(b"object")
    seed = tmp_path / "compiler-cache.tar"
    metadata = {"cargo_home": "/home/runner/.cargo", "rustc_sha256": "1" * 64}
    CACHE["pack_seed"](seed, objects, metadata)
    output = tmp_path / "restored"
    CACHE["unpack_seed"](seed, output, metadata)
    assert (output / OBJECT).read_bytes() == b"object"
    with pytest.raises(ValueError, match="identity mismatch"):
        CACHE["unpack_seed"](seed, tmp_path / "wrong", {**metadata, "rustc_sha256": "2" * 64})
    assert not (tmp_path / "wrong").exists()


@pytest.mark.parametrize("path", ["objects/../escape", "objects/a/b/short", "objects/b/a/ab" + "1" * 62])
def test_seed_rejects_unsafe_or_incompatible_object_paths(tmp_path, path):
    seed = tmp_path / "compiler-cache.tar"
    with tarfile.open(seed, "w") as archive:
        put(archive, "seed.json", b'{"schema": 1}')
        put(archive, path, b"object")
    with pytest.raises(ValueError, match="object path"):
        CACHE["unpack_seed"](seed, tmp_path / "output", {"schema": 1})
    assert not (tmp_path / "output").exists()


def test_seed_rejects_duplicate_objects_and_symlinks(tmp_path):
    for case in ("duplicate", "link"):
        seed = tmp_path / f"{case}.tar"
        with tarfile.open(seed, "w") as archive:
            put(archive, "seed.json", b'{"schema": 1}')
            if case == "duplicate":
                put(archive, "objects/" + OBJECT, b"object")
                put(archive, "objects/" + OBJECT, b"duplicate")
            else:
                link = tarfile.TarInfo("objects/" + OBJECT)
                link.type = tarfile.SYMTYPE
                link.linkname = "/outside"
                archive.addfile(link)
        with pytest.raises(ValueError, match="cache"):
            CACHE["unpack_seed"](seed, tmp_path / case, {"schema": 1})


def test_artifact_selection_requires_same_repository_main_and_the_producer_workflow(monkeypatch):
    ref = "a" * 40
    identity = "b" * 64
    good = {"id": 3, "name": f"rust-public-compiler-seed-{identity}", "expired": False,
            "size_in_bytes": 1, "workflow_run": {"id": 10, "repository_id": 1140864197,
                                                  "head_repository_id": 1140864197, "head_sha": ref}}
    fork = {**good, "id": 1, "workflow_run": {**good["workflow_run"], "head_repository_id": 1}}
    wrong = {**good, "id": 2, "workflow_run": {**good["workflow_run"], "id": 11}}

    def api(endpoint):
        if "actions/artifacts?" in endpoint:
            return {"artifacts": [fork, wrong, good]}
        return {"path": ".github/workflows/warm-dependency-caches.yml",
                "head_branch": "main", "event": "push" if endpoint.endswith("/10") else "pull_request",
                "conclusion": "success", "head_sha": ref}

    monkeypatch.setitem(CACHE["seed_artifact"].__globals__, "gh_json", api)
    assert CACHE["seed_artifact"]("ElevenID/marty-ui", identity) == (good, ref)


def test_seed_identity_changes_with_the_hosted_target(monkeypatch):
    recipe_digest = "e" * 64
    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE)
    assert CACHE["hosted_target_dir"]() == TARGET
    original = CACHE["seed_identity"](recipe_digest, TARGET)

    monkeypatch.setenv("GITHUB_WORKSPACE", "/home/runner/work/application/application")
    renamed = CACHE["hosted_target_dir"]()
    assert CACHE["seed_identity"](recipe_digest, renamed) != original

    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE + "/../alternate")
    with pytest.raises(ValueError, match="standard hosted checkout path"):
        CACHE["hosted_target_dir"]()


def test_seed_identity_excludes_previous_cargo_color_profile():
    recipe_digest = "e" * 64
    legacy = hashlib.sha256(f"{recipe_digest}\n{TARGET}".encode()).hexdigest()
    expected = hashlib.sha256(f"{recipe_digest}\n{TARGET}\nCARGO_TERM_COLOR=always".encode()).hexdigest()
    assert CACHE["seed_identity"](recipe_digest, TARGET) == expected != legacy


def test_restore_refuses_a_different_cargo_color_before_lookup(monkeypatch):
    monkeypatch.chdir(ROOT)
    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.delenv("RUSTFLAGS", raising=False)
    monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
    monkeypatch.setenv("CARGO_TERM_COLOR", "never")
    monkeypatch.setitem(CACHE["restore"].__globals__, "seed_artifact", lambda *_: pytest.fail("looked up a mismatched seed"))
    with pytest.raises(ValueError, match="Cargo color does not match the public seed"):
        CACHE["restore"]("ElevenID/marty-ui")


def test_restore_refuses_an_explicit_different_target(monkeypatch):
    monkeypatch.chdir(ROOT)
    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE)
    monkeypatch.setenv("CARGO_TARGET_DIR", "/tmp/different-target")
    with pytest.raises(ValueError, match="configured Cargo target directory"):
        CACHE["restore"]("ElevenID/marty-ui")


@pytest.mark.parametrize("variable", ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"])
def test_restore_preserves_unmatched_compiler_flags(tmp_path, monkeypatch, variable):
    monkeypatch.chdir(ROOT)
    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setenv(variable, "-Ccodegen-units=1")
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "github-env"))
    with pytest.raises(ValueError, match="existing Rust compiler flags"):
        CACHE["restore"]("ElevenID/marty-ui")
    assert not (tmp_path / "github-env").exists()


@pytest.mark.parametrize(
    ("timeout_stage", "expected"),
    [(None, None), ("lookup", "artifact metadata lookup exceeded 12s"),
     ("download", "download exceeded 30s"), ("attestation", "attestation verification exceeded 45s")],
)
def test_unverified_archive_never_reaches_compiler_or_env(tmp_path, monkeypatch, capsys, timeout_stage, expected):
    glob = CACHE["restore"].__globals__
    ref = "9" * 40
    compiler = tmp_path / "rustc"
    compiler.write_bytes(b"compiler")
    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.delenv("RUSTFLAGS", raising=False)
    monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
    monkeypatch.setenv("CARGO_HOME", "/home/runner/.cargo")
    monkeypatch.setenv("CARGO_TERM_COLOR", "always")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "github-env"))
    monkeypatch.setitem(glob, "load_recipe", lambda: ({}, "e" * 64))
    def select(*_):
        if timeout_stage == "lookup":
            raise subprocess.TimeoutExpired(["gh", "api"], 12)
        return {"id": 8}, ref

    monkeypatch.setitem(glob, "seed_artifact", select)

    def download(args, stdout, *, check, timeout):
        assert args[-1].endswith("/artifacts/8/zip")
        assert check and timeout == 30
        assert timeout_stage != "lookup"
        if timeout_stage == "download":
            stdout.write(b"partial download")
            raise subprocess.TimeoutExpired(args, timeout)
        with zipfile.ZipFile(stdout, "w") as archive:
            archive.writestr("compiler-cache.tar", "not trusted")

    monkeypatch.setattr(subprocess, "run", download)

    def command(*args, **kwargs):
        if args[0] == "rustup":
            return str(compiler).encode()
        assert timeout_stage not in {"lookup", "download"}
        assert args[:3] == ("gh", "attestation", "verify")
        assert ("--source-digest", ref) == args[-2:]
        if timeout_stage == "attestation":
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        raise subprocess.CalledProcessError(1, args)

    monkeypatch.setitem(glob, "run", command)
    if timeout_stage is not None:
        monkeypatch.setattr(sys, "argv", ["public_rust_cache.py", "restore", "--repository", "ElevenID/marty-ui"])
        CACHE["main"]()
        assert capsys.readouterr().out == f"Public compiler seed {expected}. Running the normal build.\n"
        assert not list(tmp_path.glob("public-seed-download-*"))
    else:
        with pytest.raises(subprocess.CalledProcessError):
            CACHE["restore"]("ElevenID/marty-ui")
    assert not (tmp_path / "github-env").exists()
    assert not (tmp_path / "verified-public-rust-objects").exists()


def test_verified_seed_enables_only_job_local_compiler_storage(tmp_path, monkeypatch, projected_lock):
    bound = CACHE["restore"].__globals__
    recipe, identity = CACHE["load_recipe"]()
    compiler = tmp_path / "rustc"
    compiler.write_bytes(b"pinned compiler")
    objects = tmp_path / "objects"
    file = objects / OBJECT
    file.parent.mkdir(parents=True)
    file.write_bytes(b"public object")
    seed = tmp_path / "test-seed.tar"
    metadata = CACHE["metadata"](recipe, identity, CACHE["digest"](compiler), TARGET)
    assert metadata["cargo_term_color"] == "always"
    CACHE["pack_seed"](seed, objects, metadata)
    monkeypatch.setenv("GITHUB_WORKSPACE", WORKSPACE)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.delenv("RUSTFLAGS", raising=False)
    monkeypatch.delenv("CARGO_ENCODED_RUSTFLAGS", raising=False)
    monkeypatch.setenv("CARGO_HOME", "/home/runner/.cargo")
    monkeypatch.setenv("CARGO_TERM_COLOR", "always")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "github-env"))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "github-output"))
    monkeypatch.setitem(bound, "seed_artifact", lambda *_: ({"id": 8}, "a" * 40))

    def download(args, stdout, **kwargs):
        assert args[-1].endswith("/artifacts/8/zip")
        with zipfile.ZipFile(stdout, "w") as archive:
            archive.write(seed, "compiler-cache.tar")

    order = []

    def command(*args, **kwargs):
        if args[0] == "rustup":
            return str(compiler).encode()
        if args[:3] == ("gh", "attestation", "verify"):
            order.append("attestation")
            return b"verified"
        order.append("local compiler probe")
        assert args[-1] == "-vV"
        assert kwargs["env"]["SCCACHE_GHA_ENABLED"] == "false"
        assert kwargs["env"]["CARGO_TARGET_DIR"] == TARGET
        assert kwargs["env"]["RUSTFLAGS"] == "-C link-arg=-fuse-ld=mold"
        assert (Path(kwargs["env"]["SCCACHE_DIR"]) / OBJECT).read_bytes() == b"public object"
        return b"rustc"

    def install(scratch, executable):
        assert order == ["attestation"]
        assert executable == tmp_path / "marty-public-cache-tool" / "sccache"
        executable.write_bytes(b"pinned sccache")

    monkeypatch.setattr(subprocess, "run", download)
    monkeypatch.setitem(bound, "run", command)
    monkeypatch.setitem(bound, "install_sccache", install)
    CACHE["restore"]("ElevenID/marty-ui")
    assert order == ["attestation", "local compiler probe"]
    env = (tmp_path / "github-env").read_text().splitlines()
    assert f"RUSTC_WRAPPER={tmp_path / 'marty-public-cache-tool' / 'registry-rustc'}" in env
    assert "SCCACHE_GHA_ENABLED=false" in env
    assert f"CARGO_TARGET_DIR={TARGET}" in env
    assert "RUSTFLAGS=-C link-arg=-fuse-ld=mold" in env
    assert (tmp_path / "github-output").read_text() == "restored=true\n"


@pytest.mark.parametrize("variant", ["accepted", "foreign_metadata", "unsigned"])
def test_release_context_restores_only_after_attestation_and_preserves_signed_compiler_identity(
    monkeypatch, tmp_path, variant
):
    monkeypatch.chdir(ROOT)
    state = CACHE["restore_release_context"].__globals__
    recipe, identity = CACHE["load_recipe"](CACHE["RELEASE_RECIPE"])
    target = "/build/rust/target"
    metadata = CACHE["metadata"](
        recipe, identity, "a" * 64, target, cargo_home="/opt/private-cargo", cargo_term_color=""
    )
    archive_metadata = {**metadata, "target_dir": "/other/target"} if variant == "foreign_metadata" else metadata
    objects = tmp_path / "objects"
    cache_object = objects / OBJECT
    cache_object.parent.mkdir(parents=True)
    cache_object.write_bytes(b"qualified public object")
    tar = tmp_path / "compiler-cache.tar"
    CACHE["pack_seed"](tar, objects, archive_metadata)
    wrapper = tmp_path / "fixture.zip"
    with zipfile.ZipFile(wrapper, "w") as zipped:
        zipped.write(tar, tar.name)
    artifact = {"id": 123, "digest": "sha256:" + CACHE["digest"](wrapper)}
    commit = "1" * 40
    calls = []

    def selected(repository, selected_identity):
        assert repository == "ElevenID/marty-ui"
        assert selected_identity == CACHE["release_seed_identity"](identity)
        return artifact, commit

    def operation(phase, command, *args, **kwargs):
        calls.append(phase)
        if phase == "release artifact metadata lookup":
            return command(*args)
        if phase == "download":
            assert args[0][-1].endswith("/artifacts/123/zip")
            kwargs["stdout"].write(wrapper.read_bytes())
        else:
            assert phase == "attestation verification"
            assert args[:3] == ("gh", "attestation", "verify")
            assert args[-4:] == ("--source-ref", "refs/heads/main", "--source-digest", commit)
            if variant == "unsigned":
                raise subprocess.SubprocessError("signature refused")

    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    marker = tmp_path / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(marker))
    monkeypatch.setitem(state, "seed_artifact", selected)
    monkeypatch.setitem(state, "restore_phase", operation)
    output = tmp_path / "verified-seed-context"
    if variant == "unsigned":
        with pytest.raises(subprocess.SubprocessError, match="signature refused"):
            CACHE["restore_release_context"]("ElevenID/marty-ui", output)
        assert not output.exists()
        assert not marker.exists()
    elif variant == "foreign_metadata":
        with pytest.raises(ValueError, match="compiler or seed identity mismatch"):
            CACHE["restore_release_context"]("ElevenID/marty-ui", output)
        assert not output.exists()
        assert not marker.exists()
    else:
        CACHE["restore_release_context"]("ElevenID/marty-ui", output)
        assert json.loads((output / "seed.json").read_bytes()) == metadata
        assert (output / "objects" / OBJECT).read_bytes() == cache_object.read_bytes()
        assert marker.read_text() == "restored=true\n"
    assert calls == ["release artifact metadata lookup", "download", "attestation verification"]


def test_release_fanout_reuses_only_the_verified_registry_seed():
    dockerfile = (ROOT / "services/Dockerfile").read_text()
    seed_mount = (
        "--mount=type=bind,from=marty-release-compiler-seed,source=/,"
        "target=/run/marty-release-seed,ro"
    )
    cache_mount = "--mount=type=tmpfs,target=/run/marty-release-sccache"
    for stage, selection in (
        ("approval", "approval"),
        ("delegated-use", "delegated-use"),
        ("acceptance", "primary"),
    ):
        body = dockerfile.split(
            f"FROM rust-service-primary-libraries AS rust-service-{stage}-builder\n", 1
        )[1].split("\nFROM ", 1)[0]
        assert f"run-public-rust-build build-rust-service-binaries {selection}\n" in body
        assert "id=private_forks_read_token" not in body
        assert body.count(seed_mount) == (0 if stage == "acceptance" else 1)
        assert body.count(cache_mount) == (0 if stage == "acceptance" else 1)
        assert "sharing=private" in body
        assert "type=cache,id=marty-release" not in body
