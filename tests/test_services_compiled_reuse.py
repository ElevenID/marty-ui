import json
import re
import subprocess
from pathlib import Path

import pytest

from scripts import prepare_cold_rust_images as cold
from scripts import prepare_services_compiled_reuse as reuse


ROOT = Path(__file__).resolve().parents[1]
IMAGE = "ghcr.io/elevenid/marty-ui-oss/services@sha256:" + "a" * 64
RECIPE = (ROOT / reuse.DOCKERFILE).read_text(encoding="utf-8")
SCRIPT = (ROOT / "scripts/build-rust-service-binaries.sh").read_text(encoding="utf-8")


@pytest.mark.parametrize(("diagnostic", "failures", "attempts", "accepted"), [
    (reuse.PUBLIC_VERIFIER_UNAVAILABLE, 1, 2, True),
    (reuse.PUBLIC_VERIFIER_UNAVAILABLE, 2, 3, True),
    (reuse.PUBLIC_VERIFIER_UNAVAILABLE, 3, 3, False),
    (b"Error: no verified signed attestations found", 1, 1, False),
    (reuse.PUBLIC_VERIFIER_UNAVAILABLE + b": unexpected suffix", 1, 1, False),
    (b"", 1, 1, False),
])
def test_compiled_donor_retries_only_public_verifier_initialization(
    monkeypatch, diagnostic, failures, attempts, accepted,
):
    source = "b" * 40
    invocation = "https://github.com/ElevenID/marty-ui/actions/runs/108/attempts/1"
    calls, delays = [], []

    def command(root, *args):
        assert root == ROOT
        calls.append(args)
        if len(calls) <= failures:
            raise subprocess.CalledProcessError(1, args, stderr=diagnostic)
        return json.dumps([{"verificationResult": {"statement": {"predicate": {
            "runDetails": {"metadata": {"invocationId": invocation}}
        }}}}]).encode()

    monkeypatch.setattr(reuse, "command", command)
    monkeypatch.setattr(reuse.time, "sleep", delays.append)
    if accepted:
        assert reuse.original_invocation(ROOT, "oci://" + IMAGE, source) == "108"
    else:
        with pytest.raises(subprocess.CalledProcessError):
            reuse.original_invocation(ROOT, "oci://" + IMAGE, source)
    assert len(calls) == attempts and all(args == calls[0] for args in calls)
    assert calls[0][0:4] == ("gh", "attestation", "verify", "oci://" + IMAGE)
    assert calls[0][calls[0].index("--source-digest") + 1] == source
    assert delays == [1, 3][:attempts - 1]


@pytest.mark.parametrize(
    ("event", "private", "issuance_only"),
    [
        ("pull_request", "true", True),
        ("pull_request", "false", False),
        ("merge_group", "true", False),
        ("schedule", "true", False),
    ],
)
def test_cold_bake_assembles_the_exact_scoped_runtime_inventory(
    tmp_path, monkeypatch, event, private, issuance_only,
):
    source, parent, pr_head = ("a" * 40, "b" * 40, "c" * 40)
    image_source = pr_head if event == "pull_request" else source

    def command(root, *args):
        assert root == ROOT
        if args[:2] == ("git", "rev-parse"):
            return source.encode()
        if args[:2] == ("git", "status"):
            return b""
        assert args == ("git", "cat-file", "commit", source)
        return f"tree {parent}\nparent {parent}\nparent {pr_head}\n\ncandidate\n".encode()

    def git_at(root, sha, path):
        assert root == ROOT and sha == source
        return (root / path).read_bytes()

    monkeypatch.setattr(reuse, "command", command)
    monkeypatch.setattr(reuse, "git_at", git_at)
    if event == "schedule":
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
    output = tmp_path / "bake"
    donor = tmp_path / "donor"
    bin_dir = donor / "usr/local/bin"
    bin_dir.mkdir(parents=True)
    names = reuse.BINARY_COPY.findall(RECIPE)
    if issuance_only:
        dedicated_recipe = (ROOT / reuse.DEDICATED_DOCKERFILE).read_text(encoding="utf-8")
        dedicated_stages = re.split(r"(?m)^FROM runtime AS ([a-z_]+)\n", dedicated_recipe)[1:]
        names = [name for target, content in zip(dedicated_stages[::2], dedicated_stages[1::2], strict=True)
                 if target in cold.ORDINARY_SMOKE_IMAGE_TARGETS
                 for name in reuse.DEDICATED_BINARY_COPY.findall(content)]
        assert "marty-issuance-service" in names and len(names) == 10
        export = RECIPE.split("FROM scratch AS rust-service-ci-primary-export\n", 1)[1].split("\nFROM ", 1)[0]
        assert set(re.findall(r"/target/release/(marty-[a-z0-9-]+)", export)) == set(names)
        primary = SCRIPT.split('if [ "$mode" = default ] || [ "$mode" = approval ]; then', 1)[0]
        assert set(names) <= set(re.findall(r"--bin (marty-[a-z0-9-]+)", primary))
        assert export.count("COPY --from=rust-service-ci-primary-builder") == 1
        assert "marty-delegated-use" not in names and "marty-delegation-commands" not in names
    for name in names:
        executable = bin_dir / name
        executable.touch()
        executable.chmod(0o755)

    plan = json.loads(cold.prepare(ROOT, output, donor, source, image_source, event, private).read_text())
    stages = plan["target"]
    if issuance_only:
        assert set(stages) == {"selfhost", "issuance", "gateway", "signing_keys", "organization",
                               "credential_template", "verification"}
    else:
        assert len(stages) == 17
    assert plan["group"]["default"]["targets"] == list(stages)
    assert all(stage["contexts"] == {cold.COMPILED_CONTEXT: donor.as_posix()} for stage in stages.values())
    assert all(stage["args"]["MARTY_UI_SHA"] == image_source for stage in stages.values())
    assert all(stage["output"] == ["type=docker"] and "secret" not in stage for stage in stages.values())
    dedicated = (output / "dedicated-runtime.Dockerfile").read_text()
    selfhost = (output / "selfhost-runtime.Dockerfile").read_text()
    copy = f"COPY --from={cold.COMPILED_CONTEXT} /usr/local/bin/"
    assert dedicated.count(copy) == (10 if issuance_only else 20)
    assert selfhost.count(copy) == (1 if issuance_only else len(names))
    assert dedicated.count(reuse.ISSUER_WORKER_COPY) == (1 if issuance_only else 3)
    assert selfhost.count(reuse.ISSUER_WORKER_COPY) == 1
    assert reuse.issuer_worker_stage(RECIPE) in selfhost
    assert reuse.issuer_worker_stage(RECIPE) in dedicated
    assert ("SERVICE_NAME" not in stages["selfhost"]["args"]) is issuance_only
    assert f"{copy}marty-issuance-service /usr/local/bin/marty-issuance-service" in selfhost
    assert all("--mount=type=secret" not in recipe for recipe in (dedicated, selfhost))
    for name, original in (("dedicated", reuse.DEDICATED_DOCKERFILE), ("selfhost", reuse.DOCKERFILE)):
        assert (output / f"{name}-runtime.Dockerfile.dockerignore").read_bytes() == (
            ROOT / (original + ".dockerignore")
        ).read_bytes()

    if event == "schedule":
        with pytest.raises(reuse.ReuseRejected, match="image label differs"):
            cold.prepare(ROOT, tmp_path / "wrong-label", donor, source, pr_head, event, private)

    (bin_dir / "marty-gateway").unlink()
    with pytest.raises(reuse.ReuseRejected, match="missing executable marty-gateway"):
        cold.prepare(ROOT, tmp_path / "incomplete", donor, source, image_source, event, private)
    monkeypatch.setattr(reuse, "command", lambda *_: b"wrong")
    with pytest.raises(reuse.ReuseRejected, match="exact candidate"):
        cold.prepare(ROOT, tmp_path / "wrong", donor, source, image_source, event, private)
    assert not (tmp_path / "incomplete").exists()
    assert not (tmp_path / "wrong").exists()


@pytest.mark.parametrize(("ref", "private"), [
    ("refs/heads/main", "false"),
    ("refs/heads/ci-feature", "true"),
    ("refs/tags/v1.1.306", "true"),
])
def test_scheduled_cold_assembly_requires_private_main(tmp_path, monkeypatch, ref, private):
    monkeypatch.setenv("GITHUB_REF", ref)
    source = "a" * 40
    with pytest.raises(reuse.ReuseRejected, match="scheduled cold image assembly requires protected main"):
        cold.prepare(ROOT, tmp_path / "bake", tmp_path / "donor", source, source, "schedule", private)


def test_approved_donor_preserves_the_exact_executable_inventory_and_ubuntu_refresh():
    rendered = reuse.binary_recipe(RECIPE, IMAGE, SCRIPT)
    assert f"FROM {IMAGE} AS compiled" in rendered
    assert rendered.count("COPY --from=compiled") == len(reuse.BINARY_COPY.findall(RECIPE))
    assert "RUN apt-get update && apt-get install" in rendered
    assert "cargo build" not in rendered
    assert "SERVICE_NAME=${SERVICE_NAME}" in rendered


@pytest.mark.parametrize("donor", [
    IMAGE.split("@")[0] + ":v1.2.3",
    IMAGE.replace("elevenid/", "unreviewed/"),
    IMAGE[:-1] + "z",
])
def test_donor_must_be_an_immutable_services_image_from_the_expected_registry(donor):
    with pytest.raises(reuse.ReuseRejected, match="invalid donor image"):
        reuse.binary_recipe(RECIPE, donor, SCRIPT)


def test_unknown_executables_fail_closed():
    with pytest.raises(reuse.ReuseRejected, match="inventories differ"):
        reuse.binary_recipe(RECIPE, IMAGE, SCRIPT + "\ncargo build --bin marty-unbound\n")


def test_context_change_refuses_to_reuse_binaries(monkeypatch):
    def git(root, *args):
        assert args[:4] == ("git", "ls-tree", "-r", "-l")
        return b"100644 blob " + args[5].encode() + b" 1\truntime\0"

    monkeypatch.setattr(reuse, "command", git)
    with pytest.raises(reuse.ReuseRejected, match="tracked build inputs changed"):
        reuse.require_same_inputs(ROOT, "a" * 40, "b" * 40, RECIPE)


@pytest.mark.parametrize(
    "specific,root_rules,specific_rules,change,reuses",
    [
        (True, "", "rust/crates/*/tests\n!.github/\n", "fixture", True),
        (True, "", "rust/crates/demo/tests/hook.rs\n", "fixture", True),
        (False, "rust/crates/demo/tests\n", "", "fixture", True),
        (True, "rust/crates/*/tests\n", "!rust/\n", "fixture", False),
        (True, "", "rust/crates/*/tests\n!rust/crates/demo/tests/hook.rs\n", "fixture", False),
        (True, "", "rust/crates/*/tests\n!./rust/crates/demo/tests/hook.rs\n", "fixture", False),
        (True, "", "rust/crates/*/tests\n!**/hook.rs\n", "fixture", False),
        (True, "", "rust/crates/*/tests\n", "runtime", False),
        (True, "", "rust/crates/*/tests\n", "ignore", False),
        (True, "", "rust/crates/*/tests\n", "delete", False),
        (True, "", "rust/crates/*/tests\n", "dirty", False),
    ],
)
def test_donor_reuses_only_changes_to_provably_excluded_tests(
    tmp_path, monkeypatch, specific, root_rules, specific_rules, change, reuses
):
    fixture = b"rust/crates/demo/tests/hook.rs"
    runtime = b"rust/crates/demo/src/lib.rs"
    ignore = (reuse.DOCKERFILE + ".dockerignore").encode()
    baseline = {fixture: "a", runtime: "a", b".dockerignore": "a"}
    if specific:
        baseline[ignore] = "a"
    candidate = dict(baseline)
    if change == "delete":
        del candidate[fixture]
    elif change == "ignore":
        candidate[fixture] = candidate[ignore] = "b"
    elif change == "runtime":
        candidate[runtime] = "b"
    else:
        candidate[fixture] = "b"

    def git(root, *args):
        if args[1] == "ls-tree":
            entries = baseline if args[5] == "a" * 40 else candidate
            return b"".join(
                b"100644 blob " + digest.encode() * 40 + b" 1\t" + name + b"\0"
                for name, digest in sorted(entries.items())
            )
        if args[1] == "show":
            expected = ignore.decode() if specific else ".dockerignore"
            assert args[2] == "b" * 40 + ":" + expected
            return (specific_rules if specific else root_rules).encode()
        if args[1] == "status":
            return b" M rust/crates/demo/tests/hook.rs\n" if change == "dirty" else b""
        assert args[1] == "ls-files"
        return b""

    monkeypatch.setattr(reuse, "command", git)
    if reuses:
        reuse.require_same_inputs(tmp_path, "a" * 40, "b" * 40, RECIPE)
    else:
        with pytest.raises(reuse.ReuseRejected, match="tracked build inputs changed|unpublished inputs"):
            reuse.require_same_inputs(tmp_path, "a" * 40, "b" * 40, RECIPE)


def test_delegated_command_tests_require_an_explicit_exclusion():
    leaf = b"rust/services/delegated-authority/src/commands/delegated_authority_command_tests.rs"
    assert reuse.proves_excluded_test_source(leaf, leaf + b"\n")
    assert not reuse.proves_excluded_test_source(leaf, b"rust/services/*/tests\n")
    assert not reuse.proves_excluded_test_source(leaf, leaf + b"\n!rust/services/**\n")
    assert not reuse.proves_excluded_test_source(leaf, leaf + b"\n!" + leaf + b"\n")
    other = leaf.replace(b"delegated_authority_command_tests", b"commands")
    assert not reuse.proves_excluded_test_source(other, other + b"\n")


def test_gitlink_in_runtime_source_fails_closed(monkeypatch):
    def git(root, *args):
        assert args[:4] == ("git", "ls-tree", "-r", "-l")
        return b"160000 commit " + b"a" * 40 + b" -\trust/vendor\0"

    monkeypatch.setattr(reuse, "command", git)
    with pytest.raises(reuse.ReuseRejected, match="unsupported Git object"):
        reuse.require_same_inputs(ROOT, "a" * 40, "b" * 40, RECIPE)


@pytest.mark.parametrize("options", [
    "type=bind,source=outside",
    "source=outside",
    "source=outside,TYPE=BIND",
    "type=cache,type=bind,source=outside",
])
def test_context_bind_mount_fails_closed(options):
    recipe = f"FROM scratch\nRUN --mount={options} true\n"
    with pytest.raises(reuse.ReuseRejected, match="unsupported extra build-context input"):
        reuse.require_same_inputs(ROOT, "a" * 40, "b" * 40, recipe)



@pytest.mark.parametrize("change", ["reviewed", "recipe_modified", "different_owner"])
def test_only_the_reviewed_signed_release_context_can_enter_donor_comparison(tmp_path, monkeypatch, change):
    seen = []

    def git(root, *args):
        assert root == tmp_path
        seen.append(args)
        if args[1] == "ls-tree":
            return b"100644 blob " + b"a" * 40 + b" 7\tservices/Dockerfile\0"
        return b""

    monkeypatch.setattr(reuse, "command", git)
    recipe = RECIPE + "\n# unreviewed recipe edit\n" if change == "recipe_modified" else RECIPE
    path = reuse.MIGRATIONS_DOCKERFILE if change == "different_owner" else reuse.DOCKERFILE
    if change == "reviewed":
        reuse.require_same_inputs(tmp_path, "a" * 40, "b" * 40, recipe, path)
        assert any(args[1] == "ls-tree" and path in args for args in seen)
    else:
        with pytest.raises(reuse.ReuseRejected, match="unsupported extra build-context input"):
            reuse.require_same_inputs(tmp_path, "a" * 40, "b" * 40, recipe, path)
        assert not seen


def test_unreviewed_version_uses_the_original_dockerfile(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr("sys.argv", ["prepare", "--source", "a" * 40, "--version", "1.2.3",
                                    "--private-mode", "true", "--runner-temp", str(tmp_path)])
    reuse.main()
    assert output.read_text(encoding="utf-8") == "file=services/Dockerfile\ndonor=\n"


@pytest.mark.parametrize(("protected_selfhost", "version", "result"), [
    (False, "1.1.301", "signed manifest verification reached"),
    (False, "1.1.300", "no reviewed donor for this candidate version"),
    (True, "1.1.300", "signed manifest verification reached"),
    (True, "1.1.299", "donor is newer"),
])
def test_only_protected_selfhost_may_reuse_an_already_published_candidate_version(
    tmp_path, monkeypatch, protected_selfhost, version, result,
):
    commit = "b" * 40
    pin = {"schema": "marty.services-compiled-donor/v1", "target_version": "1.1.301",
           "donor_tag": "v1.1.300", "image_digest": IMAGE.split("@")[1]}
    monkeypatch.setattr(reuse, "command", lambda root, *args: commit.encode() if args[1] == "rev-parse" else b"")
    monkeypatch.setattr(reuse, "git_at", lambda root, sha, path: json.dumps(pin).encode())

    def verify_manifest(*args):
        raise reuse.ReuseRejected("signed manifest verification reached")

    monkeypatch.setattr(reuse, "verify_manifest", verify_manifest)
    with pytest.raises(reuse.ReuseRejected, match=result):
        reuse.prepare(tmp_path, tmp_path, commit, version, "true", protected_selfhost=protected_selfhost)



@pytest.mark.parametrize("component,path", [
    ("services", reuse.DONOR_PIN),
    ("migrations", reuse.MIGRATIONS_DONOR_PIN),
])
@pytest.mark.parametrize(("targets", "version", "result"), [
    (["1.1.301", "1.1.302"], "1.1.301", "signed manifest verification reached"),
    (["1.1.301", "1.1.302"], "1.1.302", "signed manifest verification reached"),
    (["1.1.301", "1.1.303"], "1.1.302", "no reviewed donor for this candidate version"),
    (["1.1.301", "1.1.302"], "1.1.303", "no reviewed donor for this candidate version"),
    (["1.1.300", "1.1.302"], "1.1.302", "donor must precede its pinned release target"),
    (["1.1.301", "1.1.301"], "1.1.301", "invalid reviewed donor targets"),
    (["1.1.301", "1.1.0302"], "1.1.301", "invalid reviewed donor targets"),
    (["1.1.301", None], "1.1.301", "invalid reviewed donor targets"),
    ("1.1.301", "1.1.301", "invalid reviewed donor targets"),
    ([], "1.1.301", "invalid reviewed donor targets"),
])
def test_release_binary_reuse_requires_an_explicitly_reviewed_version(
    tmp_path, monkeypatch, component, path, targets, version, result,
):
    commit = "b" * 40
    pin = {
        "schema": f"marty.{component}-compiled-donor/v2",
        "target_versions": targets,
        "donor_tag": "v1.1.300",
        "image_digest": IMAGE.split("@")[1],
    }
    monkeypatch.setattr(reuse, "command", lambda root, *args: commit.encode() if args[1] == "rev-parse" else b"")

    def read_pin(root, sha, filename):
        assert (sha, filename) == (commit, path)
        return json.dumps(pin).encode()

    def verify_manifest(*args):
        raise reuse.ReuseRejected("signed manifest verification reached")

    monkeypatch.setattr(reuse, "git_at", read_pin)
    monkeypatch.setattr(reuse, "verify_manifest", verify_manifest)
    with pytest.raises(reuse.ReuseRejected, match=result):
        reuse.prepare(tmp_path, tmp_path, commit, version, "true", component=component)


def test_selfhost_donor_mode_is_unavailable_to_pull_requests(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pin = tmp_path / reuse.DONOR_PIN
    pin.parent.mkdir()
    pin.write_text("{}", encoding="utf-8")
    output = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setattr("sys.argv", ["prepare", "--source", "a" * 40, "--version", "1.1.300",
                                    "--private-mode", "true", "--runner-temp", str(tmp_path),
                                    "--protected-selfhost"])
    def reject_unexpected_prepare(*args, **kwargs):
        pytest.fail("unprotected event reached donor verification")
    monkeypatch.setattr(reuse, "prepare", reject_unexpected_prepare)
    reuse.main()
    assert output.read_text(encoding="utf-8") == "file=services/Dockerfile\ndonor=\n"


def test_first_party_selfhost_recipe_keeps_only_the_issuance_executable():
    rendered = reuse.binary_recipe(RECIPE, IMAGE, SCRIPT, issuance_only=True)
    assert rendered.count("COPY --from=compiled") == 1
    assert "COPY --from=compiled /usr/local/bin/marty-issuance-service /usr/local/bin/marty-issuance-service" in rendered
    assert "ENV SERVICE_NAME=issuance_native" in rendered
    assert "RUN apt-get update && apt-get install" in rendered
    assert "cargo build" not in rendered
    changed = RECIPE.replace("ENV SERVICE_NAME=issuance_native", "RUN true", 1)
    with pytest.raises(reuse.ReuseRejected, match="unexpected issuance acceptance stage"):
        reuse.binary_recipe(changed, IMAGE, SCRIPT, issuance_only=True)


@pytest.mark.parametrize("variant", [
    "same", "append-v1", "append-v2", "fork", "other-base", "non-pr", "wrong-ref",
    "wrong-checkout", "wrong-parents", "changed-digest", "changed-tag",
    "extra-version", "removed-version", "changed-component", "duplicate-field",
])
def test_first_party_ci_donor_requires_exact_merge_and_protected_identity(
    tmp_path, monkeypatch, variant,
):
    base, head, source = "a" * 40, "b" * 40, "c" * 40
    payload = {
        "number": 23,
        "pull_request": {
            "base": {"repo": {"full_name": reuse.REPOSITORY}, "ref": "main", "sha": base},
            "head": {"repo": {"full_name": reuse.REPOSITORY}, "ref": "change", "sha": head},
        },
    }
    if variant == "fork":
        payload["pull_request"]["head"]["repo"]["full_name"] = "another/marty-ui"
    if variant == "other-base":
        payload["pull_request"]["base"]["ref"] = "staging"
    event = tmp_path / "event.json"
    event.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push" if variant == "non-pr" else "pull_request")
    monkeypatch.setenv("GITHUB_REPOSITORY", reuse.REPOSITORY)
    monkeypatch.setenv("GITHUB_REF", "refs/pull/22/merge" if variant == "wrong-ref" else "refs/pull/23/merge")
    calls = []

    def git_command(root, *args):
        assert root == tmp_path
        calls.append(args)
        if args[1] == "rev-parse":
            return (head if variant == "wrong-checkout" else source).encode()
        if args[1] == "cat-file":
            left = head if variant == "wrong-parents" else base
            return f"tree {'d' * 40}\nparent {left}\nparent {head}\n\nsubmitted merge".encode()
        assert args[1] == "-c" and args[-1] == base
        return b""

    version = "1.1.302"
    approved = {
        "schema": "marty.dedicated-services-compiled-donor/v1",
        "target_version": "1.1.301",
        "donor_tag": "v1.1.300",
        "image_digest": "sha256:" + "a" * 64,
    }
    proposed = {
        "schema": "marty.dedicated-services-compiled-donor/v2",
        "target_versions": ["1.1.301", version],
        "donor_tag": approved["donor_tag"],
        "image_digest": approved["image_digest"],
    }
    if variant == "append-v2":
        approved = {**proposed, "target_versions": ["1.1.301"]}
    edits = {
        "changed-digest": {"image_digest": "sha256:" + "b" * 64},
        "changed-tag": {"donor_tag": "v1.1.299"},
        "extra-version": {"target_versions": ["1.1.301", version, "1.1.303"]},
        "removed-version": {"target_versions": [version]},
        "changed-component": {"schema": "marty.services-compiled-donor/v2"},
    }
    proposed.update(edits.get(variant, {}))

    def pin_at(root, commit, path):
        assert root == tmp_path and path == reuse.DEDICATED_DONOR_PIN
        pin = json.dumps(approved if commit == base or variant == "same" else proposed)
        if commit == source and variant == "duplicate-field":
            pin = pin.replace("{", '{"donor_tag": "v1.1.299", ', 1)
        return pin.encode()

    monkeypatch.setattr(reuse, "command", git_command)
    monkeypatch.setattr(reuse, "git_at", pin_at)
    if variant in ("same", "append-v1", "append-v2"):
        reuse.require_first_party_pr(tmp_path, source, reuse.DEDICATED_DONOR_PIN, version)
        assert len(calls) == 3
    else:
        with pytest.raises(reuse.ReuseRejected):
            reuse.require_first_party_pr(tmp_path, source, reuse.DEDICATED_DONOR_PIN, version)
        if variant in edits or variant == "duplicate-field":
            assert len(calls) == 3
        else:
            assert len(calls) == {"wrong-checkout": 1, "wrong-parents": 2}.get(variant, 0)


MIGRATIONS_IMAGE = "ghcr.io/elevenid/marty-ui-oss/migrations@sha256:" + "b" * 64
MIGRATIONS_RECIPE = (ROOT / reuse.MIGRATIONS_DOCKERFILE).read_text(encoding="utf-8")


def test_migration_donor_only_replaces_compiled_copies():
    rendered = reuse.migration_binary_recipe(MIGRATIONS_RECIPE, MIGRATIONS_IMAGE)
    runtime = reuse.migration_runtime(MIGRATIONS_RECIPE)
    expected = reuse.MIGRATION_BINARY_COPY.sub(
        r"COPY --from=compiled /usr/local/bin/\1 /usr/local/bin/\1", runtime,
    )
    assert rendered == (
        f"# syntax=docker/dockerfile:1.7\nFROM {MIGRATIONS_IMAGE} AS compiled\n\n" + expected
    )
    assert rendered.count("COPY --from=compiled") == 4
    assert "COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker" in rendered
    assert "RUN apt-get update && apt-get install" in rendered
    assert "USER appuser" in rendered
    assert "cargo build" not in rendered
    assert "--mount=type=secret" not in rendered


def test_migration_donor_rejects_a_services_image():
    with pytest.raises(reuse.ReuseRejected, match="invalid donor image"):
        reuse.migration_binary_recipe(MIGRATIONS_RECIPE, IMAGE)


def test_migration_donor_rejects_an_unrecognized_runtime_copy():
    source = MIGRATIONS_RECIPE + "COPY --from=rust-migration-builder /unknown /app/unknown\n"
    with pytest.raises(reuse.ReuseRejected, match="unexpected migration runtime image copy"):
        reuse.migration_binary_recipe(source, MIGRATIONS_IMAGE)


def test_migration_donor_compares_every_source_in_a_multi_source_copy(monkeypatch):
    expected = {
        "contracts/http-charset-headers-oracle.json",
        "contracts/organization-permission-catalog.json",
        "scripts/run-migrations-with-secrets.sh",
        reuse.MIGRATIONS_DOCKERFILE,
        reuse.MIGRATIONS_DOCKERFILE + ".dockerignore",
    }

    def git(root, *args):
        paths = set(args[args.index("--") + 1:])
        assert expected <= paths
        if args[1] == "ls-tree":
            return b"100644 blob " + b"a" * 40 + b" 1\tfile\0"
        return b""

    monkeypatch.setattr(reuse, "command", git)
    reuse.require_same_inputs(ROOT, "a" * 40, "b" * 40, MIGRATIONS_RECIPE, reuse.MIGRATIONS_DOCKERFILE)


def test_migration_reuse_ignores_a_services_pin_and_falls_back(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pin = tmp_path / reuse.DONOR_PIN
    pin.parent.mkdir()
    pin.write_text("{}", encoding="utf-8")
    output = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr("sys.argv", ["prepare", "--component", "migrations",
                                    "--source", "a" * 40, "--version", "1.1.301",
                                    "--private-mode", "true", "--runner-temp", str(tmp_path)])
    reuse.main()
    assert output.read_text(encoding="utf-8") == "file=services/Dockerfile.migrations\ndonor=\n"


def test_migration_donor_cannot_use_protected_selfhost_version_rules(tmp_path):
    with pytest.raises(reuse.ReuseRejected, match="migration reuse requires a release candidate"):
        reuse.prepare(tmp_path, tmp_path, "a" * 40, "1.1.300", "true",
                      protected_selfhost=True, component="migrations")


DEDICATED_RECIPE = (ROOT / reuse.DEDICATED_DOCKERFILE).read_text(encoding="utf-8")


def test_dedicated_reuse_preserves_every_target_and_runtime_instruction():
    rendered, targets = reuse.dedicated_binary_recipe(DEDICATED_RECIPE, IMAGE, SCRIPT)
    original = DEDICATED_RECIPE[reuse.DEDICATED_RUNTIME.search(DEDICATED_RECIPE).start():]
    expected = reuse.DEDICATED_BINARY_COPY.sub(
        r"COPY --from=compiled /usr/local/bin/\1 /usr/local/bin/\1", original,
    )
    assert rendered == (
        f"# syntax=docker/dockerfile:1.7\nFROM {IMAGE} AS compiled\n\n"
        + reuse.issuer_worker_stage(DEDICATED_RECIPE) + expected
    )
    assert rendered.count("COPY --from=compiled") == 20
    assert "cargo build" not in rendered and "--mount=type=secret" not in rendered
    assert len(targets.splitlines()) == 16
    assert "verification\tmarty-verification-service:ci\n" in targets


def test_worker_stage_must_remain_the_reviewed_public_build():
    changed = RECIPE.replace("RUN go mod download && go mod verify", "RUN go mod download", 1)
    with pytest.raises(ValueError, match="worker builder stage is not reviewed"):
        reuse.binary_recipe(changed, IMAGE, SCRIPT)


def test_dedicated_reuse_rejects_an_unreviewed_runtime_copy():
    recipe = DEDICATED_RECIPE + "COPY --from=builder /unknown /app/unknown\n"
    with pytest.raises(reuse.ReuseRejected, match="dedicated runtime binary inventory differs"):
        reuse.dedicated_binary_recipe(recipe, IMAGE, SCRIPT)


def test_dedicated_reuse_rejects_public_pr_even_with_a_reviewed_pin(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pin = tmp_path / reuse.DEDICATED_DONOR_PIN
    pin.parent.mkdir()
    pin.write_text("{}", encoding="utf-8")
    output = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
    monkeypatch.setattr("sys.argv", ["prepare", "--component", "dedicated-services",
                                    "--source", "a" * 40, "--version", "1.1.300",
                                    "--private-mode", "true", "--runner-temp", str(tmp_path)])

    def reject_unexpected_prepare(*args, **kwargs):
        pytest.fail("unprotected event reached dedicated donor verification")

    monkeypatch.setattr(reuse, "prepare", reject_unexpected_prepare)
    reuse.main()
    assert output.read_text(encoding="utf-8") == "file=rust/services/Dockerfile.ci\ndonor=\n"

def test_cold_assembly_rejects_a_reader_and_records_exact_loaded_manifest(tmp_path, monkeypatch):
    output = tmp_path / "candidate"
    donor = tmp_path / "donor"
    inputs = (ROOT, output, donor, "a" * 40, "b" * 40, "pull_request", "true", "ci-buildx", "123", "1")
    calls = []
    monkeypatch.setenv("PRIVATE_FORKS_READ_TOKEN", "fixture-private-value")
    with pytest.raises(reuse.ReuseRejected, match="must not receive the private reader"):
        cold.build(*inputs)
    monkeypatch.delenv("PRIVATE_FORKS_READ_TOKEN")

    def prepare(root, dest, supplied_donor, source, image_source, event, mode):
        assert (root, dest, supplied_donor, source, image_source, event, mode) == inputs[:7]
        dest.mkdir()
        metadata = dest / "bake.json"
        metadata.write_text(json.dumps({"target": {"selfhost": {"output": ["type=docker"]},
                                                    "gateway": {"output": ["type=docker"]}}}))
        return metadata

    def describe(metadata, checkout, image_source, run, attempt):
        assert (metadata, checkout, image_source, run, attempt) == (
            output / "buildkit-metadata.json", "a" * 40, "b" * 40, "123", "1",
        )
        return {"manifest_digest": "sha256:" + "c" * 64}

    monkeypatch.setattr(cold, "prepare", prepare)
    monkeypatch.setattr(cold.cold_selfhost_image, "require_empty_image_tag", lambda: calls.append("empty"))
    monkeypatch.setattr(cold.cold_selfhost_image, "describe", describe)
    monkeypatch.setattr(cold.subprocess, "run", lambda command, **kwargs: calls.append((command, kwargs)))
    record = cold.build(*inputs)
    assert json.loads(record.read_text()) == {"manifest_digest": "sha256:" + "c" * 64}
    empty, (command, kwargs) = calls
    assert empty == "empty"
    assert command[:5] == ["docker", "buildx", "bake", "--builder", "ci-buildx"]
    assert command[7:13] == ["--allow", f"fs.read={donor}", "--allow", f"fs.read={output}",
                             "--metadata-file", str(output / "buildkit-metadata.json")]
    targets = json.loads((output / "bake.json").read_text())["target"]
    assert all("secret" not in stage for stage in targets.values())
    assert targets["selfhost"]["output"] == targets["gateway"]["output"] == ["type=docker"]
    assert not list(output.glob("*.tar"))
    assert kwargs == {"cwd": ROOT, "check": True}


@pytest.mark.parametrize(
    ("candidate_inputs", "same_pin", "verified_source", "expected"),
    [
        ("tracked build inputs changed", True, "b" * 40, True),
        (None, True, "b" * 40, False),
        ("tracked build inputs changed", False, "b" * 40, False),
        ("unsupported extra build-context input", True, "b" * 40, False),
        ("tracked build inputs changed", True, "c" * 40, False),
    ],
)
def test_shared_cold_preflight_preserves_warm_and_inconclusive_donors(
    monkeypatch, candidate_inputs, same_pin, verified_source, expected,
):
    source, previous = "a" * 40, "b" * 40
    digest = "sha256:" + "d" * 64
    releases = {"tag_name": "v1.1.300", "target_commitish": previous, "immutable": True,
                "draft": False, "prerelease": False}
    commands = []
    verifies = []

    def git_at(root, checkout, path):
        assert root == ROOT and checkout == source
        value = {"donor_tag": "v1.1.300", "image_digest": digest}
        if path == reuse.DEDICATED_DONOR_PIN and not same_pin:
            value["donor_tag"] = "v1.1.301"
        return RECIPE.encode() if path == reuse.DOCKERFILE else json.dumps(value).encode()

    def command(root, *args):
        assert root == ROOT
        commands.append(args)
        if args == ("git", "rev-parse", "HEAD"):
            return source.encode()
        assert args[-1] == previous

    def compare(root, prior, candidate, recipe):
        assert (root, prior, candidate, recipe) == (ROOT, previous, source, RECIPE)
        if candidate_inputs:
            raise reuse.ReuseRejected(candidate_inputs)

    def verify(root, destination, pin, tag):
        assert root == ROOT and destination.is_dir() and pin["image_digest"] == digest
        assert tag == "v1.1.300"
        verifies.append(tag)
        return verified_source, "unused", "unused"

    monkeypatch.setattr(reuse, "git_at", git_at)
    monkeypatch.setattr(reuse, "command", command)
    monkeypatch.setattr(reuse, "api", lambda *_: json.dumps(releases).encode())
    monkeypatch.setattr(reuse, "require_same_inputs", compare)
    monkeypatch.setattr(reuse, "verify_manifest", verify)
    assert cold.both_image_consumers_require_cold_build(ROOT, source) is expected
    assert len(commands) == 1 + same_pin
    assert len(verifies) == (same_pin and candidate_inputs == "tracked build inputs changed")

@pytest.mark.parametrize("variant", [
    "stale-base", "current-base", "wrong-head", "one-parent", "foreign-head",
    "wrong-ref", "wrong-repository-id", "wrong-event-sha", "other-event",
    "wrong-checkout", "invalid-parent", "malformed-event",
])
def test_shared_cold_route_only_recognizes_exact_stale_base_pr(
    tmp_path, monkeypatch, variant,
):
    source, base, actual_base, head = ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
    repo = {"full_name": reuse.REPOSITORY}
    payload = {"number": 42, "pull_request": {
        "base": {"repo": repo, "ref": "main", "sha": base},
        "head": {"repo": repo, "sha": head},
    }}
    parents = [actual_base, head]
    if variant == "current-base":
        parents[0] = base
    elif variant == "wrong-head":
        parents[1] = "e" * 40
    elif variant == "one-parent":
        parents = [head]
    elif variant == "foreign-head":
        payload["pull_request"]["head"]["repo"] = {"full_name": "other/fork"}
    elif variant == "invalid-parent":
        parents[0] = "not-a-commit"
    path = tmp_path / "event.json"
    path.write_text("not-json" if variant == "malformed-event" else json.dumps(payload))
    env = {
        "GITHUB_EVENT_NAME": "merge_group" if variant == "other-event" else "pull_request",
        "GITHUB_REPOSITORY": reuse.REPOSITORY,
        "GITHUB_REPOSITORY_ID": "999" if variant == "wrong-repository-id" else "1140864197",
        "GITHUB_EVENT_PATH": str(path),
        "GITHUB_SHA": "f" * 40 if variant == "wrong-event-sha" else source,
        "GITHUB_REF": "refs/heads/main" if variant == "wrong-ref" else "refs/pull/42/merge",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    calls = []

    def command(root, *args):
        assert root == tmp_path
        calls.append(args)
        if args == ("git", "rev-parse", "HEAD"):
            return ("f" * 40 if variant == "wrong-checkout" else source).encode()
        if args == ("git", "cat-file", "-p", source):
            return ("tree " + "0" * 40 + "\n" +
                    "".join("parent " + parent + "\n" for parent in parents) + "\nmessage").encode()
        pytest.fail(f"unexpected Git operation: {args}")

    monkeypatch.setattr(reuse, "command", command)
    expected = variant == "stale-base"
    assert cold.first_party_pr_has_stale_event_base(tmp_path, source) is expected
    if expected:
        # Both warm donors remain strictly ineligible. Shared cold routing
        # never reads or authenticates an older donor and never fetches a base.
        def candidate_recipe(root, checkout, file):
            assert (root, checkout, file) == (tmp_path, source, reuse.DOCKERFILE)
            return RECIPE.encode()

        def compare(root, prior, candidate, recipe):
            assert (root, prior, candidate, recipe) == (tmp_path, source, source, RECIPE)

        monkeypatch.setattr(reuse, "git_at", candidate_recipe)
        monkeypatch.setattr(reuse, "require_same_inputs", compare)
        monkeypatch.setattr(reuse, "api", lambda *_: pytest.fail("look up old release"))
        for pin in (reuse.DONOR_PIN, reuse.DEDICATED_DONOR_PIN):
            with pytest.raises(reuse.ReuseRejected, match="unexpected PR merge parents"):
                reuse.require_first_party_pr(tmp_path, source, pin, "1.1.301")
        assert cold.both_image_consumers_require_cold_build(tmp_path, source)
        def unsupported(*_):
            raise reuse.ReuseRejected("unsupported extra build-context input")

        monkeypatch.setattr(reuse, "require_same_inputs", unsupported)
        assert not cold.both_image_consumers_require_cold_build(tmp_path, source)
        assert all(args[1] != "fetch" for args in calls)

