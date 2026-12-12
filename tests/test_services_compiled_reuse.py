import json
from pathlib import Path

import pytest

from scripts import prepare_services_compiled_reuse as reuse


ROOT = Path(__file__).resolve().parents[1]
IMAGE = "ghcr.io/elevenid/marty-ui-oss/services@sha256:" + "a" * 64
RECIPE = (ROOT / reuse.DOCKERFILE).read_text(encoding="utf-8")
SCRIPT = (ROOT / "scripts/build-rust-service-binaries.sh").read_text(encoding="utf-8")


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


def test_gitlink_in_runtime_source_fails_closed(monkeypatch):
    def git(root, *args):
        assert args[:4] == ("git", "ls-tree", "-r", "-l")
        return b"160000 commit " + b"a" * 40 + b" -\trust/vendor\0"

    monkeypatch.setattr(reuse, "command", git)
    with pytest.raises(reuse.ReuseRejected, match="unsupported Git object"):
        reuse.require_same_inputs(ROOT, "a" * 40, "b" * 40, RECIPE)


def test_context_bind_mount_fails_closed():
    with pytest.raises(reuse.ReuseRejected, match="unsupported extra build-context input"):
        reuse.require_same_inputs(ROOT, "a" * 40, "b" * 40, RECIPE + "\nRUN --mount=type=bind,source=outside true\n")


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
    assert rendered == f"# syntax=docker/dockerfile:1.7\nFROM {IMAGE} AS compiled\n\n{expected}"
    assert rendered.count("COPY --from=compiled") == 20
    assert "cargo build" not in rendered and "--mount=type=secret" not in rendered
    assert len(targets.splitlines()) == 16
    assert "verification\tmarty-verification-service:ci\n" in targets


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
