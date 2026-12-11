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
