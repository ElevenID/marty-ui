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
