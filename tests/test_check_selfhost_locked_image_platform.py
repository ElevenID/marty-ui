"""Linux/amd64 preflight must bind every service to anonymously pulled bytes."""

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_selfhost_locked_image_platform import probe  # noqa: E402

IMAGE = "ghcr.io/elevenid/marty-ui-oss/services@sha256:" + "a" * 64
OTHER = "quay.io/openbao/openbao@sha256:" + "b" * 64
PLUGIN = "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm@sha256:" + "d" * 64
DOCKER_HUB_POSTGRES = "docker.io/library/postgres@sha256:" + "c" * 64


def lock(tmp_path: Path, services: dict[str, str] | None = None) -> Path:
    path = tmp_path / "lock.json"
    path.write_text(json.dumps({"schema": "marty.selfhost-image-lock/v1",
                                "openbao_didcomm_image": PLUGIN,
                                "services": services or {"gateway": IMAGE, "worker": IMAGE,
                                                         "openbao": OTHER}}), encoding="utf-8")
    return path


def test_exact_pull_platform_and_digest_association(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        assert kwargs == {
            "check": True, "capture_output": True, "text": True,
            "timeout": 120 if argv[1] == "pull" else 30,
        }
        if argv[1] == "pull":
            assert argv[2:4] == ["--platform", "linux/amd64"]
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, json.dumps({
            "Os": "linux", "Architecture": "amd64", "RepoDigests": [argv[3]]}), "")

    monkeypatch.setattr(subprocess, "run", run)
    result = probe(lock(tmp_path))
    assert result["qualification"] == "unqualified"
    assert result["platform"] == "linux/amd64"
    assert len(result["images"]) == 3
    assert result["images"][PLUGIN] == "linux/amd64"
    assert len(calls) == 6


@pytest.mark.parametrize("os,arch,digests", [
    ("linux", "arm64", [IMAGE]),
    ("windows", "amd64", [IMAGE]),
    ("linux", "amd64", [OTHER]),
    ("linux", "amd64", []),
])
def test_rejects_wrong_platform_or_unbound_inspection(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        os: str, arch: str, digests: list[str]) -> None:
    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        output = "" if argv[1] == "pull" else json.dumps({
            "Os": os, "Architecture": arch, "RepoDigests": digests})
        return subprocess.CompletedProcess(argv, 0, output, "")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ValueError):
        probe(lock(tmp_path, {"gateway": IMAGE}))


def test_rejects_pull_failure_and_mutable_reference(tmp_path: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    missing = lock(tmp_path)
    value = json.loads(missing.read_text(encoding="utf-8"))
    value.pop("openbao_didcomm_image")
    missing.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError, match="OpenBao DIDComm"):
        probe(missing)
    with pytest.raises(ValueError, match="exact service digests"):
        probe(lock(tmp_path, {"gateway": "ghcr.io/elevenid/marty-ui-oss/services:latest"}))

    attempts = []
    delays = []

    def fail(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        attempts.append(argv)
        assert kwargs["timeout"] == 120
        raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(subprocess, "run", fail)
    monkeypatch.setattr(time, "sleep", delays.append)
    with pytest.raises(ValueError, match="cannot anonymously pull.*after 3 attempts"):
        probe(lock(tmp_path, {"gateway": IMAGE}))
    assert attempts == [["docker", "pull", "--platform", "linux/amd64", PLUGIN]] * 3
    assert delays == [3, 12]


def test_transient_pull_recovers_before_inspection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pulls = []
    inspected = []
    delays = []

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[1] == "pull":
            pulls.append(argv[-1])
            if len(pulls) == 1:
                raise subprocess.TimeoutExpired(argv, 120)
            if len(pulls) == 2:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, "", "")
        ref = argv[3]
        inspected.append(ref)
        return subprocess.CompletedProcess(argv, 0, json.dumps({
            "Os": "linux", "Architecture": "amd64", "RepoDigests": [ref]}), "")

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(time, "sleep", delays.append)
    assert probe(lock(tmp_path, {"gateway": IMAGE}))["images"] == {
        PLUGIN: "linux/amd64", IMAGE: "linux/amd64"}
    assert pulls == [PLUGIN, PLUGIN, PLUGIN, IMAGE]
    assert inspected == [PLUGIN, IMAGE]
    assert delays == [3, 12]


@pytest.mark.parametrize("ref,reported,accepted", [
    (DOCKER_HUB_POSTGRES, "postgres@sha256:" + "c" * 64, True),
    (DOCKER_HUB_POSTGRES, "redis@sha256:" + "c" * 64, False),
    (DOCKER_HUB_POSTGRES, "postgres@sha256:" + "d" * 64, False),
    ("docker.io/acme/postgres@sha256:" + "c" * 64,
     "postgres@sha256:" + "c" * 64, False),
    ("quay.io/acme/postgres@sha256:" + "c" * 64,
     "postgres@sha256:" + "c" * 64, False),
])
def test_docker_hub_library_alias_preserves_repository_and_digest(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        ref: str, reported: str, accepted: bool) -> None:
    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        output = "" if argv[1] == "pull" else json.dumps({
            "Os": "linux", "Architecture": "amd64",
            "RepoDigests": [argv[3] if argv[3] == PLUGIN else reported]})
        return subprocess.CompletedProcess(argv, 0, output, "")

    monkeypatch.setattr(subprocess, "run", run)
    if accepted:
        assert probe(lock(tmp_path, {"database": ref}))["images"] == {
            ref: "linux/amd64", PLUGIN: "linux/amd64"}
    else:
        with pytest.raises(ValueError, match="not associated with locked digest"):
            probe(lock(tmp_path, {"database": ref}))
