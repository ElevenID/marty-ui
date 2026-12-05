"""Disposable infrastructure pins require canonical digests and amd64 indexes."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
from unittest import mock

import pytest

from scripts.passport_supported_infra_images import (
    ALLOWLIST, InfraImageError, qualified_images, registry_index,
)


def policy(tmp_path: Path) -> tuple[Path, dict]:
    value = json.loads(ALLOWLIST.read_text(encoding="utf-8"))
    path = tmp_path / "infra.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path, value


def index(reference: str) -> dict:
    return {"manifests": [{
        "digest": "sha256:" + "a" * 64,
        "platform": {"os": "linux", "architecture": "amd64"},
    }]}


def test_source_controlled_pins_are_canonical_and_complete(tmp_path: Path) -> None:
    path, value = policy(tmp_path)
    seen = []
    def inspect(reference: str) -> dict:
        seen.append(reference)
        return index(reference)
    result = qualified_images(path, inspect)
    assert result == {role: item["reference"]
                      for role, item in value["images"].items()}
    assert set(seen) == set(result.values())
    assert qualified_images(path, lambda _: pytest.fail("unexpected registry access"),
                            verify_registry=False) == result


@pytest.mark.parametrize("change,match", [
    (lambda value: value["images"]["postgres"].update(reference="postgres:15-alpine"),
     "pin"),
    (lambda value: value["images"]["redis"].update(
        reference="docker.io/library/postgres@sha256:" + "a" * 64), "pin"),
    (lambda value: value["images"]["openbao"].update(
        source_revision="unknown"), "pin"),
    (lambda value: value["images"].pop("redis"), "roles"),
    (lambda value: value.update(platform="windows/amd64"), "allowlist"),
])
def test_malformed_or_mutable_pin_is_rejected(tmp_path: Path, change, match: str) -> None:
    path, value = policy(tmp_path)
    change(value)
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(InfraImageError, match=match):
        qualified_images(path, index)


def test_registry_must_contain_exact_supported_platform(tmp_path: Path) -> None:
    path, _ = policy(tmp_path)
    wrong = deepcopy(index("unused"))
    wrong["manifests"][0]["platform"]["architecture"] = "arm64"
    with pytest.raises(InfraImageError, match="linux/amd64"):
        qualified_images(path, lambda _: wrong)


@pytest.mark.parametrize("metadata", ["revision", "version"])
def test_registry_metadata_must_match_the_reviewed_pin(tmp_path: Path, metadata: str) -> None:
    path, value = policy(tmp_path)
    pin = value["images"]["postgres"]
    reference = pin["reference"]
    payload = index(reference)
    annotations = {
        "org.opencontainers.image.revision": pin["source_revision"],
        "org.opencontainers.image.version": pin["version"],
    }
    payload["manifests"][0]["annotations"] = annotations

    def inspect(candidate: str) -> dict:
        return payload if candidate == reference else index(candidate)

    assert qualified_images(path, inspect)["postgres"] == reference
    annotations[f"org.opencontainers.image.{metadata}"] += "-unreviewed"
    with pytest.raises(InfraImageError, match="source/version differs from reviewed pin"):
        qualified_images(path, inspect)


@pytest.mark.parametrize("mirror_available", [True, False])
def test_registry_index_uses_exact_digest_cache_then_canonical_fallback(
    mirror_available: bool,
) -> None:
    canonical = "docker.io/library/postgres@sha256:" + "a" * 64
    mirrored = canonical.replace("docker.io/", "mirror.gcr.io/", 1)
    result = subprocess.CompletedProcess([], 0, stdout=json.dumps(index(canonical)))
    responses = [result] if mirror_available else [
        subprocess.CalledProcessError(1, ["docker", "buildx"]), result
    ]
    with mock.patch(
        "scripts.passport_supported_infra_images.subprocess.run",
        side_effect=responses,
    ) as run:
        assert registry_index(canonical) == index(canonical)
    requested = [call.args[0][4] for call in run.call_args_list]
    assert requested == ([mirrored] if mirror_available else [mirrored, canonical])


def test_registry_index_fails_closed_when_both_digest_sources_fail() -> None:
    canonical = "docker.io/library/redis@sha256:" + "b" * 64
    with mock.patch(
        "scripts.passport_supported_infra_images.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, ["docker", "buildx"]),
    ) as run:
        with pytest.raises(InfraImageError, match="digest is unavailable"):
            registry_index(canonical)
    assert run.call_count == 2


def test_quay_registry_index_retries_the_same_pinned_digest() -> None:
    reference = "quay.io/openbao/openbao@sha256:" + "c" * 64
    response = subprocess.CompletedProcess([], 0, stdout=json.dumps(index(reference)))
    with mock.patch(
        "scripts.passport_supported_infra_images.subprocess.run",
        side_effect=[subprocess.CalledProcessError(1, ["docker", "buildx"]), response],
    ) as run, mock.patch(
        "scripts.passport_supported_infra_images.time.sleep"
    ) as pause:
        assert registry_index(reference) == index(reference)
    assert run.call_count == 2
    assert all(call.args[0][4] == reference for call in run.call_args_list)
    pause.assert_called_once_with(1)


def test_quay_registry_index_stops_after_three_failed_fetches() -> None:
    reference = "quay.io/openbao/openbao@sha256:" + "d" * 64
    with mock.patch(
        "scripts.passport_supported_infra_images.subprocess.run",
        side_effect=subprocess.CalledProcessError(1, ["docker", "buildx"]),
    ) as run, mock.patch(
        "scripts.passport_supported_infra_images.time.sleep"
    ) as pause:
        with pytest.raises(InfraImageError, match="digest is unavailable"):
            registry_index(reference)
    assert run.call_count == 3
    assert [call.args[0] for call in pause.call_args_list] == [1, 2]
