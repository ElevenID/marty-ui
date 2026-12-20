"""Exercise the CI guard against feature and dependency pin regressions."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts/ci/check_marty_core_kms_boundary.py"
SPEC = importlib.util.spec_from_file_location("kms_boundary", SCRIPT)
assert SPEC and SPEC.loader
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)


def reviewed_graph() -> dict:
    packages = [
        {
            "id": name,
            "name": name,
            "version": guard.CORE_VERSION,
            "source": guard.CORE_SOURCE,
        }
        for name in sorted(guard.CORE_CRATES)
    ]
    packages.append(
        {
            "id": "isomdl",
            "name": "isomdl",
            "version": "0.4.0",
            "source": guard.ISOMDL_SOURCE,
        }
    )
    packages.append({
        "id": "jsonwebtoken",
        "name": "jsonwebtoken",
        "version": "11.1.0",
        "source": "registry+https://github.com/rust-lang/crates.io-index",
    })
    packages.extend([
        {"id": "sd-jwt-rs", "name": "sd-jwt-rs", "version": "0.8.0", "source": guard.SD_JWT_SOURCE},
        {"id": "ssi-json-ld", "name": "ssi-json-ld", "version": "0.3.3", "source": guard.SSI_SOURCE},
        {"id": "ecdsa", "name": "ecdsa", "version": "0.17.0", "source": guard.SSI_SOURCE},
        {"id": "did-web", "name": "did-web", "version": "0.5.1", "source": guard.SSI_SOURCE},
        {"id": "linked-data", "name": "linked-data", "version": "0.1.2", "source": guard.LINKED_DATA_SOURCE},
        {"id": "linked-data-derive", "name": "linked-data-derive", "version": "0.1.2", "source": guard.LINKED_DATA_SOURCE},
    ])
    nodes = [
        {
            "id": package["id"],
            "features": ["kms-only"] if package["name"] in guard.KMS_ONLY_CRATES else [],
        }
        for package in packages
    ]
    return {"packages": packages, "resolve": {"nodes": nodes}}


def test_reviewed_graph_passes() -> None:
    guard.check(reviewed_graph())


@pytest.mark.parametrize("field", ["version", "revision"])
def test_standalone_probe_uses_reviewed_core_head(tmp_path: Path, field: str) -> None:
    lock = SCRIPT.parents[2] / ".github/feature-regression/rust-probe/Cargo.lock"
    guard.check_standalone_probe_lock(lock)
    stale = tmp_path / "Cargo.lock"
    current = lock.read_text(encoding="utf-8")
    if field == "version":
        target = f'version = "{guard.CORE_VERSION}"\nsource = "{guard.CORE_SOURCE}"'
        replacement = target.replace(guard.CORE_VERSION, "0.0.0")
    else:
        target = guard.CORE_SOURCE
        replacement = target.replace("?rev=", "?rev=stale-")
    stale.write_text(current.replace(target, replacement, 1), encoding="utf-8")
    with pytest.raises(ValueError, match="not pinned to reviewed Core"):
        guard.check_standalone_probe_lock(stale)


@pytest.mark.parametrize("replacement", ["unreviewed-probe-component", "marty-status"])
def test_standalone_probe_retains_exact_flow_core_package_set(tmp_path: Path, replacement: str) -> None:
    lock = SCRIPT.parents[2] / ".github/feature-regression/rust-probe/Cargo.lock"
    original = lock.read_text(encoding="utf-8")
    assert 'name = "marty-iso18013"' in original
    changed = tmp_path / "Cargo.lock"
    changed.write_text(original.replace('name = "marty-iso18013"', f'name = "{replacement}"', 1), encoding="utf-8")
    with pytest.raises(ValueError, match="Core package graph changed"):
        guard.check_standalone_probe_lock(changed)


@pytest.mark.parametrize("source", [guard.SD_JWT_SOURCE, guard.SSI_SOURCE, guard.LINKED_DATA_SOURCE, guard.ISOMDL_SOURCE])
def test_standalone_probe_rejects_unreviewed_fork_sources(tmp_path: Path, source: str) -> None:
    lock = SCRIPT.parents[2] / ".github/feature-regression/rust-probe/Cargo.lock"
    stale = tmp_path / "Cargo.lock"
    original = lock.read_text(encoding="utf-8")
    assert source in original
    stale.write_text(
        original.replace(source, "registry+https://github.com/rust-lang/crates.io-index", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="reviewed"):
        guard.check_standalone_probe_lock(stale)


@pytest.mark.parametrize("name", ["sd-jwt-rs", "ssi-json-ld", "ecdsa", "did-web", "linked-data", "linked-data-derive"])
@pytest.mark.parametrize("source", [
    "registry+https://github.com/rust-lang/crates.io-index",
    "git+https://github.com/spruceid/ssi?rev=unreviewed#unreviewed",
    None,
])
def test_registry_upstream_or_path_substitution_fails(name: str, source: str | None) -> None:
    graph = reviewed_graph()
    package = next(package for package in graph["packages"] if package["name"] == name)
    package["source"] = source
    with pytest.raises(ValueError, match="reviewed"):
        guard.check(graph)


def test_duplicate_sd_jwt_implementations_fail() -> None:
    graph = reviewed_graph()
    duplicate = next(package.copy() for package in graph["packages"] if package["name"] == "sd-jwt-rs")
    duplicate["id"] = "second-sd-jwt-rs"
    graph["packages"].append(duplicate)
    with pytest.raises(ValueError, match="one reviewed sd-jwt-rs"):
        guard.check(graph)


def test_duplicate_jwt_versions_fail() -> None:
    graph = reviewed_graph()
    jwt = next(package for package in graph["packages"] if package["name"] == "jsonwebtoken")
    graph["packages"].append({**jwt, "id": "old-jwt", "version": "10.4.0"})
    with pytest.raises(ValueError, match="one reviewed registry jsonwebtoken"):
        guard.check(graph)


@pytest.mark.parametrize("feature", sorted(guard.FORBIDDEN_FEATURES))
def test_core_private_key_features_fail(feature: str) -> None:
    graph = reviewed_graph()
    node = next(node for node in graph["resolve"]["nodes"] if node["id"] == "marty-crypto")
    node["features"].append(feature)
    with pytest.raises(ValueError, match="forbidden features"):
        guard.check(graph)


def test_missing_kms_only_fails() -> None:
    graph = reviewed_graph()
    node = next(node for node in graph["resolve"]["nodes"] if node["id"] == "marty-crypto")
    node["features"].remove("kms-only")
    with pytest.raises(ValueError, match="missing the kms-only feature"):
        guard.check(graph)


@pytest.mark.parametrize("package_name", ["marty-crypto", "isomdl"])
def test_unreviewed_dependency_source_fails(package_name: str) -> None:
    graph = reviewed_graph()
    package = next(package for package in graph["packages"] if package["name"] == package_name)
    package["source"] = package["source"].replace("?rev=", "?rev=unreviewed-")
    with pytest.raises(ValueError, match="reviewed"):
        guard.check(graph)


@pytest.mark.parametrize("feature", ["default", "issuer-local-signing"])
def test_isomdl_local_signing_fails(feature: str) -> None:
    graph = reviewed_graph()
    node = next(node for node in graph["resolve"]["nodes"] if node["id"] == "isomdl")
    node["features"].append(feature)
    with pytest.raises(ValueError, match="local issuer signing"):
        guard.check(graph)


@pytest.mark.parametrize("feature", [
    'ecdsa feature "signing"',
    'p256 feature "ecdsa"',
    'p384 feature "ecdsa"',
    'k256 feature "ecdsa"',
    'jsonwebtoken feature "rust_crypto"',
    'jsonwebtoken feature "aws_lc_rs"',
    'ed448-goldilocks-plus feature "signing"',
])
def test_production_transitive_signing_is_rejected(feature: str) -> None:
    with pytest.raises(ValueError, match="local credential signing"):
        guard.check_production_crypto_tree("??? " + feature)


def test_production_public_verification_and_session_roles_are_allowed() -> None:
    guard.check_production_crypto_tree(
        'ecdsa feature "verifying"\np256 feature "ecdh"\n'
        'marty-crypto feature "ecdsa-verification"\n'
    )
