"""Prove the exact test-only Rust leaves omitted from release Docker contexts.

This is a bounded source/recipe guard, not a general Rust macro or Dockerignore
interpreter. The normal checkout Rust test lane still compiles these modules.
"""

from __future__ import annotations

import re
import subprocess
import sys
from fnmatch import fnmatchcase
from importlib import import_module
from pathlib import Path

import tomllib

ROOT = Path(__file__).resolve().parents[1]
ACME_TEST_ROOT = "tests/fixtures/deployment_catalog_acme/"
ACME_TEST_OWNERS = {
    "installer_acme_tests.rs": "rust/crates/deployment-catalog/src/installer_acme.rs",
    "installer_acme_polling_state_tests.rs": ACME_TEST_ROOT + "installer_acme_tests.rs",
    "installer_acme_polling_tests.rs": ACME_TEST_ROOT + "installer_acme_tests.rs",
    "installer_acme_recurrent_tests.rs": ACME_TEST_ROOT + "installer_acme_tests.rs",
    "installer_acme_terminal_tests.rs": ACME_TEST_ROOT + "installer_acme_recurrent_tests.rs",
}


def _assert_migration_issuer_contract_inputs(recipe: str, ignore_lines: list[str]) -> None:
    # marty-migration-bootstrap compiles the signing-keys library, including its
    # production OpenAPI schemas. Both COPY and the restrictive context matter.
    for name in ("issuer-identity-capabilities-response.json",
                 "issuer-identity-inspection-response.json"):
        source = "contracts/" + name
        copy = f"COPY {source} /build/{source}"
        assert copy in recipe
        assert recipe.index(copy) < recipe.index("cargo build --locked --release")
        assert not _is_ignored(source, ignore_lines)


def test_embedded_acme_fixtures_stay_outside_release_contexts() -> None:
    _prove_embedded_acme_test_sources()


def _prove_embedded_acme_test_sources() -> None:
    owner_path = ACME_TEST_OWNERS["installer_acme_tests.rs"]
    leaves = sorted(ACME_TEST_ROOT + leaf for leaf in ACME_TEST_OWNERS)
    assert _tracked_paths(ROOT, ACME_TEST_ROOT) == leaves
    assert all(_tracked_regular_mode(ROOT, leaf) for leaf in leaves)
    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS)
    for dockerfile, ignore_path in DOCKER_CONTEXTS.items():
        ignore = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        assert not _is_ignored(owner_path, ignore)
        if ignore_path != ".dockerignore":
            assert all(_is_ignored(leaf, ignore) for leaf in leaves)
            continue
        # These three standalone image recipes copy selected source paths
        # from the root context. A new source, wildcard or bind mount needs review.
        recipe = (ROOT / dockerfile).read_text(encoding="utf-8")
        assert "type=bind" not in recipe
        for match in re.finditer(r"(?im)^[ \t]*(?:COPY|ADD)[ \t]+(.+)$", recipe):
            arguments = match[1].split()
            if arguments[0].startswith("--from="):
                continue
            assert len(arguments) == 2 and arguments[0] in {
                "rust", "rust/vendor", "proto", "contracts", "scripts/load-secrets-env.sh",
            }
    owner = (ROOT / owner_path).read_text(encoding="utf-8")
    assert ('#[cfg(test)]\n#[path = "../../../../tests/fixtures/deployment_catalog_acme/installer_acme_tests.rs"]\n'
            "pub(crate) mod tests;") in owner
    for leaf, expected in ACME_TEST_OWNERS.items():
        result = subprocess.run(
            ["git", "grep", "-l", "-F", leaf, "--", "*.rs"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        assert result.stdout.splitlines() == [expected]

def test_embedded_acme_scope_rejects_standalone_copy_of_root_context(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    standalone = ROOT / "rust/services/event-stream/Dockerfile"

    def copy_root(path: Path, *args, **kwargs):
        value = original(path, *args, **kwargs)
        if path == standalone:
            return value + "\nCOPY\t. /workspace\n"
        return value

    monkeypatch.setattr(Path, "read_text", copy_root)
    leaf = (ACME_TEST_ROOT + "installer_acme_polling_state_tests.rs").encode()
    with pytest.raises(AssertionError):
        _select_contract_test_sources(leaf + b"\0")


def test_migration_image_includes_production_issuer_schemas() -> None:
    recipe = (ROOT / "services/Dockerfile.migrations").read_text(encoding="utf-8")
    ignore = (ROOT / "services/Dockerfile.migrations.dockerignore").read_text(
        encoding="utf-8").splitlines()
    _assert_migration_issuer_contract_inputs(recipe, ignore)
    source = (ROOT / "rust/services/signing-keys/src/http.rs").read_text(encoding="utf-8")
    for name in ("issuer-identity-capabilities-response.json",
                 "issuer-identity-inspection-response.json"):
        assert f'include_str!("../../../../contracts/{name}")' in source
        assert (ROOT / "contracts" / name).is_file()


def test_migration_schema_guard_rejects_missing_copy_or_context_input() -> None:
    import pytest

    recipe = (ROOT / "services/Dockerfile.migrations").read_text(encoding="utf-8")
    ignore = (ROOT / "services/Dockerfile.migrations.dockerignore").read_text(
        encoding="utf-8").splitlines()
    for name in ("issuer-identity-capabilities-response.json",
                 "issuer-identity-inspection-response.json"):
        source = "contracts/" + name
        with pytest.raises(AssertionError):
            _assert_migration_issuer_contract_inputs(
                recipe.replace(f"COPY {source} /build/{source}", ""), ignore)
        with pytest.raises(AssertionError):
            _assert_migration_issuer_contract_inputs(recipe, ignore + [source])


sys.path.insert(0, str(ROOT))
_without_rust_comments = import_module(
    "scripts.check_gateway_public_protocol_contract"
)._without_rust_comments

ISSUANCE_SRC = "rust/services/issuance/src/"
TEST_LEAVES = {
    "initiation_didcomm/tests/initiation_didcomm_renewal_tests.rs": "initiation_didcomm.rs",
    "passport_http_reconciliation_tests.rs": "passport_http.rs",
    "signing_http_response_tests.rs": "signing_http_response.rs",
    "token_rate_limit_http_tests.rs": "http.rs",
}
OID4VP_TEST_TARGETS = (
    "contract_vectors.rs",
    "transport_metadata.rs",
)
OID4VP_TEST_ROOT = "rust/crates/oid4vp-contract/tests/"
OID4VP_CORPUS = "contracts/oid4vp-authenticated-contract-v1.json"
FLOW_TEST_ROOT = "rust/crates/flow-acceptance/tests/"
FLOW_PUBLISHED_TEST_FILES = (
    "flow_published_schema_contract.rs",
    "support/base_runtime_redis.rs",
    "support/didcomm_flow_grpc_admission.rs",
    "support/didcomm_gateway_replay.rs",
    "support/flow_admission.rs",
    "support/flow_legacy_physical_http.rs",
    "support/flow_native_consumer.rs",
    "support/flow_public_startup.rs",
    "support/flow_public_startup_peers.rs",
    "support/flow_rendered_selection.rs",
    "support/managed_http_provider_tls.rs",
)
FLOW_DEMO_TEST_FILES = (
    "public_demo_signing_live_kms.rs",
    "support/public_demo_browser.rs",
    "support/public_demo_canonical.rs",
    "support/public_demo_gateway.rs",
)
FLOW_TEST_FILES = tuple(sorted((*FLOW_PUBLISHED_TEST_FILES, *FLOW_DEMO_TEST_FILES)))
FLOW_SUPPORT_OWNERS = {
    "base_runtime_redis.rs": "flow_published_schema_contract.rs",
    "didcomm_gateway_replay.rs": "flow_published_schema_contract.rs",
    "didcomm_flow_grpc_admission.rs": "support/flow_admission.rs",
    "flow_admission.rs": "flow_published_schema_contract.rs",
    "flow_legacy_physical_http.rs": "support/flow_native_consumer.rs",
    "flow_native_consumer.rs": "support/flow_admission.rs",
    "flow_public_startup.rs": "support/flow_native_consumer.rs",
    "flow_public_startup_peers.rs": "support/flow_public_startup.rs",
    "flow_rendered_selection.rs": "support/flow_native_consumer.rs",
    "managed_http_provider_tls.rs": "flow_published_schema_contract.rs",
    "public_demo_browser.rs": "public_demo_signing_live_kms.rs",
    "public_demo_canonical.rs": "public_demo_signing_live_kms.rs",
    "public_demo_gateway.rs": "public_demo_signing_live_kms.rs",
}
OID4VCGO_FIXTURE_ROOT = "integrations/oid4vcgo/fixtures/"
OID4VCGO_FIXTURE_OWNERS = {
    "oid4vcgo_callback.rs": "rust/crates/flow-acceptance/tests/support/public_demo_gateway.rs",
    "oid4vcgo_issuance.rs": "integrations/oid4vcgo/fixtures/oid4vcgo_registered.rs",
    "oid4vcgo_policy.rs": "integrations/oid4vcgo/fixtures/oid4vcgo_registered.rs",
    "oid4vcgo_registered.rs": "rust/crates/flow-acceptance/tests/support/public_demo_gateway.rs",
}
SELFHOST_TEST_ROOT = "rust/crates/selfhost-acceptance/tests/"
SELFHOST_TEST_FILES = (
    "selfhost_public_image_contract.rs",
    "support/selfhost_packaged_runtime.rs",
    "support/selfhost_runtime_sidecar.rs",
)
SERVICE_ACCEPTANCE_TEST_ROOT = "rust/crates/service-acceptance/tests/"
SERVICE_ACCEPTANCE_TARGETS = (
    "csca_capability_contract",
    "gateway_signing_acceptance",
    "holder_remote_live_kms",
    "passport_gateway_postgres",
    "passport_managed_kms_chain",
    "tls_openbao_keyless",
)
SERVICE_ACCEPTANCE_SUPPORT_OWNERS = {
    "support/holder_issuer_authority.rs": "holder_remote_live_kms.rs",
    "support/holder_native_receipt.rs": "holder_remote_live_kms.rs",
}
SERVICE_ACCEPTANCE_FILES = tuple(name + ".rs" for name in SERVICE_ACCEPTANCE_TARGETS) + tuple(SERVICE_ACCEPTANCE_SUPPORT_OWNERS)
SIGNING_CSCA_TEST_ROOT = "rust/services/signing-keys/tests/"
SIGNING_CSCA_TEST_FILES = (
    "csca_lifecycle_behavior.rs",
    "csca_lifecycle_storage_contract.rs",
)
DOCKER_CONTEXTS = {
    "services/Dockerfile": "services/Dockerfile.dockerignore",
    "rust/services/Dockerfile.ci": "rust/services/Dockerfile.ci.dockerignore",
    "services/Dockerfile.migrations": "services/Dockerfile.migrations.dockerignore",
    "rust/services/event-stream/Dockerfile": ".dockerignore",
    "rust/services/revocation-profile/Dockerfile": ".dockerignore",
    "rust/services/signing-keys/Dockerfile": ".dockerignore",
}
PRODUCTION_INPUTS = (
    "rust/Cargo.toml",
    "rust/Cargo.lock",
    "rust/services/issuance/Cargo.toml",
    "rust/services/issuance/src/initiation_didcomm.rs",
    "rust/services/issuance/src/http.rs",
    "rust/services/issuance/src/signing_http_response.rs",
    "proto/v1/issuance_service.proto",
    "contracts/auth-executable-behavior.json",
)


def _tracked_paths(root: Path, pattern: str) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "--", pattern],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.splitlines()


def _tracked_regular_mode(root: Path, path: str) -> bool:
    result = subprocess.run(
        ["git", "ls-files", "--stage", "-z", "--", path],
        cwd=root,
        check=True,
        capture_output=True,
    )
    records = result.stdout.split(b"\0")
    if len(records) != 2 or records[-1] != b"":
        return False
    header, separator, recorded_path = records[0].partition(b"\t")
    fields = header.split()
    return (
        separator == b"\t"
        and recorded_path == path.encode("utf-8")
        and len(fields) == 3
        and fields[0] in {b"100644", b"100755"}
        and fields[2] == b"0"
    )


def _copying_rust_contexts(root: Path, candidates: list[str] | None = None) -> set[str]:
    if candidates is None:
        candidates = _tracked_paths(root, "*Dockerfile*")
    return {
        path
        for path in candidates
        if (root / path).is_file()
        and (
            Path(path).name == "Dockerfile" or Path(path).name.startswith("Dockerfile.")
        )
        and re.search(
            r"(?m)^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*rust(?:/|\s)",
            (root / path).read_text(encoding="utf-8"),
        )
    }


def _is_ignored(path: str, lines: list[str]) -> bool:
    """Apply only the simple patterns present in these three owned ignore files."""
    ignored = False
    for raw in lines:
        rule = raw.strip()
        if not rule or rule.startswith("#"):
            continue
        included = rule.startswith("!")
        pattern = rule[1:] if included else rule
        if pattern.endswith("/"):
            matches = path.startswith(pattern)
        elif pattern == "**":
            matches = True
        elif pattern in {"rust/services/*/tests", "rust/crates/*/tests"}:
            # These owned directory rules exclude their descendants. Keep
            # this bounded to the two actual Dockerignore patterns; a later
            # negation still wins under the ordered rule loop below.
            prefix = pattern.split("/*/", 1)[0] + "/"
            parts = (
                path.removeprefix(prefix).split("/") if path.startswith(prefix) else []
            )
            matches = len(parts) >= 2 and bool(parts[0]) and parts[1] == "tests"
        elif "*" not in pattern:
            matches = path == pattern or path.startswith(pattern + "/")
        else:
            matches = fnmatchcase(path, pattern)
        if matches:
            ignored = not included
    return ignored


def _active_owner_spans(text: str, name: str) -> list[tuple[int, int]]:
    return _active_owner_spans_from_clean(_without_rust_comments(text), name)


def _active_owner_spans_from_clean(clean: str, name: str) -> list[tuple[int, int]]:
    # The shared comment lexer retains strings; its optional string mask does
    # not handle Rust character literals in these owners. Bound raw-string
    # detection here and reject syntax beyond the supported hash delimiter.
    if re.search(r'(?<![A-Za-z0-9_])(?:b)?r#{17,}"', clean):
        return []
    raw_spans = []
    position = 0
    while opener := re.search(r'(?<![A-Za-z0-9_])(?:b)?r(#{1,16})"', clean[position:]):
        start = position + opener.start()
        body_start = position + opener.end()
        end_marker = '"' + opener.group(1)
        end_at = clean.find(end_marker, body_start)
        end = len(clean) if end_at == -1 else end_at + len(end_marker)
        raw_spans.append((start, end))
        position = end
    pattern = (
        r"(?m)^\s*#\[cfg\(test\)\]\s*\n\s*"
        + r'#\[path\s*=\s*"'
        + re.escape(name)
        + r'"\]\s*\n\s*(?:pub(?:\([^\n)]*\))?\s+)?mod\s+\w+\s*;'
    )
    return [
        (match.start(), match.end())
        for match in re.finditer(pattern, clean)
        if not any(start <= match.start() < end for start, end in raw_spans)
    ]


def _nested_renewal_owner_is_direct_cfg_test(text: str, name: str) -> bool:
    """Bind Rust's `initiation_didcomm::tests` path resolution, not a glob."""
    clean = _without_rust_comments(text)
    pattern = (
        r"(?m)^#\[cfg\(test\)\]\s*\nmod tests \{\s*\n\s*use super::\*;\s*\n"
        + r"\s*#\[cfg\(test\)\]\s*\n\s*#\[path\s*=\s*\""
        + re.escape(name)
        + r"\"\]\s*\n\s*mod renewal_graph;"
    )
    match = re.search(pattern, clean)
    if match is None:
        return False
    preceding = clean[: match.start()].rstrip().splitlines()
    return not preceding or not preceding[-1].lstrip().startswith("#[")


def _ownership_sources_by_group(
    root: Path, *name_groups: tuple[str, ...]
) -> list[dict[str, str]]:
    """Read tracked Rust sources once while keeping each ownership proof separate."""
    groups = [{} for _ in name_groups]
    for path in _tracked_paths(root, "rust/**/*.rs"):
        source = (root / path).read_text(encoding="utf-8")
        matching = [
            group for names, group in zip(name_groups, groups, strict=True)
            if any(name in source for name in names)
        ]
        if matching:
            clean = _without_rust_comments(source)
            for group in matching:
                group[path] = clean
    return groups


def _ownership_sources(root: Path, names: tuple[str, ...]) -> dict[str, str]:
    [sources] = _ownership_sources_by_group(root, names)
    return sources


def _assert_test_only_owner(
    root: Path,
    leaf: str,
    owner: str,
    sources: dict[str, str] | None = None,
) -> None:
    name = Path(leaf).name
    path = ISSUANCE_SRC + leaf
    source = root / path
    assert source.is_file() and not source.is_symlink(), (
        f"Issuance test leaf must be a regular checkout file: {path}"
    )
    assert _tracked_regular_mode(root, path), (
        f"Issuance test leaf must have a regular Git index mode: {path}"
    )
    references = []
    if sources is None:
        sources = _ownership_sources(root, (name,))
    for path, clean in sources.items():
        if name not in clean:
            continue
        start = 0
        while (position := clean.find(name, start)) != -1:
            references.append(
                (path, position, _active_owner_spans_from_clean(clean, name))
            )
            start = position + len(name)
    expected_path = ISSUANCE_SRC + owner
    assert len(references) == 1, f"Review additional Rust consumer of {name}"
    path, position, spans = references[0]
    assert path == expected_path and len(spans) == 1
    assert spans[0][0] <= position < spans[0][1], f"Non-test owner of {name}"
    if "/" in leaf:
        assert leaf == "initiation_didcomm/tests/initiation_didcomm_renewal_tests.rs"
        assert _nested_renewal_owner_is_direct_cfg_test(
            (root / expected_path).read_text(encoding="utf-8"), name
        ), f"Nested Rust module no longer resolves exact test-only leaf: {leaf}"


def test_exact_test_only_leaves_do_not_invalidate_release_docker_copy() -> None:
    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS), (
        "Review new/removed Dockerfile that copies Rust before excluding a source leaf"
    )
    for dockerfile in DOCKER_CONTEXTS:
        recipe = (ROOT / dockerfile).read_text(encoding="utf-8")
        assert "--cfg test" not in recipe and "--all-targets" not in recipe
    build_script = (ROOT / "scripts/build-rust-service-binaries.sh").read_text(
        encoding="utf-8"
    )
    assert "cargo build --locked --release" in build_script
    assert "--cfg test" not in build_script and "--all-targets" not in build_script

    manifests = [ROOT / path for path in _tracked_paths(ROOT, "rust/**/Cargo.toml")]
    # Rust's nested #[path] declaration names only the basename; the separate
    # nested-owner proof binds it to the exact resolved checkout path.
    sources = _ownership_sources(ROOT, tuple(Path(leaf).name for leaf in TEST_LEAVES))
    for leaf, owner in TEST_LEAVES.items():
        _assert_test_only_owner(ROOT, leaf, owner, sources)
    for manifest in manifests:
        parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
        targets = [
            target
            for kind in ("bin", "test", "example", "bench")
            for target in parsed.get(kind, [])
        ]
        if "lib" in parsed:
            targets.append(parsed["lib"])
        assert all(
            name not in target.get("path", "")
            for target in targets
            for name in TEST_LEAVES
        )

    for ignore_path in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        for shared_fixture in (
            "rust/acceptance/support/base_runtime_redis.rs",
            "rust/acceptance/support/didcomm_gateway_replay.rs",
            "rust/acceptance/support/didcomm_native_grpc_fixture.rs",
            "rust/acceptance/support/issuance_named_peers.rs",
        ):
            assert lines.count(shared_fixture) == 1, (
                f"Shared acceptance fixture exclusion missing: {ignore_path}"
            )
            assert _is_ignored(shared_fixture, lines), (
                f"Shared acceptance fixture re-included: {ignore_path}"
            )
        for leaf in TEST_LEAVES:
            path = ISSUANCE_SRC + leaf
            assert lines.count(path) == 1, (
                f"Exact exclusion missing: {ignore_path}: {path}"
            )
            assert _is_ignored(path, lines), f"Later rule re-includes {path}"
        assert all(not _is_ignored(path, lines) for path in PRODUCTION_INPUTS)
        assert not _is_ignored(
            ISSUANCE_SRC + "initiation_didcomm/tests/unreviewed.rs", lines
        ), "Review broad nested test-directory exclusion"
    public_lines = (
        (ROOT / "services/Dockerfile.dockerignore")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert not _is_ignored("services/auth/assets/credential-login.js", public_lines)
    for path in (
        "services/common/__init__.py",
        "services/common/events.py",
        "services/common/grpc_event_bus.py",
    ):
        assert not (ROOT / path).exists(), path
        assert _is_ignored(path, public_lines), path


def test_oid4vp_auto_test_targets_stay_out_of_production_rust_contexts() -> None:
    # These are Cargo auto-discovered integration targets, not cfg(test)
    # modules. Keep their ownership proof separate from TEST_LEAVES.
    manifest = tomllib.loads(
        (ROOT / "rust/crates/oid4vp-contract/Cargo.toml").read_text(encoding="utf-8")
    )
    assert manifest["package"]["name"] == "marty-oid4vp-contract"
    assert manifest["package"].get("autotests", True) is True
    assert "build" not in manifest["package"]
    assert not (ROOT / "rust/crates/oid4vp-contract/build.rs").exists()
    assert not any(kind in manifest for kind in ("test", "bin", "example", "bench"))
    assert _tracked_paths(ROOT, OID4VP_TEST_ROOT + "*.rs") == [
        OID4VP_TEST_ROOT + name for name in OID4VP_TEST_TARGETS
    ]
    assert not _ownership_sources(ROOT, OID4VP_TEST_TARGETS), (
        "Review new Rust source consumer of the auto-discovered test targets"
    )

    vectors = (ROOT / (OID4VP_TEST_ROOT + "contract_vectors.rs")).read_text(
        encoding="utf-8"
    )
    transport = (ROOT / (OID4VP_TEST_ROOT + "transport_metadata.rs")).read_text(
        encoding="utf-8"
    )
    expected_corpus_include = 'include_str!(\n        "../../../../contracts/oid4vp-authenticated-contract-v1.json"\n    )'
    assert vectors.count(expected_corpus_include) == 1
    assert vectors.count("include_str!") == 1
    for source in (vectors, transport):
        assert not re.search(r"#\[path\s*=|\binclude(?:_bytes)?!", source)
    assert "include_str!" not in transport

    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS)
    for ignore_path in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        for name in OID4VP_TEST_TARGETS:
            path = OID4VP_TEST_ROOT + name
            assert _is_ignored(path, lines), (
                f"Docker COPY still includes {ignore_path}: {path}"
            )
            assert not _is_ignored(path, [*lines, f"!{path}"])
            assert not _is_ignored(path, [*lines, "!**"])
            if ignore_path == ".dockerignore":
                assert lines.count(path) == 1, f"Root exclusion must be exact: {path}"
        assert not _is_ignored(OID4VP_CORPUS, lines)
    root_lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert not _is_ignored(OID4VP_TEST_ROOT + "unreviewed.rs", root_lines)










def test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts() -> None:
    assert _tracked_paths(ROOT, FLOW_TEST_ROOT) == [
        FLOW_TEST_ROOT + name for name in FLOW_TEST_FILES
    ]
    for name in FLOW_TEST_FILES:
        path = FLOW_TEST_ROOT + name
        source = ROOT / path
        assert source.is_file() and not source.is_symlink(), (
            f"Flow test must be a regular checkout file: {path}"
        )
        assert _tracked_regular_mode(ROOT, path), (
            f"Flow test must have a regular Git index mode: {path}"
        )
    manifest = tomllib.loads(
        (ROOT / "rust/crates/flow-acceptance/Cargo.toml").read_text(encoding="utf-8")
    )
    assert manifest["package"]["autotests"] is False
    assert "build" not in manifest["package"]
    assert manifest["test"] == [
        {
            "name": "public_demo_signing_live_kms",
            "path": "tests/public_demo_signing_live_kms.rs",
        },
        {
            "name": "flow_published_schema_contract",
            "path": "tests/flow_published_schema_contract.rs",
        }
    ]
    for name, owner in FLOW_SUPPORT_OWNERS.items():
        references = subprocess.run(
            ["git", "grep", "-l", "-F", name, "--", "*.rs"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        expected_references = [FLOW_TEST_ROOT + owner]
        if name in {"base_runtime_redis.rs", "didcomm_gateway_replay.rs"}:
            # The wrapper also names the independently shared acceptance source.
            # Bind that exact include; do not silently filter arbitrary consumers.
            wrapper = FLOW_TEST_ROOT + "support/" + name
            clean = _without_rust_comments((ROOT / wrapper).read_text(encoding="utf-8"))
            assert clean.count(name) == 1
            assert f'include!("../../../../acceptance/support/{name}");' in clean
            expected_references.append(wrapper)
        assert references == sorted(expected_references), (
            f"Flow support gained another Rust consumer: {name}: {references}"
        )
    # The live OID4VCgo-only fixtures are outside the Rust release tree.
    # Like the Flow support files, each has exactly one checkout-test owner.
    fixtures = [OID4VCGO_FIXTURE_ROOT + name for name in OID4VCGO_FIXTURE_OWNERS]
    assert _tracked_paths(ROOT, OID4VCGO_FIXTURE_ROOT) == sorted(fixtures)
    for name, owner in OID4VCGO_FIXTURE_OWNERS.items():
        leaf = OID4VCGO_FIXTURE_ROOT + name
        assert _tracked_regular_mode(ROOT, leaf)
        assert (ROOT / leaf).is_file() and not (ROOT / leaf).is_symlink()
        references = subprocess.run(
            ["git", "grep", "-l", "-F", name, "--", "*.rs"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        ).stdout.splitlines()
        assert references == [owner], (
            f"OID4VCgo fixture gained another Rust consumer: {name}: {references}"
        )
        source = (ROOT / owner).read_text(encoding="utf-8")
        include = name if owner.startswith(OID4VCGO_FIXTURE_ROOT) else "../../../../../" + leaf
        assert source.count(f'include!("{include}");') == 1
    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS)
    for ignore_path in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        _assert_flow_dockerignore(ignored_file=ignore_path, lines=lines)
        for leaf in fixtures:
            assert _is_ignored(leaf, lines), f"Docker COPY includes {ignore_path}: {leaf}"


def _assert_flow_dockerignore(ignored_file: str, lines: list[str]) -> None:
    for name in FLOW_TEST_FILES:
        path = FLOW_TEST_ROOT + name
        assert _is_ignored(path, lines), f"Docker COPY includes {ignored_file}: {path}"
        if ignored_file == ".dockerignore":
            assert lines.count(path) == 1
    for path in PRODUCTION_INPUTS:
        assert not _is_ignored(path, lines), (
            f"Docker COPY excludes production input in {ignored_file}: {path}"
        )
    if ignored_file == ".dockerignore":
        assert not _is_ignored(FLOW_TEST_ROOT + "support/unreviewed.rs", lines)


def test_selfhost_acceptance_test_tree_stays_out_of_all_release_rust_contexts() -> None:
    # The native database audit belongs to contracts CI, never the narrow
    # published-image selfhost-only selector emitted below.
    all_files = (*SELFHOST_TEST_FILES, "native_kms_schema_contract.rs",
                 "managed_postgres_contract.rs", "support/managed_postgres.rs",
                 "support/feature_profile_database.rs")
    assert _tracked_paths(ROOT, SELFHOST_TEST_ROOT) == sorted(
        SELFHOST_TEST_ROOT + name for name in all_files
    )
    for name in all_files:
        path = SELFHOST_TEST_ROOT + name
        source = ROOT / path
        assert source.is_file() and not source.is_symlink(), (
            f"Self-host test must be a regular checkout file: {path}"
        )
        assert _tracked_regular_mode(ROOT, path), (
            f"Self-host test must have a regular Git index mode: {path}"
        )
    manifest = tomllib.loads(
        (ROOT / "rust/crates/selfhost-acceptance/Cargo.toml").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["package"]["autotests"] is False
    assert "build" not in manifest["package"]
    assert manifest["features"]["published-image"] == ["dep:marty-selfhost-bundle"]
    assert manifest["dependencies"]["marty-selfhost-bundle"] == {
        "workspace": True, "features": ["acceptance-support"], "optional": True,
    }
    assert manifest["test"] == [
        {
            "name": "selfhost_public_image_contract",
            "path": "tests/selfhost_public_image_contract.rs",
            "required-features": ["published-image"],
        },
        {
            "name": "native_kms_schema_contract",
            "path": "tests/native_kms_schema_contract.rs",
        },
        {
            "name": "managed_postgres_contract",
            "path": "tests/managed_postgres_contract.rs",
        },
    ]
    target = (ROOT / (SELFHOST_TEST_ROOT + SELFHOST_TEST_FILES[0])).read_text(
        encoding="utf-8"
    )
    for name in SELFHOST_TEST_FILES[1:]:
        assert target.count(f'#[path = "{name}"]') == 1
        references = subprocess.run(
            ["git", "grep", "-l", "-F", Path(name).name, "--", "*.rs"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        assert references == [SELFHOST_TEST_ROOT + SELFHOST_TEST_FILES[0]], (
            f"Self-host support gained another Rust consumer: {name}: {references}"
        )
    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS)
    for ignore_path in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        for name in all_files:
            path = SELFHOST_TEST_ROOT + name
            assert _is_ignored(path, lines), (
                f"Docker COPY includes {ignore_path}: {path}"
            )
            if ignore_path == ".dockerignore":
                assert lines.count(path) == 1
        for path in PRODUCTION_INPUTS:
            assert not _is_ignored(path, lines), (
                f"Docker COPY excludes production input in {ignore_path}: {path}"
            )
    root_lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert not _is_ignored(SELFHOST_TEST_ROOT + "support/unreviewed.rs", root_lines)


def test_selfhost_context_proof_rejects_reincluded_test(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    for ignore_path in set(DOCKER_CONTEXTS.values()):

        def with_reincluded_test(path: Path, *args, **kwargs) -> str:
            source = original(path, *args, **kwargs)
            if path == ROOT / ignore_path:
                return (
                    source + "\n!" + SELFHOST_TEST_ROOT + SELFHOST_TEST_FILES[0] + "\n"
                )
            return source

        with monkeypatch.context() as patch:
            patch.setattr(Path, "read_text", with_reincluded_test)
            with pytest.raises(AssertionError, match="Docker COPY includes"):
                test_selfhost_acceptance_test_tree_stays_out_of_all_release_rust_contexts()


def test_selfhost_context_proof_rejects_non_test_consumer(monkeypatch) -> None:
    import pytest

    original = subprocess.run

    def with_runtime_consumer(command, *args, **kwargs):
        result = original(command, *args, **kwargs)
        if command[:3] == ["git", "grep", "-l"]:
            return subprocess.CompletedProcess(
                command,
                result.returncode,
                stdout=result.stdout + "rust/services/issuance/src/lib.rs\n",
                stderr=result.stderr,
            )
        return result

    monkeypatch.setattr(subprocess, "run", with_runtime_consumer)
    with pytest.raises(AssertionError, match="another Rust consumer"):
        test_selfhost_acceptance_test_tree_stays_out_of_all_release_rust_contexts()


def test_verified_selfhost_test_paths_require_six_context_proof() -> None:
    result = subprocess.run(
        [sys.executable, __file__, "--emit-verified-selfhost-tests"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    assert result.stderr == b""
    assert (
        result.stdout
        == b"\0".join(
            (SELFHOST_TEST_ROOT + name).encode("utf-8") for name in SELFHOST_TEST_FILES
        )
        + b"\0"
    )


def test_service_acceptance_targets_stay_out_of_release_rust_contexts() -> None:
    _prove_service_acceptance_targets()


def _prove_service_acceptance_targets(
    consumers: dict[str, str] | None = None
) -> None:
    paths = [
        SERVICE_ACCEPTANCE_TEST_ROOT + name
        for name in SERVICE_ACCEPTANCE_FILES
    ]
    assert _tracked_paths(ROOT, SERVICE_ACCEPTANCE_TEST_ROOT) == sorted(paths)
    for path in paths:
        assert (ROOT / path).is_file() and not (ROOT / path).is_symlink()
        assert _tracked_regular_mode(ROOT, path)
    manifest = tomllib.loads(
        (ROOT / "rust/crates/service-acceptance/Cargo.toml").read_text(encoding="utf-8")
    )
    assert manifest["package"]["name"] == "marty-service-acceptance"
    assert manifest["package"]["autotests"] is False
    assert "build" not in manifest["package"]
    assert manifest["test"] == [
        {"name": name, "path": f"tests/{name}.rs"}
        for name in SERVICE_ACCEPTANCE_TARGETS
    ]
    roots = tuple(name + ".rs" for name in SERVICE_ACCEPTANCE_TARGETS)
    if consumers is None:
        consumers = _ownership_sources(ROOT, tuple(Path(name).name for name in SERVICE_ACCEPTANCE_FILES))
    assert not {path for path, source in consumers.items() if any(name in source for name in roots)}, (
        "Review a Rust source include of a service-acceptance target"
    )
    for support, owner in SERVICE_ACCEPTANCE_SUPPORT_OWNERS.items():
        basename = Path(support).name
        references = {path: source for path, source in consumers.items() if basename in source}
        expected = SERVICE_ACCEPTANCE_TEST_ROOT + owner
        assert set(references) == {expected}, "Review a Rust source include of service-acceptance support"
        declaration = f'#[path = "{support}"]\nmod {Path(support).stem};'
        assert references[expected].count(declaration) == 1
    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS)
    for dockerfile in DOCKER_CONTEXTS:
        recipe = (ROOT / dockerfile).read_text(encoding="utf-8")
        assert "--cfg test" not in recipe
        assert "--all-targets" not in recipe
        assert "cargo test" not in recipe
    build_script = (ROOT / "scripts/build-rust-service-binaries.sh").read_text(
        encoding="utf-8"
    )
    assert "cargo build --locked --release" in build_script
    assert "--cfg test" not in build_script and "--all-targets" not in build_script
    for ignore_path in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        for path in paths:
            assert _is_ignored(path, lines), (
                f"Docker COPY includes {ignore_path}: {path}"
            )
            if ignore_path == ".dockerignore":
                assert lines.count(path) == 1
        for path in PRODUCTION_INPUTS:
            assert not _is_ignored(path, lines)
    root_lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert not _is_ignored(SERVICE_ACCEPTANCE_TEST_ROOT + "unreviewed.rs", root_lines)
    assert not _is_ignored(SERVICE_ACCEPTANCE_TEST_ROOT + "support/unreviewed.rs", root_lines)


def test_signing_csca_test_targets_have_contracts_owner_and_no_release_context() -> None:
    _prove_signing_csca_targets()


def _prove_signing_csca_targets(consumers: dict[str, str] | None = None) -> None:
    paths = [SIGNING_CSCA_TEST_ROOT + name for name in SIGNING_CSCA_TEST_FILES]
    assert all(_tracked_regular_mode(ROOT, path) for path in paths)
    manifest = tomllib.loads(
        (ROOT / "rust/services/signing-keys/Cargo.toml").read_text(encoding="utf-8")
    )
    assert manifest["package"]["name"] == "marty-signing-keys"
    assert manifest["package"].get("autotests", True) is True
    assert not manifest.get("test", [])
    if consumers is None:
        consumers = _ownership_sources(ROOT, SIGNING_CSCA_TEST_FILES)
    assert not consumers, (
        "Review a Rust source include of a Signing Keys test target"
    )
    assert _copying_rust_contexts(ROOT) == set(DOCKER_CONTEXTS)
    for dockerfile in DOCKER_CONTEXTS:
        recipe = (ROOT / dockerfile).read_text(encoding="utf-8")
        assert "--cfg test" not in recipe
        assert "--all-targets" not in recipe
        assert "cargo test" not in recipe
    build_script = (ROOT / "scripts/build-rust-service-binaries.sh").read_text(
        encoding="utf-8"
    )
    assert "cargo build --locked --release" in build_script
    assert "--cfg test" not in build_script and "--all-targets" not in build_script
    for ignore_path in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        for path in paths:
            assert _is_ignored(path, lines), (
                f"Docker COPY includes {ignore_path}: {path}"
            )
            if ignore_path == ".dockerignore":
                assert lines.count(path) == 1
        for production_path in PRODUCTION_INPUTS:
            assert not _is_ignored(production_path, lines)
    root_lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert not _is_ignored(SIGNING_CSCA_TEST_ROOT + "unreviewed.rs", root_lines)


def test_signing_csca_target_proof_rejects_docker_reinclude(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    target = SIGNING_CSCA_TEST_ROOT + SIGNING_CSCA_TEST_FILES[0]

    def with_reincluded_test(path: Path, *args, **kwargs) -> str:
        source = original(path, *args, **kwargs)
        if path == ROOT / ".dockerignore":
            return source + "\n!" + target + "\n"
        return source

    monkeypatch.setattr(Path, "read_text", with_reincluded_test)
    with pytest.raises(AssertionError, match="Docker COPY includes"):
        test_signing_csca_test_targets_have_contracts_owner_and_no_release_context()


def test_signing_csca_target_proof_rejects_production_consumer(monkeypatch) -> None:
    import pytest

    original = _ownership_sources

    def with_production_consumer(root: Path, names: tuple[str, ...]) -> dict[str, str]:
        if names == SIGNING_CSCA_TEST_FILES:
            return {
                "rust/services/signing-keys/src/lib.rs": 'include!("csca_lifecycle_behavior.rs")'
            }
        return original(root, names)

    monkeypatch.setattr(
        sys.modules[__name__], "_ownership_sources", with_production_consumer
    )
    with pytest.raises(AssertionError, match="Rust source include"):
        test_signing_csca_test_targets_have_contracts_owner_and_no_release_context()


def _prove_contract_test_sources() -> None:
    service_sources, signing_sources = _ownership_sources_by_group(
        ROOT,
        tuple(Path(name).name for name in SERVICE_ACCEPTANCE_FILES),
        SIGNING_CSCA_TEST_FILES,
    )
    _prove_service_acceptance_targets(service_sources)
    _prove_signing_csca_targets(signing_sources)


COMMAND_TEST_OWNER = "rust/services/delegated-authority/src/commands.rs"
COMMAND_TEST_RELATIVE_PATH = "commands/delegated_authority_command_tests.rs"
COMMAND_TEST_SOURCE = (Path(COMMAND_TEST_OWNER).parent / COMMAND_TEST_RELATIVE_PATH).as_posix()


def test_delegated_command_tests_have_only_the_contracts_owner() -> None:
    assert _tracked_regular_mode(ROOT, COMMAND_TEST_SOURCE)
    test_name = Path(COMMAND_TEST_SOURCE).name
    references = {
        path: clean
        for path, clean in _ownership_sources(ROOT, (test_name,)).items()
        if test_name in clean
    }
    assert set(references) == {COMMAND_TEST_OWNER}, (
        "Review additional Rust consumers of delegated command tests"
    )
    clean = references[COMMAND_TEST_OWNER]
    assert clean.count(test_name) == 1
    assert len(_active_owner_spans_from_clean(clean, COMMAND_TEST_RELATIVE_PATH)) == 1, (
        "Delegated command tests must have one explicit cfg(test) owner"
    )
    for manifest in _tracked_paths(ROOT, "rust/**/Cargo.toml"):
        assert test_name not in (ROOT / manifest).read_text(encoding="utf-8")
    for ignore_file in set(DOCKER_CONTEXTS.values()):
        lines = (ROOT / ignore_file).read_text(encoding="utf-8").splitlines()
        assert _is_ignored(COMMAND_TEST_SOURCE, lines), (
            f"Delegated command tests must stay outside {ignore_file}"
        )
        assert not _is_ignored(COMMAND_TEST_OWNER, lines)


def _select_contract_test_sources(changed: bytes) -> bool:
    owned = {
        (SERVICE_ACCEPTANCE_TEST_ROOT + name).encode("utf-8")
        for name in SERVICE_ACCEPTANCE_FILES
    } | {
        (SIGNING_CSCA_TEST_ROOT + name).encode("utf-8")
        for name in SIGNING_CSCA_TEST_FILES
    }
    owned.add(COMMAND_TEST_SOURCE.encode("utf-8"))
    acme = {(ACME_TEST_ROOT + name).encode("utf-8") for name in ACME_TEST_OWNERS}
    if not changed.endswith(b"\0") or not changed[:-1]:
        return False
    paths = changed[:-1].split(b"\0")
    if len(paths) != len(set(paths)) or not all(path in owned | acme for path in paths):
        return False
    _prove_contract_test_sources()
    if COMMAND_TEST_SOURCE.encode("utf-8") in paths:
        test_delegated_command_tests_have_only_the_contracts_owner()
    if any(path in acme for path in paths):
        _prove_embedded_acme_test_sources()
    return True


def test_delegated_command_scope_rejects_a_production_include(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    owner = ROOT / COMMAND_TEST_OWNER

    def source_without_test_guard(path: Path, *args, **kwargs) -> str:
        value = original(path, *args, **kwargs)
        if path == owner:
            return value.replace(
                f'#[cfg(test)]\n#[path = "{COMMAND_TEST_RELATIVE_PATH}"]',
                f'#[path = "{COMMAND_TEST_RELATIVE_PATH}"]',
            )
        return value

    monkeypatch.setattr(Path, "read_text", source_without_test_guard)
    with pytest.raises(AssertionError, match=r"one explicit cfg\(test\) owner"):
        _select_contract_test_sources(COMMAND_TEST_SOURCE.encode() + b"\0")


def test_combined_contract_proof_checks_both_ownership_groups(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    source = ROOT / "rust/services/signing-keys/src/lib.rs"
    owned = (SERVICE_ACCEPTANCE_TEST_ROOT + SERVICE_ACCEPTANCE_FILES[0]).encode()

    def add_reference(reference: str) -> None:
        def with_reference(path: Path, *args, **kwargs) -> str:
            text = original(path, *args, **kwargs)
            return text + f'\ninclude!("{reference}");\n' if path == source else text

        monkeypatch.setattr(Path, "read_text", with_reference)

    for name in (SERVICE_ACCEPTANCE_FILES[0], SIGNING_CSCA_TEST_FILES[0]):
        add_reference(name)
        with pytest.raises(AssertionError, match="Rust source include"):
            _select_contract_test_sources(owned + b"\0")


def test_contract_test_selector_accepts_only_proved_sources() -> None:
    service = (
        SERVICE_ACCEPTANCE_TEST_ROOT + SERVICE_ACCEPTANCE_TARGETS[0] + ".rs"
    ).encode()
    signing = (SIGNING_CSCA_TEST_ROOT + SIGNING_CSCA_TEST_FILES[0]).encode()
    storage = (SIGNING_CSCA_TEST_ROOT + SIGNING_CSCA_TEST_FILES[1]).encode()
    command = COMMAND_TEST_SOURCE.encode()
    acme = (ACME_TEST_ROOT + "installer_acme_polling_state_tests.rs").encode()
    for changed, accepted in (
        (acme + b"\0", True),
        (acme + b"\0" + signing + b"\0", True),
        (acme + b"\0rust/crates/deployment-catalog/src/installer_acme.rs\0", False),
        ((ACME_TEST_ROOT + "unreviewed.rs").encode() + b"\0", False),
        (service + b"\0", True),
        ((SERVICE_ACCEPTANCE_TEST_ROOT + "support/holder_native_receipt.rs").encode() + b"\0", True),
        (signing + b"\0", True),
        (signing + b"\0" + storage + b"\0", True),
        (service + b"\0" + signing + b"\0", True),
        (command + b"\0", True),
        (command + b"\0" + signing + b"\0", True),
        (command + b"\0" + COMMAND_TEST_OWNER.encode() + b"\0", False),
        (b"", False),
        (signing, False),
        (signing + b"\0\0", False),
        (signing + b"\0" + signing + b"\0", False),
        (signing + b"\0docs/other.md\0", False),
        (b"rust/services/signing-keys/tests/unreviewed.rs\0", False),
        ((SERVICE_ACCEPTANCE_TEST_ROOT + "support/unreviewed.rs").encode() + b"\0", False),
    ):
        result = subprocess.run(
            [sys.executable, __file__, "--select-contract-tests"],
            cwd=ROOT,
            input=changed,
            capture_output=True,
        )
        assert (result.returncode == 0) is accepted
        assert result.stdout == b""


def test_service_acceptance_context_proof_rejects_reincluded_test(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    target = SERVICE_ACCEPTANCE_TEST_ROOT + SERVICE_ACCEPTANCE_TARGETS[0] + ".rs"
    for ignore_path in set(DOCKER_CONTEXTS.values()):

        def with_reincluded_test(
            path: Path, *args, _ignore_path=ignore_path, **kwargs
        ) -> str:
            source = original(path, *args, **kwargs)
            if path == ROOT / _ignore_path:
                return source + "\n!" + target + "\n"
            return source

        with monkeypatch.context() as patch:
            patch.setattr(Path, "read_text", with_reincluded_test)
            with pytest.raises(AssertionError, match="Docker COPY includes"):
                test_service_acceptance_targets_stay_out_of_release_rust_contexts()


def test_service_acceptance_context_proof_rejects_non_test_consumer(
    monkeypatch,
) -> None:
    import pytest

    monkeypatch.setattr(
        sys.modules[__name__],
        "_ownership_sources",
        lambda *_args: {"rust/services/issuance/src/lib.rs": "include!"},
    )
    with pytest.raises(AssertionError, match="Rust source include"):
        test_service_acceptance_targets_stay_out_of_release_rust_contexts()


def test_service_acceptance_support_proof_rejects_runtime_consumer(monkeypatch) -> None:
    import pytest

    original = _ownership_sources

    def with_runtime_consumer(root: Path, names: tuple[str, ...]) -> dict[str, str]:
        return {**original(root, names), "rust/services/issuance/src/lib.rs":
                'include!("holder_native_receipt.rs");'}

    monkeypatch.setattr(sys.modules[__name__], "_ownership_sources", with_runtime_consumer)
    with pytest.raises(AssertionError, match="Rust source include"):
        test_service_acceptance_targets_stay_out_of_release_rust_contexts()


def test_service_acceptance_support_proof_rejects_reincluded_helper(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    target = SERVICE_ACCEPTANCE_TEST_ROOT + "support/holder_native_receipt.rs"

    def reinclude(path: Path, *args, **kwargs) -> str:
        source = original(path, *args, **kwargs)
        return source + "\n!" + target + "\n" if path == ROOT / ".dockerignore" else source

    monkeypatch.setattr(Path, "read_text", reinclude)
    with pytest.raises(AssertionError, match="Docker COPY includes"):
        test_service_acceptance_targets_stay_out_of_release_rust_contexts()


def test_flow_dockerignore_rules_reject_reincluded_test() -> None:
    import pytest

    target = FLOW_TEST_ROOT + FLOW_TEST_FILES[0]
    for ignore_path in sorted(set(DOCKER_CONTEXTS.values())):
        lines = (ROOT / ignore_path).read_text(encoding="utf-8").splitlines()
        with pytest.raises(
            AssertionError,
            match=re.escape(f"Docker COPY includes {ignore_path}: {target}"),
        ):
            _assert_flow_dockerignore(ignore_path, [*lines, "!" + target])


def test_flow_context_proof_rejects_reincluded_test(monkeypatch) -> None:
    import pytest

    original = Path.read_text
    target = FLOW_TEST_ROOT + FLOW_TEST_FILES[0]

    def with_reincluded_test(path: Path, *args, **kwargs) -> str:
        source = original(path, *args, **kwargs)
        if path == ROOT / ".dockerignore":
            return source + "\n!" + target + "\n"
        return source

    monkeypatch.setattr(Path, "read_text", with_reincluded_test)
    with pytest.raises(
        AssertionError,
        match=re.escape(f"Docker COPY includes .dockerignore: {target}"),
    ):
        test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts()


def test_flow_context_proof_rejects_non_test_consumer(monkeypatch) -> None:
    import pytest

    original = subprocess.run

    def with_runtime_consumer(command, *args, **kwargs):
        result = original(command, *args, **kwargs)
        if command[:3] == ["git", "grep", "-l"]:
            return subprocess.CompletedProcess(
                command,
                result.returncode,
                stdout=result.stdout + "rust/services/flow/src/lib.rs\n",
                stderr=result.stderr,
            )
        return result

    monkeypatch.setattr(subprocess, "run", with_runtime_consumer)
    with pytest.raises(AssertionError, match="another Rust consumer"):
        test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts()












def test_oid4vp_verified_path_proof_rejects_new_rust_consumer(
    monkeypatch,
) -> None:
    import pytest

    original = _ownership_sources

    def with_production_consumer(root: Path, names: tuple[str, ...]) -> dict[str, str]:
        result = original(root, names)
        result["rust/services/issuance/src/lib.rs"] = 'include!("contract_vectors.rs");'
        return result

    monkeypatch.setattr(
        sys.modules[__name__], "_ownership_sources", with_production_consumer
    )
    with pytest.raises(AssertionError, match="new Rust source consumer"):
        test_oid4vp_auto_test_targets_stay_out_of_production_rust_contexts()


def test_public_context_rejects_reincluded_python_event_adapter() -> None:
    lines = (
        (ROOT / "services/Dockerfile.dockerignore")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    path = "services/common/grpc_event_bus.py"
    assert not (ROOT / path).exists()
    assert _is_ignored(path, lines)
    assert not _is_ignored(path, [*lines, "!**"])
    assert not _is_ignored(path, [*lines, "!services/common/**"])


def test_ownership_snapshot_reads_and_lexes_shared_source_once(monkeypatch) -> None:
    names = ("first_tests.rs", "second_tests.rs")
    contents = {
        "owner.rs": "\n".join(f'#[path = "{name}"] mod owned;' for name in names),
        "other.rs": "fn unrelated() {}",
    }
    reads = []
    lexed = []
    original_lexer = _without_rust_comments

    def read_source(path: Path, **kwargs) -> str:
        assert kwargs == {"encoding": "utf-8"}
        reads.append(path.name)
        return contents[path.name]

    def lex_source(source: str) -> str:
        lexed.append(source)
        return original_lexer(source)

    monkeypatch.setattr(
        sys.modules[__name__], "_tracked_paths", lambda *args: list(contents)
    )
    monkeypatch.setattr(Path, "read_text", read_source)
    monkeypatch.setattr(sys.modules[__name__], "_without_rust_comments", lex_source)
    first = _ownership_sources(Path("synthetic"), names)
    assert reads == ["owner.rs", "other.rs"]
    assert lexed == [contents["owner.rs"]]
    assert first == {"owner.rs": original_lexer(contents["owner.rs"])}
    # A later invocation reads again and observes an added consumer: there is
    # no persistent cache which could conceal source drift.
    contents["other.rs"] = '#[path = "first_tests.rs"] mod unexpected;'
    second = _ownership_sources(Path("synthetic"), names)
    assert reads == ["owner.rs", "other.rs", "owner.rs", "other.rs"]
    assert "other.rs" in second and "other.rs" not in first


def test_snapshot_owner_proof_rejects_additional_and_non_test_consumers() -> None:
    import pytest

    name = "token_rate_limit_http_tests.rs"
    owner = "http.rs"
    path = ISSUANCE_SRC + owner
    valid = f'#[cfg(test)]\n#[path = "{name}"]\nmod retry_handoff_tests;'
    _assert_test_only_owner(ROOT, name, owner, {path: valid})
    with pytest.raises(AssertionError, match="additional Rust consumer"):
        _assert_test_only_owner(
            ROOT, name, owner, {path: valid, "rust/extra.rs": f'include!("{name}");'}
        )
    with pytest.raises(AssertionError):
        _assert_test_only_owner(
            ROOT, name, owner, {path: valid.replace("#[cfg(test)]\n", "")}
        )


def test_issuance_leaf_owner_rejects_symlink_or_gitlink(monkeypatch) -> None:
    import pytest

    original_is_symlink = Path.is_symlink
    original_mode = _tracked_regular_mode
    for leaf in (
        "token_rate_limit_http_tests.rs",
        "signing_http_response_tests.rs",
    ):
        path = ISSUANCE_SRC + leaf

        def synthetic_symlink(source: Path) -> bool:
            return source == ROOT / path or original_is_symlink(source)

        with monkeypatch.context() as patch:
            patch.setattr(Path, "is_symlink", synthetic_symlink)
            with pytest.raises(AssertionError, match="regular checkout file"):
                _assert_test_only_owner(ROOT, leaf, TEST_LEAVES[leaf])

        def synthetic_gitlink(root: Path, candidate: str) -> bool:
            return candidate != path and original_mode(root, candidate)

        with monkeypatch.context() as patch:
            patch.setattr(
                sys.modules[__name__], "_tracked_regular_mode", synthetic_gitlink
            )
            with pytest.raises(AssertionError, match="regular Git index mode"):
                _assert_test_only_owner(ROOT, leaf, TEST_LEAVES[leaf])




def test_source_ownership_guard_rejects_inert_and_feature_gated_wiring() -> None:
    name = "token_rate_limit_http_tests.rs"
    valid = f'#[cfg(test)]\n#[path = "{name}"]\nmod retry_handoff_tests;'
    assert len(_active_owner_spans(valid, name)) == 1
    for source in (
        "// " + valid,
        f'r#"{valid}"#',
        f'r#"\n{valid}\n"#',
        f'br#"\n{valid}\n"#',
        "r" + "#" * 17 + f'"prefix"\n{valid}\n"' + "#" * 17,
        valid.replace("cfg(test)", 'cfg(feature = "test")'),
        valid.replace("cfg(test)", 'cfg(all(test, feature = "slow"))'),
        valid.replace("#[cfg(test)]\n", ""),
    ):
        assert not _active_owner_spans(source, name)

    nested = "initiation_didcomm_renewal_tests.rs"
    owned = (
        "#[cfg(test)]\nmod tests {\n    use super::*;\n"
        f'    #[cfg(test)]\n    #[path = "{nested}"]\n    mod renewal_graph;'
    )
    assert _nested_renewal_owner_is_direct_cfg_test(owned, nested)
    for source in (
        owned.replace("mod tests {", "mod other_tests {"),
        owned.replace("#[cfg(test)]\nmod tests", "mod tests"),
        owned.replace("#[cfg(test)]\nmod tests", '#[cfg(feature = "test")]\nmod tests'),
        '#[cfg(feature = "slow")]\n' + owned,
        owned.replace("mod renewal_graph;", "mod other_graph;"),
        owned.replace(f'#[path = "{nested}"]', '#[path = "other.rs"]'),
    ):
        assert not _nested_renewal_owner_is_direct_cfg_test(source, nested)


def test_dockerignore_guard_rejects_reincluded_leaf_and_excluded_runtime() -> None:
    leaf = ISSUANCE_SRC + "token_rate_limit_http_tests.rs"
    assert not _is_ignored(leaf, [leaf, "!" + leaf])
    assert _is_ignored(ISSUANCE_SRC + "http.rs", ["rust/**"])
    assert _is_ignored(leaf, ["**", "!rust/**", leaf])
    nested = (
        ISSUANCE_SRC + "initiation_didcomm/tests/initiation_didcomm_renewal_tests.rs"
    )
    sibling = ISSUANCE_SRC + "initiation_didcomm/tests/unreviewed.rs"
    assert not _is_ignored(nested, [nested, "!" + nested])
    assert _is_ignored(sibling, [ISSUANCE_SRC + "initiation_didcomm/tests/"])


def test_new_copying_dockerfile_requires_context_review(tmp_path: Path) -> None:
    candidate = tmp_path / "new" / "Dockerfile"
    candidate.parent.mkdir()
    candidate.write_text("FROM rust:1\nCOPY rust /build/rust\n", encoding="utf-8")
    assert _copying_rust_contexts(tmp_path, ["new/Dockerfile"]) == {"new/Dockerfile"}
    assert "new/Dockerfile" not in DOCKER_CONTEXTS


def test_remote_demo_sources_cannot_select_the_published_flow_shortcut() -> None:
    paths = [FLOW_TEST_ROOT + name for name in FLOW_DEMO_TEST_FILES]
    paths.extend(OID4VCGO_FIXTURE_ROOT + name for name in OID4VCGO_FIXTURE_OWNERS)
    for path in paths:
        changed = path.encode("utf-8") + b"\0"
        assert _select_acceptance_test_lane(changed) is None
        published = (FLOW_TEST_ROOT + FLOW_PUBLISHED_TEST_FILES[0]).encode("utf-8")
        assert _select_acceptance_test_lane(published + b"\0" + changed) is None


def _select_acceptance_test_lane(changed: bytes) -> str | None:
    """Accept only a nonempty exact-file diff owned by one proven test lane."""
    if not changed.endswith(b"\0") or not changed[:-1]:
        return None
    paths = changed[:-1].split(b"\0")
    if b"" in paths or len(set(paths)) != len(paths):
        return None
    cohorts = (
        (
            "flow",
            FLOW_TEST_ROOT,
            FLOW_PUBLISHED_TEST_FILES,
            (test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts,),
        ),
        (
            "selfhost",
            SELFHOST_TEST_ROOT,
            SELFHOST_TEST_FILES,
            (
                test_selfhost_acceptance_test_tree_stays_out_of_all_release_rust_contexts,
            ),
        ),
    )
    for lane, root, names, proofs in cohorts:
        owned = {(root + name).encode("utf-8") for name in names}
        if all(path in owned for path in paths):
            for proof in proofs:
                proof()
            return lane
    return None


def test_each_proven_flow_file_selects_the_flow_lane(monkeypatch) -> None:
    from functools import cache

    # Every exact-file decision requires the real checkout proof. These
    # synthetic diffs all read the same immutable checkout in one test.
    proof = cache(test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts)
    monkeypatch.setattr(
        sys.modules[__name__],
        "test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts",
        proof,
    )
    for name in FLOW_PUBLISHED_TEST_FILES:
        changed = (FLOW_TEST_ROOT + name).encode("utf-8") + b"\0"
        assert _select_acceptance_test_lane(changed) == "flow", name
    assert proof.cache_info().misses == 1
    assert proof.cache_info().hits == len(FLOW_PUBLISHED_TEST_FILES) - 1


def test_acceptance_lane_selector_rejects_unowned_and_malformed_diffs() -> None:
    flow = (FLOW_TEST_ROOT + FLOW_TEST_FILES[0]).encode()
    selfhost = (SELFHOST_TEST_ROOT + SELFHOST_TEST_FILES[0]).encode()
    for changed, expected in (
        (flow + b"\0", "flow"),
        (selfhost + b"\0", "selfhost"),
        (b"", None),
        (b"\0", None),
        (flow, None),
        (flow + b"\0\0", None),
        (flow + b"\0" + flow + b"\0", None),
        (flow + b"\0" + selfhost + b"\0", None),
        (flow + b"\nother\0", None),
        (b"rust/crates/retired-acceptance/tests/unreviewed.rs\0", None),
    ):
        result = subprocess.run(
            [sys.executable, __file__, "--select-acceptance-test-lane"],
            cwd=ROOT,
            input=changed,
            capture_output=True,
        )
        assert (result.stdout.decode() if result.returncode == 0 else None) == expected


if __name__ == "__main__":
    if sys.argv == [sys.argv[0], "--select-acceptance-test-lane"]:
        lane = _select_acceptance_test_lane(sys.stdin.buffer.read())
        if lane is None:
            raise SystemExit(1)
        sys.stdout.write(lane)
    elif sys.argv == [sys.argv[0], "--select-contract-tests"]:
        # NUL-delimited paths are the exact git diff, not a filename-glob hint.
        # Both source cohorts have the same required contracts lane.
        if not _select_contract_test_sources(sys.stdin.buffer.read()):
            raise SystemExit(1)
    elif sys.argv == [sys.argv[0], "--emit-verified-contract-tests"]:
        _prove_contract_test_sources()
        for name in SERVICE_ACCEPTANCE_FILES:
            sys.stdout.buffer.write(
                (SERVICE_ACCEPTANCE_TEST_ROOT + name).encode("utf-8") + b"\0"
            )
        for name in SIGNING_CSCA_TEST_FILES:
            sys.stdout.buffer.write(
                (SIGNING_CSCA_TEST_ROOT + name).encode("utf-8") + b"\0"
            )
    elif sys.argv == [sys.argv[0], "--emit-verified-selfhost-tests"]:
        test_selfhost_acceptance_test_tree_stays_out_of_all_release_rust_contexts()
        for name in SELFHOST_TEST_FILES:
            sys.stdout.buffer.write((SELFHOST_TEST_ROOT + name).encode("utf-8") + b"\0")
    elif sys.argv == [sys.argv[0], "--emit-verified-flow-tests"]:
        # An exact-file PR may omit runtime/image work only after this whole
        # source, sole-consumer, and Docker-context proof succeeds.
        test_flow_acceptance_test_tree_stays_out_of_all_release_rust_contexts()
        for name in FLOW_PUBLISHED_TEST_FILES:
            sys.stdout.buffer.write((FLOW_TEST_ROOT + name).encode("utf-8") + b"\0")
    elif sys.argv == [sys.argv[0], "--emit-verified-leaves"]:
        # CI may narrow only when both exact module and auto-target ownership,
        # corpus and image-context proofs still hold. Release pytest repeats them.
        test_exact_test_only_leaves_do_not_invalidate_release_docker_copy()
        test_oid4vp_auto_test_targets_stay_out_of_production_rust_contexts()
        for leaf in TEST_LEAVES:
            sys.stdout.buffer.write((ISSUANCE_SRC + leaf).encode("utf-8") + b"\0")
        for name in OID4VP_TEST_TARGETS:
            sys.stdout.buffer.write((OID4VP_TEST_ROOT + name).encode("utf-8") + b"\0")
    else:
        raise SystemExit(
            "Usage: test_rust_test_only_docker_context.py "
            "--emit-verified-leaves|"
            "--emit-verified-flow-tests|--emit-verified-selfhost-tests"
            "|--emit-verified-contract-tests|--select-contract-tests"
            "|--select-acceptance-test-lane"
        )
