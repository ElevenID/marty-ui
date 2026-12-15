"""Exercise the protected Services archive before it reaches a container builder."""
import hashlib
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

from scripts import protected_services_artifact as services
from scripts import release_tag_handoff as handoff


def test_protected_release_uses_the_same_runtime_binary_roster():
    root = Path(__file__).resolve().parents[1]
    source = services.reuse.command(root, "git", "rev-parse", "HEAD").decode().strip()
    runtime, names, metadata = services.runtime_inputs(root, source)
    assert "FROM ubuntu:26.04@" in runtime
    assert "MARTY_RELEASE_VERSION" in runtime
    assert "marty-delegation-approval" in names and "marty-delegated-use" in names
    assert "marty-gateway" in names and "marty-issuance-service" in names
    assert all(handoff.DIGEST.fullmatch(value) for value in metadata.values())


@pytest.mark.parametrize("fault", ["none", "source", "extra", "link", "architecture", "missing"])
def test_extract_protected_services_refuses_unexpected_payload(tmp_path, fault):
    names = ["marty-gateway", "marty-issuance-service"]
    archive = tmp_path / "compiled.zip"
    expected = services.manifest("a" * 40, 17, handoff.REPOSITORY, {})
    valid = bytearray(64)
    valid[:6] = b"\x7fELF\x02\x01"
    valid[18] = 62
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr(services.MANIFEST, handoff.encoded(
            {**expected, "source": "b" * 40} if fault == "source" else expected
        ))
        for name in names[:1] if fault == "missing" else names:
            member = zipfile.ZipInfo(f"{services.BIN_DIR}/{name}")
            if fault == "link":
                member.create_system = 3
                member.external_attr = (stat.S_IFLNK | 0o777) << 16
            if fault == "architecture":
                valid[18] = 183
            out.writestr(member, valid)
        if fault == "extra":
            out.writestr("unexpected-tracked-source", b"extra")
    target = tmp_path / "compiled"
    if fault != "none":
        with pytest.raises(handoff.HandoffError):
            services.extract(archive, target, names, expected)
        return
    services.extract(archive, target, names, expected)
    assert not (target / services.MANIFEST).exists()
    for name in names:
        path = target / services.BIN_DIR / name
        assert path.read_bytes() == valid
        assert path.stat().st_mode & stat.S_IXUSR


def test_executable_set_identity_is_independent_of_order_and_binds_all_bytes(tmp_path):
    gateway = tmp_path / "marty-gateway"
    issuance = tmp_path / "marty-issuance-service"
    gateway.write_bytes(b"gateway example")
    issuance.write_bytes(b"issuance example")
    names = [gateway.name, issuance.name]
    digest = services.executable_set_sha256(tmp_path, names)
    assert digest == services.executable_set_sha256(tmp_path, list(reversed(names)))
    assert digest != services.executable_set_sha256(tmp_path, names[:1])
    issuance.write_bytes(b"issuance altered")
    assert digest != services.executable_set_sha256(tmp_path, names)


@pytest.mark.parametrize("identity_exists", [False, True])
@pytest.mark.parametrize("comparison_state", ["absent", "matched", "invalid"])
def test_optional_identity_binds_the_tested_binaries_and_keeps_the_sealed_archive(
    monkeypatch, tmp_path, identity_exists, comparison_state,
):
    source = "a" * 40
    repository = handoff.REPOSITORY
    branch = "refs/heads/gh-readonly-queue/main/pr-2-" + "b" * 40
    for key, value in {
        "GITHUB_REPOSITORY": repository,
        "GITHUB_REPOSITORY_ID": str(handoff.REPOSITORY_ID),
        "GITHUB_EVENT_NAME": "merge_group",
        "GITHUB_REF": branch,
        "GITHUB_WORKFLOW_REF": f"{repository}/{services.WORKFLOW}@{branch}",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_RUN_ID": "17",
        "GITHUB_SHA": source,
    }.items():
        monkeypatch.setenv(key, value)

    names = ["marty-gateway", "marty-issuance-service"]
    binary = bytearray(64)
    binary[:6] = b"\x7fELF\x02\x01"
    binary[18] = 62
    metadata = {"dockerfile_sha256": "sha256:" + "c" * 64,
                "commands_sha256": "sha256:" + "d" * 64}
    monkeypatch.setattr(services, "runtime_inputs", lambda *args: ("", names, metadata))

    def command(root, *args):
        if args == ("git", "rev-parse", "HEAD"):
            return source.encode()
        if args[:3] == ("docker", "image", "inspect"):
            return handoff.encoded([{
                "Os": "linux", "Architecture": "amd64", "Id": "sha256:" + "e" * 64,
                "Config": {"Labels": {"org.opencontainers.image.revision": source,
                                      "org.opencontainers.image.version": "ci"}},
            }])
        if args[:2] == ("docker", "create"):
            assert args[2:4] == ("--network", "none")
            return b"fixture"
        if args[:2] == ("docker", "cp"):
            for index, name in enumerate(names):
                (Path(args[-1]) / name).write_bytes(binary + bytes([index]))
            return b""
        assert args == ("docker", "rm", "fixture")
        return b""

    def seal(archive, envelope, certificate):
        with zipfile.ZipFile(archive) as compiled:
            assert compiled.namelist() == [services.MANIFEST, *[f"{services.BIN_DIR}/{n}" for n in names]]
            assert handoff.decode(compiled.read(services.MANIFEST)) == services.manifest(
                source, 17, repository, metadata,
            )
        envelope.write_bytes(b"sealed-fixture")

    monkeypatch.setattr(services.reuse, "command", command)
    monkeypatch.setattr(services, "seal", seal)
    comparison = {
        "donor_image_digest": "sha256:" + "c" * 64,
        "matches": {"approval": True, "delegated-use": False},
    }

    def compare(root, reviewed, staging):
        assert root == tmp_path and reviewed == source
        if comparison_state == "invalid":
            raise handoff.HandoffError("invalid reference")
        return comparison if comparison_state == "matched" else None

    monkeypatch.setattr(services, "compare_reviewed_secondary_roles", compare)
    envelope = tmp_path / services.ENVELOPE
    receipt = tmp_path / services.IDENTITY
    if identity_exists:
        receipt.write_bytes(b"existing")
    services.pack(tmp_path, envelope, "candidate:ci", write_identity=True)
    assert envelope.read_bytes() == b"sealed-fixture"
    if identity_exists:
        assert receipt.read_bytes() == b"existing"
        return
    proof = handoff.decode(receipt.read_bytes())
    if comparison_state == "matched":
        assert proof["schema"] == "marty.protected-services-identity/v2"
        assert proof["reviewed_secondary_roles"] == comparison
    else:
        assert proof["schema"] == "marty.protected-services-identity/v1"
        assert "reviewed_secondary_roles" not in proof
    assert proof["source"] == source
    assert proof["run_id"] == 17 and proof["attempt"] == 1
    assert proof["compiled_archive_sha256"] == services.reuse.sha256(b"sealed-fixture")
    assert proof["executable_count"] == 2
    members = [{"name": name, "size": 65, "sha256": hashlib.sha256(binary + bytes([i])).hexdigest()}
               for i, name in enumerate(names)]
    import json

    canonical = json.dumps({"schema": "marty.services-executable-set/v1", "members": members},
                           sort_keys=True, separators=(",", ":")).encode()
    assert proof["executable_set_sha256"] == services.reuse.sha256(canonical)


def test_attestation_binds_the_exact_protected_invocation(monkeypatch, tmp_path):
    run = {"id": 17, "head_branch": "gh-readonly-queue/main/pr-2-" + "a" * 40}
    uri = f"https://github.com/{handoff.REPOSITORY}/actions/runs/17/attempts/1"
    payload = {"signature": {"certificate": {"runInvocationURI": uri}},
               "statement": {"predicateType": "https://slsa.dev/provenance/v1",
                             "predicate": {"runDetails": {"metadata": {"invocationId": uri}}}}}

    calls, delays = [], []

    def verify(args, **kwargs):
        calls.append(list(args))
        if len(calls) == 1:
            raise subprocess.CalledProcessError(
                1, args, stderr=services.reuse.PUBLIC_VERIFIER_UNAVAILABLE,
            )
        assert args[args.index("--signer-workflow") + 1] == f"{handoff.REPOSITORY}/{services.WORKFLOW}"
        assert args[args.index("--source-ref") + 1] == f"refs/heads/{run['head_branch']}"
        assert args[args.index("--source-digest") + 1] == "b" * 40
        assert "--deny-self-hosted-runners" in args
        return type("Result", (), {"stdout": handoff.encoded([{"verificationResult": payload}])})()

    monkeypatch.setattr(services.subprocess, "run", verify)
    monkeypatch.setattr(services.reuse.time, "sleep", delays.append)
    services.verify_signature(tmp_path / "compiled.zip", handoff.REPOSITORY, run, "b" * 40)
    assert len(calls) == 2 and calls[0] == calls[1] and delays == [1]
    payload["signature"]["certificate"]["runInvocationURI"] = uri.replace("/17/", "/99/")
    with pytest.raises(handoff.HandoffError):
        services.verify_signature(tmp_path / "compiled.zip", handoff.REPOSITORY, run, "b" * 40)


def test_signing_is_isolated_to_the_protected_artifact_job():
    import yaml

    root = Path(__file__).resolve().parents[1]
    ci = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    release = yaml.safe_load((root / ".github/workflows/cd.yml").read_text(encoding="utf-8"))["jobs"]
    packing = ci["test-rust-service-images"]
    attesting = ci["attest-protected-services"]
    assert "id-token" not in packing["permissions"]
    assert "attest-protected-services" not in ci["ci-gate"]["needs"]
    assert attesting["continue-on-error"] is True
    assert attesting["needs"] == ["test-rust-service-images"]
    assert "github.event_name == 'merge_group'" in attesting["if"]
    assert "github.event.merge_group.base_ref == 'refs/heads/main'" in attesting["if"]
    assert attesting["permissions"] == {"actions": "read", "contents": "read",
                                        "id-token": "write", "attestations": "write"}
    pack_steps = {step.get("id"): step for step in packing["steps"]}
    assert "PROTECTED_SERVICES_RECIPIENT_PEM" in pack_steps["package_protected_binaries"]["if"]
    assert "PRIVATE_KEY" not in str(pack_steps["package_protected_binaries"])
    assert pack_steps["protected_binaries"]["with"]["path"].endswith(services.ENVELOPE)
    envelope_signer, = [step for step in attesting["steps"] if
                        step.get("with", {}).get("subject-path", "").endswith(services.ENVELOPE)]
    assert envelope_signer["if"] == "steps.download.outcome == 'success'"
    identity = pack_steps["protected_binary_identity"]
    assert identity["if"] == "steps.protected_binaries.outcome == 'success'"
    assert identity["continue-on-error"] is True
    assert identity["with"]["path"].endswith(services.IDENTITY)
    identity_signer, = [step for step in attesting["steps"] if
                        step.get("name") == "Attest the optional protected Services executable set"]
    assert identity_signer["continue-on-error"] is True
    assert identity_signer["if"] == "steps.download_identity.outcome == 'success'"
    assert identity_signer["with"]["subject-path"].endswith(services.IDENTITY)
    assert attesting["steps"].index(envelope_signer) < attesting["steps"].index(identity_signer)
    assert release["build-services"]["environment"] == "stack-release"
    steps = {step.get("id"): step for step in release["build-services"]["steps"]}
    assert steps["protected-service-build-input"]["env"]["PROTECTED_SERVICES_PRIVATE_KEY_PEM"] == (
        "$" + "{{ secrets.PROTECTED_SERVICES_PRIVATE_KEY_PEM }}"
    )
    assert "steps.service-build-input.outputs.donor == ''" in steps["protected-service-build-input"]["if"]
    assert "steps.protected-service-build-input.outputs.donor == ''" in steps["services"]["if"]
    assert "steps.protected-service-build-input.outputs.contexts" in steps["services-reused"]["with"]["build-contexts"]
    assert steps["services-reused"]["with"]["provenance"] == "mode=max"
    assert steps["services-reused"]["with"]["sbom"] is True


def test_public_artifact_is_encrypted_and_authenticated(tmp_path):
    def credentials(stem):
        key, cert = [tmp_path / f"{stem}.{suffix}" for suffix in ("key", "crt")]
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-noenc", "-subj", "/CN=Fixture",
             "-out", str(cert), "-keyout", str(key)],
            check=True, capture_output=True, timeout=20,
        )
        return key.read_text(), cert.read_text()

    key, certificate = credentials("recipient")
    wrong_key, _ = credentials("unrelated")
    source = tmp_path / services.ARCHIVE
    envelope = tmp_path / services.ENVELOPE
    restored = tmp_path / "restored.zip"
    content = b"private compiled application payload" * 200
    source.write_bytes(content)
    services.seal(source, envelope, certificate)
    ciphertext = envelope.read_bytes()
    assert content[:300] not in ciphertext
    services.unseal(envelope, restored, certificate, key)
    assert restored.read_bytes() == content
    with pytest.raises(subprocess.CalledProcessError):
        services.unseal(envelope, restored, certificate, wrong_key)
    middle = len(ciphertext) // 2
    envelope.write_bytes(ciphertext[:middle] + bytes([ciphertext[middle] ^ 1]) + ciphertext[middle + 1:])
    with pytest.raises(subprocess.CalledProcessError):
        services.unseal(envelope, restored, certificate, key)


@pytest.mark.parametrize("changed_role", [None, "approval", "delegated-use"])
def test_reviewed_secondary_comparison_reports_only_exact_matches(tmp_path, monkeypatch, changed_role):
    (tmp_path / "release").mkdir()
    (tmp_path / services.SECONDARY_REFERENCE).touch()
    staged = tmp_path / "bin"
    staged.mkdir()
    expected = {}
    for role, names in services.SECONDARY_ROLES.items():
        expected[role] = {}
        for name in names:
            executable = staged / name
            executable.write_bytes(name.encode())
            expected[role][name] = "sha256:" + hashlib.sha256(name.encode()).hexdigest()
    if changed_role:
        first = services.SECONDARY_ROLES[changed_role][0]
        (staged / first).write_bytes(b"!" * len(first))
    digest = "sha256:" + "f" * 64
    pin = {"schema": "marty.services-secondary-reference/v1", "image_digest": digest, "roles": expected}
    source = "a" * 40

    def read(root, commit, path):
        assert (root, commit, path) == (tmp_path, source, services.SECONDARY_REFERENCE)
        return handoff.encoded(pin)

    monkeypatch.setattr(services.reuse, "git_at", read)
    assert services.compare_reviewed_secondary_roles(tmp_path, source, staged) == {
        "donor_image_digest": digest,
        "matches": {role: changed_role != role for role in services.SECONDARY_ROLES},
    }


def test_reviewed_secondary_comparison_refuses_partial_pins(tmp_path, monkeypatch):
    (tmp_path / "release").mkdir()
    (tmp_path / services.SECONDARY_REFERENCE).touch()
    pin = {
        "schema": "marty.services-secondary-reference/v1",
        "image_digest": "sha256:" + "e" * 64,
        "roles": {"approval": {}, "delegated-use": {}},
    }
    monkeypatch.setattr(services.reuse, "git_at", lambda *a: handoff.encoded(pin))
    with pytest.raises(handoff.HandoffError, match="Invalid reviewed secondary Services reference"):
        services.compare_reviewed_secondary_roles(tmp_path, "b" * 40, tmp_path)
