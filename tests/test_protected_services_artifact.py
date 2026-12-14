"""Exercise the protected Services archive before it reaches a container builder."""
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
    assert attesting["steps"][-1]["with"]["subject-path"].endswith(services.ENVELOPE)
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
