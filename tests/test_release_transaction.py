from __future__ import annotations

import importlib.util
import json
from copy import deepcopy
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "release_transaction.py"
SPEC = importlib.util.spec_from_file_location("release_transaction", SCRIPT)
assert SPEC and SPEC.loader
transaction = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(transaction)

SOURCE = "a" * 40
DIGESTS = {
    "ui": "sha256:" + "1" * 64,
    "services": "sha256:" + "2" * 64,
    "migrations": "sha256:" + "3" * 64,
    "openbao_didcomm": "sha256:" + "7" * 64,
    "keycloak": "sha256:" + "9" * 64,
}
IMAGES = {
    "ui": "ghcr.io/elevenid/marty-ui-oss/ui",
    "services": "ghcr.io/elevenid/marty-ui-oss/services",
    "migrations": "ghcr.io/elevenid/marty-ui-oss/migrations",
    "openbao_didcomm": "ghcr.io/elevenid/marty-ui-oss/openbao-didcomm",
    "keycloak": "ghcr.io/elevenid/marty-ui-oss/keycloak",
}
GATES = {
    "official_interoperability": {
        "run_id": "106",
        "evidence_sha256": "sha256:" + "6" * 64,
    },
    "public_stack": {
        "run_id": "101",
        "evidence_sha256": "sha256:" + "4" * 64,
    },
    "verifier_differential": {
        "run_id": "102",
        "evidence_sha256": "sha256:" + "5" * 64,
    },
    "native_schema": {
        "run_id": "103",
        "evidence_sha256": "sha256:" + "6" * 64,
    },
    "didcomm_plugin": {
        "run_id": "104",
        "evidence_sha256": "sha256:" + "8" * 64,
    },
    "keycloak_kms": {
        "run_id": "105",
        "evidence_sha256": "sha256:" + "9" * 64,
    },
}


def write_lock(path: Path, **updates: object) -> Path:
    value: dict[str, object] = {
        "schema": transaction.STACK_LOCK_SCHEMA,
        "release": "marty-ui@1.2.3",
        "release_state": transaction.RELEASE_ELIGIBLE_STATE,
        "components": [],
    }
    value.update(updates)
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")
    return path


def claim(tmp_path: Path, repository: str = "ElevenID/marty-ui") -> dict[str, object]:
    lock = write_lock(tmp_path / "stack-lock.json")
    return transaction.create_claim(
        repository=repository,
        tag="v1.2.3",
        source_sha=SOURCE,
        stack_lock=lock,
        claim_run_id="99",
        image_uris=IMAGES,
        tag_absent=True,
        release_absent=True,
        version_tags_absent={role: True for role in transaction.REQUIRED_IMAGE_ROLES},
    )


def test_transaction_identity_cannot_move_between_approved_publisher_names(tmp_path: Path) -> None:
    historical = claim(tmp_path)
    renamed = claim(tmp_path, "ElevenID/application")
    assert historical["transaction_id"] != renamed["transaction_id"]
    exact = dict(source_sha=SOURCE, stack_lock=tmp_path / "stack-lock.json", claim_run_id="99")
    for value, other in ((historical, "ElevenID/application"), (renamed, "ElevenID/marty-ui")):
        assert transaction.validate_resume(value, repository=value["repository"], **exact) == value
        with pytest.raises(transaction.ReleaseTransactionError, match="resume repository"):
            transaction.validate_resume(value, repository=other, **exact)
        with pytest.raises(transaction.ReleaseTransactionError, match="transaction identity"):
            transaction.validate_claim({**value, "repository": other})
    with pytest.raises(transaction.ReleaseTransactionError, match="release repository"):
        claim(tmp_path, "ElevenID/foreign")


def digests_recorded(tmp_path: Path) -> dict[str, object]:
    return transaction.record_digests(claim(tmp_path), DIGESTS, build_run_id="100")


def qualified(tmp_path: Path) -> dict[str, object]:
    return transaction.qualify(digests_recorded(tmp_path), GATES)


def test_fresh_native_schema_evidence_is_required_for_release(tmp_path: Path) -> None:
    without_native = {role: value for role, value in GATES.items()
                      if role != "native_schema"}
    with pytest.raises(transaction.ReleaseTransactionError, match="native_schema"):
        transaction.qualify(digests_recorded(tmp_path), without_native)


def test_official_suite_cannot_be_omitted_from_qualification(tmp_path: Path) -> None:
    without_official = {role: value for role, value in GATES.items()
                        if role != "official_interoperability"}
    with pytest.raises(transaction.ReleaseTransactionError, match="official_interoperability"):
        transaction.qualify(digests_recorded(tmp_path), without_official)


def test_exact_plugin_image_evidence_is_required_for_release(tmp_path: Path) -> None:
    without_plugin = {role: value for role, value in GATES.items()
                      if role != "didcomm_plugin"}
    with pytest.raises(transaction.ReleaseTransactionError, match="didcomm_plugin"):
        transaction.qualify(digests_recorded(tmp_path), without_plugin)


def test_exact_keycloak_kms_evidence_is_required_for_release(tmp_path: Path) -> None:
    without_keycloak = {role: value for role, value in GATES.items()
                        if role != "keycloak_kms"}
    with pytest.raises(transaction.ReleaseTransactionError, match="keycloak_kms"):
        transaction.qualify(digests_recorded(tmp_path), without_keycloak)


def promoted(tmp_path: Path) -> dict[str, object]:
    value = qualified(tmp_path)
    for role in transaction.REQUIRED_IMAGE_ROLES:
        value = transaction.record_promotion(value, role=role, digest=DIGESTS[role])
    return value


def test_claim_is_deterministic_and_binds_all_absence_checks(tmp_path: Path) -> None:
    first = claim(tmp_path)
    second = claim(tmp_path)

    assert first == second
    assert first["state"] == "claimed"
    assert len(first["transaction_id"]) == 64
    assert first["preflight"] == {
        "git_tag_absent": True,
        "github_release_absent": True,
        "registry_version_tags_absent": {
            "ui": True,
            "services": True,
            "migrations": True,
            "openbao_didcomm": True,
            "keycloak": True,
        },
    }
    assert first["stack_lock_sha256"] == transaction.file_digest(
        tmp_path / "stack-lock.json"
    )


def test_resume_rebinds_repository_source_run_lock_and_state(tmp_path: Path) -> None:
    value = claim(tmp_path)
    lock = tmp_path / "stack-lock.json"
    assert (
        transaction.validate_resume(
            value,
            repository="ElevenID/marty-ui",
            source_sha=SOURCE,
            stack_lock=lock,
            claim_run_id="99",
            required_state="claimed",
        )
        == value
    )
    for updates in (
        {"repository": "ElevenID/other"},
        {"source_sha": "b" * 40},
        {"claim_run_id": "100"},
        {"required_state": "qualified"},
    ):
        arguments = {
            "repository": "ElevenID/marty-ui",
            "source_sha": SOURCE,
            "stack_lock": lock,
            "claim_run_id": "99",
            "required_state": "claimed",
            **updates,
        }
        with pytest.raises(transaction.ReleaseTransactionError, match="resume"):
            transaction.validate_resume(value, **arguments)

    lock.write_text(lock.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(transaction.ReleaseTransactionError, match="lock"):
        transaction.validate_resume(
            value,
            repository="ElevenID/marty-ui",
            source_sha=SOURCE,
            stack_lock=lock,
            claim_run_id="99",
        )


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"release_state": "hold"}, "release_state"),
        ({"release_state": "Eligible"}, "release_state"),
        ({"release": "marty-ui@1.2.4"}, "does not match"),
        ({"schema": "marty.stack-lock/v2"}, "schema"),
    ],
)
def test_claim_fails_closed_before_any_write(
    tmp_path: Path, updates: dict[str, object], message: str
) -> None:
    lock = write_lock(tmp_path / "stack-lock.json", **updates)
    with pytest.raises(transaction.ReleaseTransactionError, match=message):
        transaction.create_claim(
            repository="ElevenID/marty-ui",
            tag="v1.2.3",
            source_sha=SOURCE,
            stack_lock=lock,
            claim_run_id="99",
            image_uris=IMAGES,
            tag_absent=True,
            release_absent=True,
            version_tags_absent={
                role: True for role in transaction.REQUIRED_IMAGE_ROLES
            },
        )


@pytest.mark.parametrize(
    ("tag_absent", "release_absent", "version_absence", "message"),
    [
        (False, True, {role: True for role in transaction.REQUIRED_IMAGE_ROLES}, "tag"),
        (True, False, {role: True for role in transaction.REQUIRED_IMAGE_ROLES}, "release"),
        (True, True, {**{role: True for role in transaction.REQUIRED_IMAGE_ROLES},
                      "services": False}, "registry"),
        (True, True, {**{role: True for role in transaction.REQUIRED_IMAGE_ROLES},
                      "openbao_didcomm": False}, "registry"),
        (True, True, {**{role: True for role in transaction.REQUIRED_IMAGE_ROLES},
                      "keycloak": False}, "registry"),
    ],
)
def test_claim_requires_every_exact_coordinate_absence(
    tmp_path: Path,
    tag_absent: bool,
    release_absent: bool,
    version_absence: dict[str, bool],
    message: str,
) -> None:
    lock = write_lock(tmp_path / "stack-lock.json")
    with pytest.raises(transaction.ReleaseTransactionError, match=message):
        transaction.create_claim(
            repository="ElevenID/marty-ui",
            tag="v1.2.3",
            source_sha=SOURCE,
            stack_lock=lock,
            claim_run_id="99",
            image_uris=IMAGES,
            tag_absent=tag_absent,
            release_absent=release_absent,
            version_tags_absent=version_absence,
        )


def test_digest_qualification_promotion_and_publication_are_ordered(
    tmp_path: Path,
) -> None:
    value = claim(tmp_path)
    with pytest.raises(transaction.ReleaseTransactionError, match="qualified"):
        transaction.qualify(value, GATES)

    value = transaction.record_digests(value, DIGESTS, build_run_id="100")
    assert value["state"] == "digests_recorded"
    with pytest.raises(transaction.ReleaseTransactionError, match="promoted"):
        transaction.publish(
            value,
            release_id="R_1",
            manifest_sha256="sha256:" + "6" * 64,
            publication_run_id="103",
        )

    value = transaction.qualify(value, GATES)
    assert value["state"] == "qualified"
    for index, role in enumerate(transaction.REQUIRED_IMAGE_ROLES, start=1):
        value = transaction.record_promotion(value, role=role, digest=DIGESTS[role])
        assert value["state"] == (
            "promoted"
            if index == len(transaction.REQUIRED_IMAGE_ROLES)
            else "promoting"
        )

    value = transaction.publish(
        value,
        release_id="R_1",
        manifest_sha256="sha256:" + "6" * 64,
        publication_run_id="103",
    )
    assert value["state"] == "published"
    assert value["publication"]["manifest_sha256"] == "sha256:" + "6" * 64


def test_every_successful_transition_is_an_exact_idempotent_retry(
    tmp_path: Path,
) -> None:
    initial = claim(tmp_path)
    recorded = transaction.record_digests(initial, DIGESTS, build_run_id="100")
    assert transaction.record_digests(recorded, DIGESTS, build_run_id="100") == recorded

    ready = transaction.qualify(recorded, GATES)
    assert transaction.qualify(ready, GATES) == ready

    partial = transaction.record_promotion(ready, role="ui", digest=DIGESTS["ui"])
    assert (
        transaction.record_promotion(partial, role="ui", digest=DIGESTS["ui"])
        == partial
    )

    complete = promoted(tmp_path)
    published = transaction.publish(
        complete,
        release_id="R_1",
        manifest_sha256="sha256:" + "6" * 64,
        publication_run_id="103",
    )
    assert (
        transaction.publish(
            published,
            release_id="R_1",
            manifest_sha256="sha256:" + "6" * 64,
            publication_run_id="103",
        )
        == published
    )


def test_conflicting_retry_never_rebinds_recorded_evidence(tmp_path: Path) -> None:
    value = digests_recorded(tmp_path)
    different = {**DIGESTS, "services": "sha256:" + "9" * 64}
    with pytest.raises(transaction.ReleaseTransactionError, match="conflict"):
        transaction.record_digests(value, different, build_run_id="100")
    assert transaction.record_digests(value, DIGESTS, build_run_id="999") == value

    value = qualified(tmp_path)
    different_gates = deepcopy(GATES)
    different_gates["public_stack"]["run_id"] = "999"
    with pytest.raises(transaction.ReleaseTransactionError, match="conflict"):
        transaction.qualify(value, different_gates)
    with pytest.raises(transaction.ReleaseTransactionError, match="conflict"):
        transaction.record_promotion(
            value, role="services", digest="sha256:" + "9" * 64
        )


@pytest.mark.parametrize(
    "checkpoint",
    ["claimed", "digests_recorded", "qualified", "promoting", "promoted"],
)
def test_cancellation_checkpoints_can_be_tombstoned_but_not_reused(
    tmp_path: Path, checkpoint: str
) -> None:
    states: dict[str, dict[str, object]] = {"claimed": claim(tmp_path)}
    states["digests_recorded"] = transaction.record_digests(
        states["claimed"], DIGESTS, build_run_id="100"
    )
    states["qualified"] = transaction.qualify(states["digests_recorded"], GATES)
    states["promoting"] = transaction.record_promotion(
        states["qualified"], role="ui", digest=DIGESTS["ui"]
    )
    states["promoted"] = promoted(tmp_path)

    dead = transaction.tombstone(
        states[checkpoint],
        reason="safe exact-source completion is no longer possible",
        evidence_sha256="sha256:" + "7" * 64,
    )
    assert dead["state"] == "tombstoned"
    assert (
        transaction.tombstone(
            dead,
            reason="safe exact-source completion is no longer possible",
            evidence_sha256="sha256:" + "7" * 64,
        )
        == dead
    )
    with pytest.raises(transaction.ReleaseTransactionError):
        transaction.record_digests(dead, DIGESTS, build_run_id="100")


def test_published_terminal_state_cannot_be_tombstoned(tmp_path: Path) -> None:
    value = transaction.publish(
        promoted(tmp_path),
        release_id="R_1",
        manifest_sha256="sha256:" + "6" * 64,
        publication_run_id="103",
    )
    with pytest.raises(transaction.ReleaseTransactionError, match="published"):
        transaction.tombstone(
            value,
            reason="must not rewrite publication",
            evidence_sha256="sha256:" + "7" * 64,
        )


@pytest.mark.parametrize(
    ("path", "replacement", "message"),
    [
        (("source_sha",), "b" * 40, "identity"),
        (("preflight", "git_tag_absent"), False, "preflight"),
        (("state",), "published", "publication"),
        (("image_uris", "services"), "ghcr.io/other/services", "URI"),
    ],
)
def test_claim_validation_rejects_tampering(
    tmp_path: Path, path: tuple[str, ...], replacement: object, message: str
) -> None:
    value = claim(tmp_path)
    target: dict[str, object] = value
    for key in path[:-1]:
        target = target[key]  # type: ignore[assignment]
    target[path[-1]] = replacement
    with pytest.raises(transaction.ReleaseTransactionError, match=message):
        transaction.validate_claim(value)


INSTALLER_CONSUMERS = (
    ("cd.yml", "prepare-selfhost-image-lock"),
    ("cd.yml", "preflight-selfhost-prepared-consumer"),
    ("cd.yml", "prepare-installer-inputs"),
    ("selfhost-prepared-consumer.yml", "installed-migrations"),
)


@pytest.mark.parametrize(("workflow_file", "job"), INSTALLER_CONSUMERS)
def test_installer_qualified_consumers_use_the_canonical_validator(workflow_file: str, job: str) -> None:
    import yaml
    workflow_path = SCRIPT.parents[1] / ".github/workflows" / workflow_file
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    consumers = [step.get("run", "") for step in workflow["jobs"][job]["steps"]
                 if "python scripts/release_transaction.py validate" in step.get("run", "")]
    assert len(consumers) == 1
    assert "validate --require-qualified" in consumers[0]
    assert ".gates | length" not in consumers[0]
    assert '.state == "qualified"' not in consumers[0]
    if job == "prepare-installer-inputs":
        assert "'.tag == $tag'" in consumers[0]


def installer_validate_args(tmp_path: Path, value: dict[str, object], *, qualified_mode: bool = True):
    source = tmp_path / "installer-transaction.json"
    source.write_text(json.dumps(value), encoding="utf-8")
    arguments = ["validate", "--input", str(source), "--repository", "ElevenID/marty-ui",
                 "--source-sha", SOURCE, "--stack-lock", str(tmp_path / "stack-lock.json"),
                 "--claim-run-id", "99", "--output", str(tmp_path / "validated-installer.json")]
    if qualified_mode:
        arguments.append("--require-qualified")
    return transaction._parser().parse_args(arguments)


@pytest.mark.parametrize("state", ["qualified", "promoting", "promoted"])
def test_installer_qualified_cli_accepts_all_six_canonical_gates(tmp_path: Path, state: str) -> None:
    value = qualified(tmp_path)
    if state == "promoting":
        value = transaction.record_promotion(value, role="ui", digest=DIGESTS["ui"])
    elif state == "promoted":
        for role in transaction.REQUIRED_IMAGE_ROLES:
            value = transaction.record_promotion(value, role=role, digest=DIGESTS[role])
    transaction.main(installer_validate_args(tmp_path, value))
    actual = json.loads((tmp_path / "validated-installer.json").read_text(encoding="utf-8"))
    assert actual["state"] == state
    assert set(actual["gates"]) == set(GATES)
    assert "official_interoperability" in actual["gates"]


@pytest.mark.parametrize("change", ["missing-official", "renamed-official"])
def test_installer_qualified_cli_refuses_missing_or_foreign_official_gate(tmp_path: Path, change: str) -> None:
    value = qualified(tmp_path)
    removed = value["gates"].pop("official_interoperability")
    if change == "renamed-official":
        value["gates"]["local_demo"] = removed
    with pytest.raises(transaction.ReleaseTransactionError, match="gate roles"):
        transaction.main(installer_validate_args(tmp_path, value))
    assert not (tmp_path / "validated-installer.json").exists()


@pytest.mark.parametrize("factory", [claim, digests_recorded])
def test_installer_qualified_cli_refuses_unqualified_states(tmp_path: Path, factory) -> None:
    with pytest.raises(transaction.ReleaseTransactionError, match="qualified transaction"):
        transaction.main(installer_validate_args(tmp_path, factory(tmp_path)))
    assert not (tmp_path / "validated-installer.json").exists()


def test_installer_qualified_opt_in_preserves_default_claim_validation(tmp_path: Path) -> None:
    transaction.main(installer_validate_args(tmp_path, claim(tmp_path), qualified_mode=False))
    assert json.loads((tmp_path / "validated-installer.json").read_text(encoding="utf-8"))["state"] == "claimed"
