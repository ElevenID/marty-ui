"""Create an unsigned admission only from two authenticated installed journeys.

Caller supplies authenticated GitHub API snapshots and pinned verifier binaries.
No report synthesis, channel publication, release mutation or VM observation.
"""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

import installer_release as release
import verify_installer_provenance as provenance
from installer_candidate_authorize import read_record, write_exclusive

TOOLS = {
    'cosign': ('424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa', 145688404),
    'gh': ('cbfdc94f3a5c0713c0d6df3e0a1d88a59a76b0c52332aad7d21d112f9da2cc0e', 41070752),
}
SUBJECTS = ['installer-inventory.json', *sorted(release.ARTIFACTS)]
SUFFIXES = ('', '.sigstore.json', '.provenance.jsonl')


def check_run(run, *, run_id, attempt, workflow, source=None, active=False, producer_repository=release.REPOSITORY):
    release.positive(run_id)
    release.positive(attempt)
    release.require(isinstance(run, dict) and isinstance(run.get('repository'), dict), 'run shape differs')
    release.require(release.acceptance.matches_run_repository(run, producer_repository, allow_renamed_route=not active)
        and run.get('id') == run_id and run.get('run_attempt') == attempt
        and run.get('path') == workflow and run.get('head_branch') == 'main'
        and run.get('event') == 'workflow_dispatch'
        and run.get('status') == ('in_progress' if active else 'completed')
        and run.get('conclusion') == (None if active else 'success'), 'run identity or outcome differs')
    release.sha(run.get('head_sha'))
    if source is not None:
        release.require(run['head_sha'] == source, 'run source differs')


def snapshot(directory, names):
    release.require({p.name for p in directory.iterdir()} == set(names), 'artifact closure differs')
    result = {}
    for name in names:
        path = directory / name
        maximum = release.ARTIFACT_MAX_BYTES.get(name, 256 * 1024 if name == 'installer-acceptance.json' else 65536 if name.endswith('.json')
                                                and not name.endswith('.sigstore.json') else 1048576)
        provenance.local_file(path, private=True, maximum=maximum)
        with path.open('rb') as stream:
            result[name] = (path.stat().st_size, hashlib.file_digest(stream, 'sha256').hexdigest())
    return result


def validate_independent_product_admission(record: dict, *, producer_repository: str) -> None:
    release.exact(record, {
        "schema", "status", "repository", "source_sha", "release_tag", "inventory_sha256",
        "platform_operator_inventory_sha256",
        "build_run_id", "build_run_attempt", "promotion_source_sha", "promotion_run_id",
        "promotion_run_attempt", "acceptance",
    }, "independent product admission")
    release.require(producer_repository in provenance.PRODUCER_REPOSITORIES
                    and record["repository"] == producer_repository
                    and record["schema"] == "elevenid.operator-product-admission/v1"
                    and record["status"] == "accepted", "independent product admission identity differs")
    release.identity(record["source_sha"], record["release_tag"], record["build_run_id"], record["build_run_attempt"])
    release.require(release.classify_release_tag(record["release_tag"])[0] == "stable",
                    "stable independent product admission required")
    release.sha(record["promotion_source_sha"])
    release.positive(record["promotion_run_id"])
    release.positive(record["promotion_run_attempt"])
    release.sha(record["inventory_sha256"], 64)
    release.sha(record["platform_operator_inventory_sha256"], 64)
    phases = release.exact(record["acceptance"], {"staged", "published"}, "acceptance phases")
    for evidence in phases.values():
        release.exact(evidence, {"sha256", "run_id", "run_attempt"}, "acceptance reference")
        release.sha(evidence["sha256"], 64)
        release.positive(evidence["run_id"])
        release.positive(evidence["run_attempt"])
    release.require(phases["staged"]["sha256"] != phases["published"]["sha256"],
                    "independent product acceptance evidence was reused")


def independent_product_admission(inventory, reports, *, platform_inventory_sha256,
                                  promotion_source_sha, promotion_run_id, promotion_run_attempt,
                                  producer_repository):
    """Bind the authenticated staged and published reports to the same Platform operator."""
    release.sha(platform_inventory_sha256, 64)
    inv = release.decode(inventory)
    evidence = {}
    for phase in ("staged", "published"):
        path, _, run = reports[phase]
        raw = read_record(path)
        envelope = release.exact(release.decode(raw), {
            "schema", "platform_operator_inventory_sha256", "installed_journey",
        }, "independent product acceptance")
        release.require(envelope["schema"] == "elevenid.operator-product-acceptance/v1"
                        and envelope["platform_operator_inventory_sha256"] == platform_inventory_sha256,
                        "acceptance does not bind the selected Platform operator")
        journey = envelope["installed_journey"]
        release.require(isinstance(journey, dict) and journey.get("schema") == release.acceptance.SCHEMA,
                        "independent product acceptance requires the installed journey record")
        release.acceptance.validate(journey, inventory_bytes=inventory, source_sha=inv["source_sha"],
                                    release_tag=inv["release_tag"], phase=phase, run=run,
                                    producer_repository=producer_repository)
        evidence[phase] = {"sha256": release.digest(raw), "run_id": journey["run_id"],
                           "run_attempt": journey["run_attempt"]}
    result = {
        "schema": "elevenid.operator-product-admission/v1", "status": "accepted",
        "repository": producer_repository, "source_sha": inv["source_sha"],
        "release_tag": inv["release_tag"], "inventory_sha256": release.digest(inventory),
        "platform_operator_inventory_sha256": platform_inventory_sha256,
        "build_run_id": inv["build_run_id"], "build_run_attempt": inv["build_run_attempt"],
        "promotion_source_sha": promotion_source_sha, "promotion_run_id": promotion_run_id,
        "promotion_run_attempt": promotion_run_attempt, "acceptance": evidence,
    }
    validate_independent_product_admission(result, producer_repository=producer_repository)
    return result


def promote(*, assets, staged, published, runs, gh, cosign, output, source_sha, release_tag,
            build_run_id, build_run_attempt, staged_run_id, staged_run_attempt,
            published_run_id, published_run_attempt, promotion_source_sha,
            promotion_run_id, promotion_run_attempt, runner=provenance.command,
            producer_repository=release.REPOSITORY, platform_inventory_sha256=None):
    api_bytes = read_record(runs)
    api = release.decode(api_bytes)
    release.exact(api, {'build', 'staged', 'published', 'promotion'}, 'authoritative API snapshots')
    tier, _ = release.classify_release_tag(release_tag)
    workflow = '.github/workflows/nightly-release.yml' if tier == 'nightly' else '.github/workflows/cd.yml'
    check_run(api['build'], run_id=build_run_id, attempt=build_run_attempt, workflow=workflow, source=source_sha,
              producer_repository=producer_repository)
    check_run(api['promotion'], run_id=promotion_run_id, attempt=promotion_run_attempt,
              workflow=release.PROMOTION_WORKFLOW, source=promotion_source_sha, active=True,
              producer_repository=producer_repository)
    # Each phase must be independently evidenced; a single run may produce both
    # phases, but its report bytes and phase binding remain distinct.
    for phase, run_id, attempt in [('staged', staged_run_id, staged_run_attempt),
                                   ('published', published_run_id, published_run_attempt)]:
        check_run(api[phase], run_id=run_id, attempt=attempt, workflow=release.acceptance.WORKFLOW,
                  producer_repository=producer_repository)
    for name, path in [('gh', gh), ('cosign', cosign)]:
        expected, size = TOOLS[name]
        provenance.local_file(path, private=True, maximum=size)
        with path.open('rb') as stream:
            release.require(path.stat().st_size == size and hashlib.file_digest(stream, 'sha256').hexdigest() == expected,
                            'verifier trust anchor differs')
    independent = platform_inventory_sha256 is not None
    subjects = (release.PRODUCT_INVENTORY, release.PRODUCT_BUNDLE, release.PRODUCT_IMAGE_LOCK) if independent else SUBJECTS
    names = [name + suffix for name in subjects for suffix in SUFFIXES]
    before = snapshot(assets, names)
    inventory = read_record(assets / subjects[0])
    expected = dict(source_sha=source_sha, release_tag=release_tag,
                    build_run_id=build_run_id, build_run_attempt=build_run_attempt)
    if independent:
        release.verify_product_inventory(assets, repository=producer_repository, source_sha=source_sha,
                                 tag=release_tag, run_id=build_run_id, run_attempt=build_run_attempt)
    else:
        release.verify_inventory_assets(assets, producer_repository=producer_repository, **expected)
    for name in subjects:
        provenance.verify_subject(assets / name, assets / (name + '.provenance.jsonl'), gh=gh, cosign=cosign,
            signature_bundle=assets / (name + '.sigstore.json'), workflow=workflow,
            source_sha=source_sha, run_id=build_run_id, run_attempt=build_run_attempt, runner=runner,
            producer_repository=producer_repository)
    reports, snapshots = {}, {}
    report_names = ['installer-acceptance.json' + suffix for suffix in SUFFIXES]
    for phase, directory in [('staged', staged), ('published', published)]:
        snapshots[phase] = snapshot(directory, report_names)
        subject = directory / 'installer-acceptance.json'
        proof = directory / 'installer-acceptance.json.provenance.jsonl'
        run = api[phase]
        provenance.verify_subject(subject, proof, gh=gh, cosign=cosign,
            signature_bundle=directory / 'installer-acceptance.json.sigstore.json',
            workflow=release.acceptance.WORKFLOW, source_sha=run['head_sha'],
            run_id=run['id'], run_attempt=run['run_attempt'], runner=runner, producer_repository=producer_repository)
        reports[phase] = subject, proof, run
    promotion = dict(promotion_source_sha=promotion_source_sha, promotion_run_id=promotion_run_id,
                     promotion_run_attempt=promotion_run_attempt, producer_repository=producer_repository)
    if independent:
        result = independent_product_admission(inventory, reports,
            platform_inventory_sha256=platform_inventory_sha256, **promotion)
    else:
        result = release.admission(inventory, reports=reports, gh=gh, runner=runner, **promotion)
        release.validate_admission(result, producer_repository=producer_repository)
    release.require(snapshot(assets, names) == before and read_record(runs) == api_bytes, 'promotion inputs changed')
    for phase, directory in [('staged', staged), ('published', published)]:
        release.require(snapshot(directory, report_names) == snapshots[phase], 'verified report changed')
    write_exclusive(output, release.encode(result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('assets', 'staged', 'published', 'runs', 'gh', 'cosign', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    for name in ('source-sha', 'release-tag', 'promotion-source-sha'):
        parser.add_argument('--' + name, required=True)
    for name in ('build-run-id', 'build-run-attempt', 'staged-run-id', 'staged-run-attempt',
                 'published-run-id', 'published-run-attempt', 'promotion-run-id', 'promotion-run-attempt'):
        parser.add_argument('--' + name, required=True, type=int)
    parser.add_argument("--platform-inventory-sha256",
                        help="select independent product admission for this exact Platform operator inventory")
    options = vars(parser.parse_args(argv))
    try:
        repository = provenance.workflow_repository(os.environ, workflow=release.PROMOTION_WORKFLOW)
        promote(**options, producer_repository=repository)
    except (ValueError, OSError, TypeError, KeyError):
        parser.exit(1, 'Installer admission refused; preserve evidence. No channel or release was modified.\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
