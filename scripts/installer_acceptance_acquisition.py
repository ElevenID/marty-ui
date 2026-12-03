"""Collect one protected published-guest acquisition component, never admission.

Only the signed guest observer and the already authenticated controller closure
produce this record. The five-case startup report and complete functional report
are deliberately unchanged. Caller case JSON is not an input to this collector.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import stat
import tempfile
import time
import uuid

import installer_candidate_dispatch as dispatch
import installer_candidate_public_bootstrap as bootstrap
import installer_candidate_rendezvous as transport
import installer_candidate_staged_assets as staged_assets
import installer_release as r
import installer_acceptance_startup as startup
import installer_startup_observation as observation
import verify_installer_provenance as provenance
from installer_candidate_authorize import write_exclusive
from installer_candidate_hosting import HeldInput
from installer_startup_transport import HeldFiles

SCHEMA = 'elevenid.installer-published-acquisition-observation/v1'
NAME = 'installer-published-acquisition-observation.json'
STAGED_NAME = 'installer-staged-acquisition-evidence.json'
TAMPER_NAME = 'installer-pre-dispatch-tamper-observation.json'
TAMPER_SCHEMA = 'elevenid.installer-pre-dispatch-tamper-observation/v1'
TAMPER_SUBJECT = 'prepared-selfhost-images.json'
TAMPER_ORIGINAL_B64_LIMIT = ((r.ARTIFACT_MAX_BYTES[TAMPER_SUBJECT] + 2) // 3) * 4
TAMPER_RECORD_LIMIT = TAMPER_ORIGINAL_B64_LIMIT + 4096
PROVENANCE_NAME = 'installer-pre-dispatch-provenance-observation.json'
PROVENANCE_SCHEMA = 'elevenid.installer-pre-dispatch-provenance-observation/v1'
PROVENANCE_SUBJECT = 'marty-deploy-linux-amd64'
INTERRUPTION_NAME = 'installer-pre-dispatch-download-interruption.json'
INTERRUPTION_SCHEMA = 'elevenid.installer-pre-dispatch-download-interruption/v1'
INTERRUPTION_LENGTH = 65536
STAGED_INTERRUPTION_SCHEMA = 'elevenid.installer-pre-dispatch-staged-interruption/v1'
MAX_BYTES = 65536
OWNER_NAMES = {'intent', 'completion', 'bootstrap_intent', 'bootstrap_verified'}
NAMES = {name + suffix for name in dispatch.SUBJECTS for suffix in dispatch.SUFFIXES}


def authority(*, context, target, authorization, receipt, inventory, pins, now):
    r.require(context.get('phase') == 'published', 'guest acquisition requires published phase')
    consumed = r.bind_controller_consumption(receipt, authorization, inventory, expected=context,
        expected_engine=target['engine_id'], now=now)
    r.require(all(consumed[key] == target[key] for key in ('guest_id', 'disk_id', 'engine_id', 'installation_id')),
              'guest acquisition target differs')
    r.validate_candidate_evidence(pins)
    for name, raw in (('installer-candidate-authorization.json', authorization),
                      ('installer-controller-consumption.json', receipt), ('installer-inventory.json', inventory)):
        r.require(pins[name] == r.digest(raw), 'guest acquisition authenticated bytes changed')
    return r.decode(authorization), consumed


def _records(value):
    r.exact(value, OWNER_NAMES, 'guest acquisition owner closure')
    result = {}
    for name, item in value.items():
        r.exact(item, {'sha256', 'record'}, 'guest acquisition owner bytes')
        r.require(type(item['record']) is str, 'guest acquisition owner bytes missing')
        raw = item['record'].encode()
        r.require(0 < len(raw) <= MAX_BYTES and r.digest(raw) == item['sha256'], 'guest acquisition owner changed')
        result[name] = r.decode(raw)
    return result


def validate_native(raw, *, context, target, authorization, receipt, inventory, pins,
                    verified_assets, expected_request, observed_at):
    r.require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'guest acquisition observation exceeds bound')
    auth, consumed = authority(context=context, target=target, authorization=authorization, receipt=receipt,
        inventory=inventory, pins=pins, now=observed_at)
    value = r.decode(raw)
    r.exact(value, {'schema', 'phase', 'request', 'source_sha', 'release_tag', 'build_run_id', 'build_run_attempt',
        'harness_source_sha', 'run_id', 'run_attempt', 'guest_id', 'disk_id', 'installation_id', 'engine_id',
        'operator_sha256', 'context_sha256', 'authorization_sha256', 'controller_consumption_sha256',
        'inventory_sha256', 'authenticated_evidence_sha256', 'started_at', 'completed_at', 'owner_records',
        'receipts', 'installation_ready', 'acceptance', 'functional_recovery_qualified'}, 'guest acquisition observation')
    observation.request(value['request']); observation.request(expected_request)
    r.require(value['schema'] == SCHEMA and value['phase'] == 'published' and value['request'] == expected_request
        and all(value[k] == context[k] for k in ('source_sha', 'release_tag', 'harness_source_sha', 'run_id', 'run_attempt'))
        and all(value[k] == auth[k] for k in ('build_run_id', 'build_run_attempt', 'operator_sha256'))
        and all(value[k] == target[k] for k in ('guest_id', 'disk_id', 'engine_id', 'installation_id'))
        and value['context_sha256'] == r.candidate_context_sha256(context)
        and value['authorization_sha256'] == r.digest(authorization)
        and value['controller_consumption_sha256'] == r.digest(receipt)
        and value['inventory_sha256'] == r.digest(inventory)
        and value['authenticated_evidence_sha256'] == pins
        and all(value[k] is False for k in ('installation_ready', 'acceptance', 'functional_recovery_qualified')),
        'guest acquisition scope, challenge or authority differs')
    for key in ('run_id', 'run_attempt', 'build_run_id', 'build_run_attempt'):
        observation.integer(value[key], minimum=1)
    started = observation.integer(value['started_at'], minimum=consumed['consumed_at'], maximum=observed_at)
    completed = observation.integer(value['completed_at'], minimum=started, maximum=observed_at)
    r.require(completed < auth['expires_at'] and completed - started <= 120, 'guest acquisition observation window differs')
    records = _records(value['owner_records'])
    intent, result = records['intent'], records['completion']
    r.exact(intent, {'schema', 'context_sha256', 'authorization_sha256', 'controller_consumption_sha256',
                     'started_at', 'installation_ready'}, 'guest acquisition intent')
    r.exact(result, {'schema', 'phase', 'context_sha256', 'authorization_sha256', 'controller_consumption_sha256',
                     'inventory_sha256', 'intent_sha256', 'started_at', 'completed_at', 'receipts',
                     'installation_ready'}, 'guest acquisition completion')
    r.require(intent['schema'] == 'elevenid.installer-public-acquisition-intent/v1'
        and result['schema'] == 'elevenid.installer-public-acquisition-result/v2' and result['phase'] == 'published'
        and intent['installation_ready'] is False and result['installation_ready'] is False
        and all(intent[k] == result[k] == value[k] for k in ('context_sha256', 'authorization_sha256', 'controller_consumption_sha256'))
        and result['inventory_sha256'] == value['inventory_sha256']
        and result['intent_sha256'] == value['owner_records']['intent']['sha256'], 'guest acquisition completion binding differs')
    acquisition_start = observation.integer(intent['started_at'], minimum=consumed['consumed_at'], maximum=started)
    r.require(type(result['started_at']) is int and result['started_at'] == acquisition_start, 'guest acquisition start differs')
    acquisition_end = observation.integer(result['completed_at'], minimum=acquisition_start, maximum=started)
    r.require(acquisition_end < auth['expires_at'], 'guest acquisition completed outside original grant')
    r.exact(verified_assets, NAMES, 'independently verified candidate assets')
    receipts = result['receipts']
    r.require(type(receipts) is list and len(receipts) == len(NAMES) and receipts == value['receipts'],
              'guest acquisition receipts differ')
    seen = set()
    payloads = {item['name']: item for item in r.decode(inventory)['artifacts']}
    for item in receipts:
        r.exact(item, {'asset', 'bytes', 'sha256', 'hash_verified'}, 'guest download receipt')
        name = item['asset']
        r.require(type(name) is str and name in NAMES and name not in seen, 'guest receipt name differs')
        seen.add(name)
        expected = r.exact(verified_assets[name], {'sha256', 'bytes'}, 'verified public asset')
        r.sha(item['sha256'], 64)
        observation.integer(item['bytes'], minimum=1, maximum=536870912)
        r.require(item['sha256'] == expected['sha256'] and type(expected['bytes']) is int
            and item['bytes'] == expected['bytes'] and type(item['hash_verified']) is bool
            and item['hash_verified'] == (name in payloads), 'guest bytes differ from authenticated controller assets')
        if name in payloads:
            r.require(item['sha256'] == payloads[name]['sha256'] and item['bytes'] == payloads[name]['size'],
                      'guest payload differs from signed inventory')
        elif name == 'installer-inventory.json':
            r.require(item['sha256'] == r.digest(inventory) and item['bytes'] == len(inventory), 'guest inventory differs')
        else:
            r.require(item['bytes'] <= 1048576, 'guest sidecar exceeds bound')
    bootstrap, verified = records['bootstrap_intent'], records['bootstrap_verified']
    r.exact(bootstrap, {'schema', 'context_sha256', 'authorization_sha256', 'receipt_sha256', 'started_at',
                        'installation_ready'}, 'guest bootstrap intent')
    r.exact(verified, {'schema', 'context_sha256', 'inventory_sha256', 'operator_sha256', 'authorization_sha256',
                       'receipt_sha256', 'verified_at', 'installation_ready'}, 'guest bootstrap verification')
    r.require(bootstrap['schema'] == 'elevenid.installer-public-bootstrap-intent/v1'
        and verified['schema'] == 'elevenid.installer-public-bootstrap-verified/v1'
        and bootstrap['installation_ready'] is False and verified['installation_ready'] is False
        and all(bootstrap[k] == verified[k] == value[k] for k in ('context_sha256', 'authorization_sha256'))
        and bootstrap['receipt_sha256'] == verified['receipt_sha256'] == value['controller_consumption_sha256']
        and verified['inventory_sha256'] == value['inventory_sha256'] and verified['operator_sha256'] == context['operator_sha256'],
        'guest bootstrap lineage differs')
    bootstrap_start = observation.integer(bootstrap['started_at'], minimum=consumed['consumed_at'], maximum=acquisition_start)
    observation.integer(verified['verified_at'], minimum=bootstrap_start, maximum=acquisition_start)
    return value


def replay_case(evidence, *, artifact, scope, context, target, authorization,
                receipt, inventory, pins, observed_at):
    """Derive the published download case from its protected guest observation."""
    r.exact(evidence, {'sha256', 'record'}, 'published guest acquisition proof')
    r.require(type(evidence['record']) is str, 'published guest acquisition bytes missing')
    raw = evidence['record'].encode()
    r.require(0 < len(raw) <= MAX_BYTES and r.digest(raw) == evidence['sha256'],
              'published guest acquisition bytes changed')
    native = r.decode(raw)
    receipts = native.get('receipts')
    r.require(type(receipts) is list and len(receipts) == len(NAMES), 'published guest receipt roster differs')
    sizes = {}
    for entry in receipts:
        name = entry.get('asset') if type(entry) is dict else None
        r.require(type(name) is str and name in NAMES and name not in sizes,
                  'published guest receipt roster differs')
        sizes[name] = observation.integer(entry.get('bytes'), minimum=1, maximum=536870912)
    # Signatures and provenance are pinned by the independently replayed
    # startup artifact owner. During collection, their exact sizes were also
    # compared with the held controller files by validate_native.
    assets = {}
    for name, subject in artifact['subjects'].items():
        assets[name] = dict(sha256=subject['sha256'], bytes=subject['size_bytes'])
        for suffix, field in (('.sigstore.json', 'signature_sha256'), ('.provenance.jsonl', 'provenance_sha256')):
            sidecar = name + suffix
            assets[sidecar] = dict(sha256=subject[field], bytes=sizes[sidecar])
    completed = observation.integer(native.get('completed_at'), minimum=artifact['completed_at'], maximum=observed_at)
    value = validate_native(raw, context=context, target=target, authorization=authorization,
        receipt=receipt, inventory=inventory, pins=pins, verified_assets=assets,
        expected_request=native.get('request'), observed_at=completed)
    r.require(artifact['completed_at'] <= value['started_at'], 'guest acquisition observation predates artifact verification')
    started = r.decode(value['owner_records']['intent']['record'].encode())['started_at']
    proof = dict(schema='elevenid.installer-installed-anonymous-download/v1', case='anonymous-download',
        scope=scope, selection=None, started_at=started, completed_at=completed, status='passed',
        checks=dict(public_release_downloaded_without_credentials=True, exact_download_receipts=True),
        native_evidence={'published-guest-acquisition': dict(record='published_acquisition',
            sha256=evidence['sha256'], owner_schema=SCHEMA)})
    payload = r.encode(proof)
    return dict(name='installed-anonymous-download.json', sha256=r.digest(payload), record=payload.decode())


def replay_staged_case(evidence, *, artifact, scope, context, target, authorization,
                       receipt, inventory, pins, observed_at):
    """Verify the staged transfer under the original protected dispatch scope."""
    r.exact(evidence, {'guest_user', 'transfer', 'invocation', 'native_response'}, 'staged acquisition evidence')
    r.require(context['phase'] == 'staged' and type(evidence['guest_user']) is str,
              'staged acquisition phase or guest differs')
    records = {}
    for name in ('transfer', 'invocation', 'native_response'):
        item = r.exact(evidence[name], {'sha256', 'record'}, 'staged acquisition owner bytes')
        r.require(type(item['record']) is str, 'staged acquisition owner record missing')
        raw = item['record'].encode()
        r.require(0 < len(raw) <= MAX_BYTES and r.digest(raw) == item['sha256'],
                  'staged acquisition owner record changed')
        records[name] = raw
    transfer = r.exact(r.decode(records['transfer']), {'schema', 'phase', 'target', 'context_sha256',
        'authorization_sha256', 'controller_consumption_sha256', 'inventory_sha256', 'invocation_sha256',
        'remote_command_sha256', 'native_response_sha256', 'subjects', 'invoked_at', 'returned_at',
        'installation_ready', 'acceptance'}, 'staged transfer observation')
    start = observation.integer(transfer['invoked_at'], minimum=artifact['completed_at'], maximum=observed_at)
    finish = observation.integer(transfer['returned_at'], minimum=start, maximum=observed_at)
    r.bind_controller_consumption(receipt, authorization, inventory, expected=context,
                                  expected_engine=target['engine_id'], now=finish)
    observation.authority(context=context, target=target, authorization=authorization, receipt=receipt,
                          inventory=inventory, pins=pins, now=finish)
    subjects = {}
    for name, subject in artifact['subjects'].items():
        subjects[name] = subject['sha256']
        subjects[name + '.sigstore.json'] = subject['signature_sha256']
        subjects[name + '.provenance.jsonl'] = subject['provenance_sha256']
    user = evidence['guest_user']
    home = '/home/' + user
    _, _, command = dispatch.remote_plan(home, user, context, target, staged_digests=subjects)
    r.require(transfer == dict(schema=dispatch.STAGED_TRANSFER_SCHEMA, phase='staged', target=target,
        context_sha256=r.candidate_context_sha256(context), authorization_sha256=r.digest(authorization),
        controller_consumption_sha256=r.digest(receipt), inventory_sha256=r.digest(inventory),
        invocation_sha256=r.digest(records['invocation']), remote_command_sha256=r.digest(command.encode()),
        native_response_sha256=r.digest(records['native_response']), subjects=subjects, invoked_at=start,
        returned_at=finish, installation_ready=False, acceptance=False)
        and transfer['installation_ready'] is transfer['acceptance'] is False,
        'staged transfer authority, command or verified bytes differ')
    invocation = r.decode(records['invocation'])
    r.require(invocation == dict(schema='elevenid.installer-candidate-invocation/v1',
        receipt_sha256=r.digest(receipt), installation_id=target['installation_id'], invoked_at=start,
        installation_ready=False) and type(invocation['invoked_at']) is int and invocation['installation_ready'] is False,
        'staged invocation intent differs')
    native = records['native_response']
    if r.decode(native).get('schema') == observation.NATIVE_SCHEMA:
        result = observation.native(native, context=context, target=target, authorization=authorization,
            receipt=receipt, inventory=inventory, pins=pins, observed_at=finish)
        r.require(result['started_at'] >= start, 'native startup observation predates the staged invocation')
    else:
        import installer_startup_continuation as continuation
        continuation.pending(native, context=context, target=target,
                             installation=home+'/marty-install-'+target['installation_id'], now=finish)
    proof = dict(schema='elevenid.installer-installed-staged-transfer/v1', case='staged-transfer',
        scope=scope, selection=None, started_at=start, completed_at=finish, status='passed',
        checks=dict(authenticated_staged_artifacts_transferred=True, exact_guest_digests_verified=True),
        native_evidence={'staged-guest-transfer': dict(record='staged_acquisition',
            sha256=r.digest(r.encode(evidence)), owner_schema=dispatch.STAGED_TRANSFER_SCHEMA)})
    payload = r.encode(proof)
    return dict(name='installed-staged-transfer.json', sha256=r.digest(payload), record=payload.decode())


def _retain(parent, name, raw):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        os.fsync(parent)
    finally:
        os.close(fd)


def _tampered_bytes(original):
    r.require(type(original) is bytes and 0 < len(original) <= r.ARTIFACT_MAX_BYTES[TAMPER_SUBJECT],
              'tamper probe artifact exceeds its bound')
    return bytes([original[0] ^ 1]) + original[1:]


def _tamper_identity(context, target, authorization, receipt, inventory, started_at, completed_at,
                     *, schema=TAMPER_SCHEMA):
    return dict(schema=schema, phase=context['phase'], target=target,
        context_sha256=r.candidate_context_sha256(context), authorization_sha256=r.digest(authorization),
        controller_consumption_sha256=r.digest(receipt), inventory_sha256=r.digest(inventory),
        started_at=started_at, completed_at=completed_at)


def replay_pre_dispatch_tamper(evidence, *, artifact, scope, context, target, authorization, receipt,
                               inventory, before_guest_observation):
    """Reproduce the digest refusal from the original signed inventory subject."""
    r.exact(evidence, {'schema', 'phase', 'target', 'context_sha256', 'authorization_sha256',
        'controller_consumption_sha256', 'inventory_sha256', 'started_at', 'completed_at',
        'subject', 'original', 'changed_sha256', 'digest_refused'}, 'tamper probe evidence')
    started_at = observation.integer(evidence['started_at'], minimum=artifact['completed_at'],
                                     maximum=before_guest_observation)
    completed_at = observation.integer(evidence.get('completed_at'), minimum=started_at,
                                       maximum=before_guest_observation)
    identity = _tamper_identity(context, target, authorization, receipt, inventory, started_at, completed_at)
    encoded = evidence.get('original')
    r.require(type(encoded) is str and 0 < len(encoded) <= TAMPER_ORIGINAL_B64_LIMIT, 'tamper probe original bytes missing')
    original = base64.b64decode(encoded, validate=True)
    r.require(base64.b64encode(original).decode('ascii') == encoded, 'tamper probe original encoding differs')
    altered = _tampered_bytes(original)
    expected = dict(**identity, subject=TAMPER_SUBJECT, original=encoded,
                    changed_sha256=r.digest(altered), digest_refused=True)
    r.require(evidence == expected and evidence['digest_refused'] is True, 'tamper probe evidence differs')
    record = r.decode(inventory)
    entry = next(item for item in record['artifacts'] if item['name'] == TAMPER_SUBJECT)
    r.require(len(original) == entry['size'] and artifact['subjects'][TAMPER_SUBJECT]['sha256'] == entry['sha256'],
              'tamper probe signed subject differs')
    r.check_inventory_artifact_digest(entry, r.digest(original))
    try:
        r.check_inventory_artifact_digest(entry, r.digest(altered))
    except r.ArtifactDigestMismatch:
        pass
    else:
        raise ValueError('tamper probe did not reproduce the digest refusal')
    case = 'tampered-artifact-rejected'
    proof = dict(schema=f'elevenid.installer-installed-{case}/v1', case=case, scope=scope, selection=None,
        started_at=started_at, completed_at=completed_at, status='passed',
        checks=dict(payload_mutation_applied=True, verification_refused_before_mutation=True),
        native_evidence={'pre-dispatch-artifact-verifier': dict(record='pre_dispatch_tamper',
            sha256=r.digest(r.encode(evidence)), owner_schema=TAMPER_SCHEMA)})
    payload = r.encode(proof)
    return dict(name=f'installed-{case}.json', sha256=r.digest(payload), record=payload.decode())


def _provenance_build(build, repository):
    tier, _ = r.classify_release_tag(build['release_tag'])
    return dict(workflow='.github/workflows/nightly-release.yml' if tier == 'nightly' else '.github/workflows/cd.yml',
                source_sha=build['source_sha'], run_id=build['build_run_id'], run_attempt=build['build_run_attempt'],
                producer_repository=repository)


def check_wrong_invocation(certificate, expected):
    """Require the production identity check to distinguish the same verified proof from another attempt."""
    output = json.dumps([dict(attestation={}, verificationResult=dict(signature=dict(certificate=certificate)))])
    r.require(provenance.verified_certificate(output, **expected) == certificate,
              'verified certificate fields differ from their protected projection')
    wrong_attempt = expected['run_attempt'] + 1
    try:
        provenance.verified_certificate(output, **dict(expected, run_attempt=wrong_attempt))
    except provenance.InstallerInvocationMismatch:
        return wrong_attempt
    raise ValueError('installer accepted an attestation for a different invocation')


def replay_pre_dispatch_provenance(evidence, *, artifact, scope, context, target, authorization, receipt,
                                   inventory, before_guest_observation):
    r.exact(evidence, {'schema', 'phase', 'target', 'context_sha256', 'authorization_sha256',
        'controller_consumption_sha256', 'inventory_sha256', 'started_at', 'completed_at',
        'subject', 'provenance_sha256', 'certificate', 'wrong_attempt', 'invocation_refused'},
        'wrong provenance evidence')
    started_at = observation.integer(evidence['started_at'], minimum=artifact['completed_at'],
                                     maximum=before_guest_observation)
    completed_at = observation.integer(evidence['completed_at'], minimum=started_at,
                                       maximum=before_guest_observation)
    identity = _tamper_identity(context, target, authorization, receipt, inventory, started_at, completed_at,
                               schema=PROVENANCE_SCHEMA)
    expected_build = _provenance_build(r.decode(inventory), r.decode(authorization)['repository'])
    certificate = evidence['certificate']
    wrong_attempt = check_wrong_invocation(certificate, expected_build)
    subject = artifact['subjects'][PROVENANCE_SUBJECT]
    expected = dict(**identity, subject=PROVENANCE_SUBJECT, provenance_sha256=subject['provenance_sha256'],
                    certificate=certificate, wrong_attempt=wrong_attempt, invocation_refused=True)
    r.require(evidence == expected and type(evidence['wrong_attempt']) is int
              and evidence['invocation_refused'] is True, 'wrong provenance evidence differs')
    case = 'wrong-provenance-rejected'
    proof = dict(schema=f'elevenid.installer-installed-{case}/v1', case=case, scope=scope, selection=None,
        started_at=started_at, completed_at=completed_at, status='passed',
        checks=dict(wrong_invocation_proof_applied=True, verification_refused_before_mutation=True),
        native_evidence={'pre-dispatch-provenance-verifier': dict(record='pre_dispatch_provenance',
            sha256=r.digest(r.encode(evidence)), owner_schema=PROVENANCE_SCHEMA)})
    raw = r.encode(proof)
    return dict(name=f'installed-{case}.json', sha256=r.digest(raw), record=raw.decode())


def _exercise_public_interruption(*, tag, subject, size, expected_digest, proof, signature,
                                  gh, cosign, verifier, expected_build, unchanged):
    """Close one real public response early and acquire fresh verified bytes on a new path."""
    repository = bootstrap.current_release_repository()
    url = f'https://github.com/{repository}/releases/download/{tag}/{subject}'
    r.require(size > INTERRUPTION_LENGTH, 'published interruption needs a partial operator below its exact size')
    with tempfile.TemporaryDirectory(prefix='installer-download-interruption-') as work:
        root = Path(work)
        partial, fresh = root / 'partial', root / 'fresh'
        for directory in (partial, fresh):
            directory.mkdir(mode=0o700)
        remaining = INTERRUPTION_LENGTH

        def interrupt(response, count):
            nonlocal remaining
            if remaining == 0:
                response.close()
                return b''
            data = response.read(min(count, remaining))
            remaining -= len(data)
            return data

        partial_fd = bootstrap.private_directory(partial)
        try:
            try:
                bootstrap._download(url, partial / subject, partial_fd, size, expected_size=size, read=interrupt)
            except bootstrap.IncompletePublicDownload:
                pass
            else:
                raise ValueError('truncated operator unexpectedly completed')
            digest, length = bootstrap.private_digest(partial / subject, size)
            r.require(length == INTERRUPTION_LENGTH and remaining == 0
                      and stat.S_IMODE((partial / subject).lstat().st_mode) == 0o600,
                      'interrupted operator did not remain private and non-executable')
            try:
                bootstrap.download(url, partial / subject, partial_fd, size)
            except FileExistsError:
                pass
            else:
                raise ValueError('partial operator path unexpectedly accepted another download')
        finally:
            os.close(partial_fd)
        unchanged()
        fresh_fd = bootstrap.private_directory(fresh)
        try:
            restored = fresh / subject
            bootstrap.download(url, restored, fresh_fd, size)
            r.require(bootstrap.private_digest(restored, size) == (expected_digest, size),
                      'fresh download differs from the signed operator')
            with restored.open('rb') as stream:
                r.require(r.digest(stream.read(INTERRUPTION_LENGTH)) == digest,
                          'received partial bytes differ from the exact signed prefix')
            provenance.verify_subject(restored, proof, gh=gh, cosign=cosign, signature_bundle=signature,
                runner=verifier, **expected_build)
        finally:
            os.close(fresh_fd)
    return dict(repository=repository, partial_sha256=digest)


def replay_public_interruption(evidence, *, artifact, scope, context, target, authorization, receipt,
                               inventory, before_guest_observation):
    base = {'schema', 'phase', 'target', 'context_sha256', 'authorization_sha256',
            'controller_consumption_sha256', 'inventory_sha256', 'started_at', 'completed_at'}
    r.exact(evidence, base | {'repository', 'partial_sha256', 'subject', 'interrupted_bytes', 'partial_mode',
            'recovered_bytes', 'recovered_sha256', 'fresh_path_verified'}, 'interrupted download evidence')
    r.require(context['phase'] == 'published', 'interrupted public download phase differs')
    start = observation.integer(evidence['started_at'], minimum=artifact['completed_at'], maximum=before_guest_observation)
    end = observation.integer(evidence['completed_at'], minimum=start, maximum=before_guest_observation)
    identity = _tamper_identity(context, target, authorization, receipt, inventory, start, end, schema=INTERRUPTION_SCHEMA)
    subject = artifact['subjects'][PROVENANCE_SUBJECT]
    partial_sha = evidence['partial_sha256']
    r.require(type(partial_sha) is str and re.fullmatch(r'[0-9a-f]{64}', partial_sha)
        and partial_sha != subject['sha256'] and evidence['repository'] in provenance.PRODUCER_REPOSITORIES
        and subject['size_bytes'] > INTERRUPTION_LENGTH
        and evidence == dict(**identity, repository=evidence['repository'], partial_sha256=partial_sha,
            subject=PROVENANCE_SUBJECT, interrupted_bytes=INTERRUPTION_LENGTH, partial_mode='0600',
            recovered_bytes=subject['size_bytes'], recovered_sha256=subject['sha256'], fresh_path_verified=True)
        and evidence['fresh_path_verified'] is True, 'interrupted download observation differs')
    case = 'interrupted-download-recovery'
    proof = dict(schema=f'elevenid.installer-installed-{case}/v1', case=case, scope=scope, selection=None,
        started_at=start, completed_at=end, status='passed',
        checks=dict(download_interrupted=True, partial_bytes_not_executed=True, exact_original_artifact_recovered=True),
        native_evidence={'pre-dispatch-public-downloader': dict(record='pre_dispatch_download_interruption',
            sha256=r.digest(r.encode(evidence)), owner_schema=INTERRUPTION_SCHEMA)})
    payload = r.encode(proof)
    return dict(name=f'installed-{case}.json', sha256=r.digest(payload), record=payload.decode())


def staged_interruption_options(inventory, repository):
    build = r.decode(inventory)
    return dict(producer_repository=repository,
                **{key:build[key] for key in ('source_sha', 'release_tag', 'build_run_id', 'build_run_attempt')})


def replay_staged_interruption(evidence, *, artifact, scope, context, target, authorization, receipt,
                               inventory, before_guest_observation):
    r.exact(evidence, {'schema', 'phase', 'target', 'context_sha256', 'authorization_sha256',
        'controller_consumption_sha256', 'inventory_sha256', 'started_at', 'completed_at',
        'artifact_id', 'archive_bytes', 'archive_sha256', 'partial_sha256', 'interrupted_bytes',
        'partial_mode', 'fresh_path_verified'}, 'staged archive interruption evidence')
    r.require(context['phase'] == 'staged', 'staged archive interruption phase differs')
    start = observation.integer(evidence['started_at'], minimum=artifact['completed_at'], maximum=before_guest_observation)
    end = observation.integer(evidence['completed_at'], minimum=start, maximum=before_guest_observation)
    identity = _tamper_identity(context, target, authorization, receipt, inventory, start, end,
                               schema=STAGED_INTERRUPTION_SCHEMA)
    transport.positive_id(evidence['artifact_id'])
    size = observation.integer(evidence['archive_bytes'], minimum=staged_assets.INTERRUPTED_ARCHIVE_BYTES+1,
                               maximum=staged_assets.ARCHIVE_MAX)
    for field in ('archive_sha256', 'partial_sha256'):
        r.sha(evidence[field],64)
    r.require(evidence['archive_sha256'] != evidence['partial_sha256'] and evidence == dict(**identity,
        artifact_id=evidence['artifact_id'], archive_bytes=size, archive_sha256=evidence['archive_sha256'],
        partial_sha256=evidence['partial_sha256'], interrupted_bytes=staged_assets.INTERRUPTED_ARCHIVE_BYTES,
        partial_mode='0600', fresh_path_verified=True)
        and evidence['fresh_path_verified'] is True, 'staged archive interruption evidence differs')
    case = 'interrupted-download-recovery'
    proof = dict(schema=f'elevenid.installer-installed-{case}/v1', case=case, scope=scope, selection=None,
        started_at=start, completed_at=end, status='passed',
        checks=dict(download_interrupted=True, partial_bytes_not_executed=True, exact_original_artifact_recovered=True),
        native_evidence={'pre-dispatch-staged-archive': dict(record='pre_dispatch_download_interruption',
            sha256=r.digest(r.encode(evidence)), owner_schema=STAGED_INTERRUPTION_SCHEMA)})
    payload = r.encode(proof)
    return dict(name=f'installed-{case}.json', sha256=r.digest(payload), record=payload.decode())


def collect_pre_dispatch_tamper(*, output, assets, files, context, target, authorization, receipt,
                                inventory, unchanged, client, clock=time.time, provenance_tools=None,
                                observe_download_interruption=False):
    """Exercise the dispatch digest gate against a private copy before invoking SSH."""
    r.require(not observe_download_interruption or
              (provenance_tools is not None and context['phase'] in ('staged', 'published')),
              'download interruption needs a stage-bound verified operator')
    build = r.decode(inventory)
    expected_run = dict(repository=r.decode(authorization)['repository'],
        **{key: context[key] for key in ('harness_source_sha', 'run_id', 'run_attempt')})
    parent = dispatch._directory(output)
    try:
        with startup.HarnessSources(context['harness_source_sha']) as sources, HeldFiles() as held:
            names = ('installer-inventory.json', *sorted(r.ARTIFACTS))
            for name in names:
                path = assets / name
                r.require(held.add(path, files[path][1]) == files[path], 'tamper probe source bytes differ')

            def active():
                run = client.request('GET', transport.REPO + '/actions/runs/' + str(context['run_id']))
                startup.validate_active_run(run, expected_run)
                observed_at = int(clock())
                r.bind_controller_consumption(receipt, authorization, inventory, expected=context,
                    expected_engine=target['engine_id'], now=observed_at)
                return observed_at

            def check():
                unchanged()
                sources.check()
                held.check()
                dispatch.registry_unchanged(parent, output)

            check()
            started_at = active()
            original = held.raw(assets / TAMPER_SUBJECT, r.ARTIFACT_MAX_BYTES[TAMPER_SUBJECT])
            altered = _tampered_bytes(original)
            with tempfile.TemporaryDirectory(prefix='installer-pre-dispatch-tamper-') as scratch:
                isolated = Path(scratch)
                for name in names:
                    if name == TAMPER_SUBJECT:
                        write_exclusive(isolated / name, altered)
                    else:
                        shutil.copyfile(assets / name, isolated / name)
                        (isolated / name).chmod(0o600)
                        r.require(dispatch.private_file(isolated / name, files[assets / name][1])
                                  == files[assets / name], 'tamper probe control bytes differ')
                check()
                try:
                    r.verify_inventory_assets(isolated, producer_repository=expected_run['repository'],
                        **{key:build[key] for key in ('source_sha', 'release_tag', 'build_run_id', 'build_run_attempt')})
                except r.ArtifactDigestMismatch as error:
                    r.require(error.artifact == TAMPER_SUBJECT, 'tamper probe refused the wrong artifact')
                else:
                    raise ValueError('installer unexpectedly accepted the changed release artifact')
            completed_at = active()
            check()
            value = dict(**_tamper_identity(context, target, authorization, receipt, inventory, started_at, completed_at),
                subject=TAMPER_SUBJECT, original=base64.b64encode(original).decode('ascii'),
                changed_sha256=r.digest(altered), digest_refused=True)
            raw = r.encode(value)
            r.require(len(raw) <= TAMPER_RECORD_LIMIT, 'tamper probe evidence exceeds its bound')
            _retain(parent, TAMPER_NAME, raw)
            if provenance_tools is not None:
                gh, cosign, verifier = provenance_tools
                subject = assets / PROVENANCE_SUBJECT
                proof = Path(str(subject) + '.provenance.jsonl')
                signature = Path(str(subject) + '.sigstore.json')
                for path in (proof, signature, gh, cosign):
                    r.require(held.add(path, files[path][1], executable=path in (gh, cosign)) == files[path],
                              'provenance probe source bytes differ')
                check()
                started_at = active()
                expected_build = _provenance_build(build, expected_run['repository'])
                certificate = provenance.verify_subject(subject, proof, gh=gh, cosign=cosign,
                    signature_bundle=signature, runner=verifier, **expected_build)
                wrong_attempt = check_wrong_invocation(certificate, expected_build)
                completed_at = active()
                check()
                evidence = dict(**_tamper_identity(context, target, authorization, receipt, inventory,
                    started_at, completed_at, schema=PROVENANCE_SCHEMA), subject=PROVENANCE_SUBJECT,
                    provenance_sha256=files[proof][0], certificate=certificate,
                    wrong_attempt=wrong_attempt, invocation_refused=True)
                _retain(parent, PROVENANCE_NAME, r.encode(evidence))
                if observe_download_interruption:
                    started_at = active()
                    source_digest, source_size = files[subject]
                    if context['phase'] == 'published':
                        result = _exercise_public_interruption(tag=build['release_tag'], subject=PROVENANCE_SUBJECT,
                            size=source_size, expected_digest=source_digest, proof=proof, signature=signature,
                            gh=gh, cosign=cosign, verifier=verifier, expected_build=expected_build, unchanged=check)
                        result.update(subject=PROVENANCE_SUBJECT, recovered_bytes=source_size,
                                      recovered_sha256=source_digest)
                        schema, cut = INTERRUPTION_SCHEMA, INTERRUPTION_LENGTH
                    else:
                        result = staged_assets.exercise_interruption(client=client, gh=gh,
                            expected={name: files[assets / name] for name in NAMES},
                            **staged_interruption_options(inventory, expected_run['repository']))
                        schema, cut = STAGED_INTERRUPTION_SCHEMA, staged_assets.INTERRUPTED_ARCHIVE_BYTES
                    completed_at = active()
                    check()
                    record = dict(**_tamper_identity(context, target, authorization, receipt, inventory,
                        started_at, completed_at, schema=schema), **result,
                        interrupted_bytes=cut, partial_mode='0600', fresh_path_verified=True)
                    _retain(parent, INTERRUPTION_NAME, r.encode(record))
            check()
            active()
            return value
    finally:
        os.close(parent)


def collect_staged(*, output, ledger, dispatched, user, artifact, scope, context, target,
                   authorization, receipt, inventory, pins, unchanged, client, clock=time.time):
    """Collect the original controller records without another guest action."""
    r.exact(dispatched, {'schema', 'installation_id', 'command_returned_zero', 'installation_ready',
        'acceptance_report', 'completion', 'native_startup_observation_name',
        'native_startup_observation_sha256'}, 'staged acquisition dispatch result')
    completion = dispatched['completion']
    suffixes = {'startup_observed': '.startup-observation.json', 'acme_pending': '.startup-pending.json'}
    r.require(type(completion) is str and completion in suffixes, 'staged acquisition response incomplete')
    native_name = context['nonce'] + suffixes[completion]
    r.require(context['phase'] == 'staged' and dispatched['schema'] == 'elevenid.installer-candidate-dispatch-result/v2'
        and dispatched['installation_id'] == target['installation_id'] and dispatched['command_returned_zero'] is True
        and dispatched['native_startup_observation_name'] == native_name
        and dispatched['installation_ready'] is dispatched['acceptance_report'] is False,
        'staged acquisition original return differs')
    expected_run = dict(repository=r.decode(authorization)['repository'],
        **{key: context[key] for key in ('harness_source_sha', 'run_id', 'run_attempt')})
    paths = dict(transfer=Path(str(ledger)+'.staged-transfer.json'),
                 invocation=Path(str(ledger)+'.invoke.json'),
                 native_response=ledger.parent/native_name)
    parent = dispatch._directory(output)
    try:
        with startup.HarnessSources(context['harness_source_sha']) as sources, ExitStack() as stack:
            result = stack.enter_context(HeldInput(Path(str(ledger)+'.dispatch-result.json'), MAX_BYTES))
            records = {name: stack.enter_context(HeldInput(path, MAX_BYTES)) for name, path in paths.items()}

            def check():
                unchanged()
                sources.check()
                dispatch.registry_unchanged(parent, output)
                r.require(r.decode(result.check()) == dispatched, 'staged acquisition dispatch record changed')
                for record in records.values():
                    record.check()

            def active():
                run = client.request('GET', transport.REPO + '/actions/runs/' + str(context['run_id']))
                startup.validate_active_run(run, expected_run)
                now = int(clock())
                r.bind_controller_consumption(receipt, authorization, inventory, expected=context,
                                              expected_engine=target['engine_id'], now=now)
                return now

            check()
            observed_at = active()
            evidence = dict(guest_user=user, **{
                name: dict(sha256=r.digest(record.raw), record=record.raw.decode())
                for name, record in records.items()})
            r.require(evidence['native_response']['sha256'] == dispatched['native_startup_observation_sha256'],
                      'staged acquisition native response changed')
            replay_staged_case(evidence, artifact=artifact, scope=scope, context=context, target=target,
                authorization=authorization, receipt=receipt, inventory=inventory, pins=pins, observed_at=observed_at)
            check()
            raw = r.encode(evidence)
            r.require(len(raw) <= startup.MAX_BYTES, 'staged acquisition records exceed bound')
            _retain(parent, STAGED_NAME, raw)
            with HeldFiles() as retained:
                path = output / STAGED_NAME
                r.require(retained.add(path, startup.MAX_BYTES) == (r.digest(raw), len(raw)),
                          'staged acquisition retained bytes changed')
                active()
                check()
                retained.check()
            return evidence
    finally:
        os.close(parent)


def collect(*, output, assets, files, context, target, authorization, receipt, inventory, pins,
            ssh, key, known_hosts, port, host, user, home, bootstrap_source,
            unchanged, guarded_execute, client, clock=time.time):
    """A fixed native invocation under original live scope; no JSON-proof CLI."""
    args = dict(context=context, target=target, authorization=authorization, receipt=receipt, inventory=inventory, pins=pins)
    auth, _ = authority(**args, now=int(clock()))
    base, _, _ = dispatch.remote_plan(home, user, context, target, authorization=authorization, bootstrap_source=bootstrap_source)
    expected_run = {key: context[key] for key in ('harness_source_sha', 'run_id', 'run_attempt')}
    expected_run['repository'] = auth['repository']
    def active():
        run = client.request('GET', transport.REPO + '/actions/runs/' + str(context['run_id']))
        startup.validate_active_run(run, expected_run)
        authority(**args, now=int(clock()))
    verified_assets = {}
    for name in NAMES:
        value = files.get(assets / name)
        r.require(type(value) is tuple and len(value) == 2, 'verified controller asset missing')
        verified_assets[name] = dict(sha256=value[0], bytes=value[1])
    output = Path(output)
    parent = dispatch._directory(output)
    try:
        r.require(not os.path.lexists(output / NAME), 'guest acquisition observation already retained')
        with startup.HarnessSources(context['harness_source_sha']) as sources, ExitStack() as held:
            inputs = HeldFiles(); held.callback(inputs.close)
            for path, expected in files.items():
                r.require(inputs.add(path, expected[1], executable=path.name in dispatch.TOOLS) == expected,
                          'authenticated controller input changed')
            for path in (key, known_hosts):
                inputs.add(path, 65536)
            def check():
                unchanged(); sources.check(); inputs.check(); dispatch.registry_unchanged(parent, output)
            request = dict(observation_id=str(uuid.uuid4()), challenge=secrets.token_hex(32))
            flags = ['--observe-acquisition', '--base', base, '--grants', base + '/grants',
                '--tools', base + '/tools', '--inputs', base + '/inputs',
                '--install-dir', home + '/marty-install-' + target['installation_id'],
                '--source-sha', context['source_sha'], '--release-tag', context['release_tag'],
                '--operator-sha256', context['operator_sha256'], '--nonce', context['nonce'],
                '--harness-source-sha', context['harness_source_sha'], '--engine-id', target['engine_id'],
                '--guest-id', target['guest_id'], '--disk-id', target['disk_id'],
                '--installation-id', target['installation_id'], '--run-id', str(context['run_id']),
                '--run-attempt', str(context['run_attempt']), '--build-run-id', str(auth['build_run_id']),
                '--build-run-attempt', str(auth['build_run_attempt']),
                '--observation-id', request['observation_id'], '--challenge', request['challenge']]
            # Use the exact signed bootstrap's held executable, without the
            # normal dispatch prefix (which changes permissions and installs).
            invocation = ('set -eu; PATH=/usr/bin:/bin; export PATH; test "$(id -u)" -ne 0; '
                + 'test "$(id -un)" = ' + shlex.quote(user) + '; test "$HOME" = ' + shlex.quote(home)
                + '; test "$(getent passwd "$(id -u)" | cut -d: -f6)" = ' + shlex.quote(home)
                + '; exec env -i HOME=' + shlex.quote(home) + ' PATH=/usr/bin:/bin '
                + shlex.join(['/usr/bin/setpriv', '--no-new-privs', '--', '/usr/bin/python3', '-I', '-c',
                              bootstrap_source, *flags]))
            check(); active()
            with tempfile.TemporaryDirectory(prefix='marty-acquisition-observer-') as private:
                raw = guarded_execute([str(ssh), *dispatch.ssh_options(key, known_hosts, port), '-T', user + '@' + host, invocation],
                    env=dict(HOME=private, PATH='/usr/bin:/bin', LANG='C', LC_ALL='C'), timeout=150, limit=MAX_BYTES)
            check(); active()
            value = validate_native(raw, **args, verified_assets=verified_assets, expected_request=request, observed_at=int(clock()))
            _retain(parent, NAME, raw)
            with HeldInput(output / NAME, MAX_BYTES) as record:
                r.require(record.check() == raw, 'guest acquisition retained bytes changed')
                check(); active(); record.check()
            return value
    finally:
        os.close(parent)
