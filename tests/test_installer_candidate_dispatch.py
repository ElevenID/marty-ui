"""Controller orchestration with mocked crypto/SSH, never guest execution proof."""
import os
import json
from pathlib import Path
import subprocess
import sys

import pytest

pytest.importorskip('fcntl', reason='Linux controller locking')

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import installer_candidate_dispatch as d
import installer_release as r
from installer_candidate_controller import ControllerLease

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='Linux controller filesystem contract')


@pytest.fixture
def staged(tmp_path, monkeypatch, request):
    repository = getattr(request, "param", r.REPOSITORY)
    tmp_path.chmod(0o700)
    for name in ('assets', 'grants', 'tools', 'ledger', 'context'):
        (tmp_path / name).mkdir(mode=0o700)
    def put(path, raw, mode=0o600):
        path.write_bytes(raw)
        path.chmod(mode)
    assets = tmp_path / 'assets'
    for name in r.ARTIFACTS:
        put(assets / name, b'synthetic ' + name.encode())
    put(assets / 'prepared-selfhost-images.json', r.encode(dict(
        schema='marty.selfhost-image-lock/v1', release='marty-ui@1.2.3',
        services={'gateway': 'ghcr.io/elevenid/services@sha256:' + 'a' * 64},
        openbao_didcomm_image='ghcr.io/elevenid/plugin@sha256:' + 'b' * 64)))
    inventory = r.encode(r.inventory(assets, expected_services={'gateway'}, source_sha='a' * 40,
                                    release_tag='v1.2.3', build_run_id=42, build_run_attempt=2, producer_repository=repository))
    put(assets / 'installer-inventory.json', inventory)
    run = dict(repository=dict(full_name=repository, id=1140864197), path=r.acceptance.WORKFLOW,
               head_sha='c' * 40, head_branch='main', event='workflow_dispatch', status='in_progress',
               conclusion=None, id=99, run_attempt=3)
    authorization = r.candidate_authorization(inventory, source_sha='a' * 40, release_tag='v1.2.3',
        build_run_id=42, build_run_attempt=2, acceptance_run=run, phase='staged', now=100000,
        producer_repository=repository)
    auth = r.encode(authorization)
    context = {key: authorization[key] for key in r.CONTEXT_FIELDS}
    target = dict(guest_id='11111111-1111-4111-8111-111111111111', disk_id='d' * 64,
                  engine_id='engine-12345', installation_id='22222222-2222-4222-8222-222222222222')
    receipt = r.encode(r.controller_consumption(auth, inventory, expected=context, **target,
                                              consumed_at=100001, now=100001))
    grants = tmp_path / 'grants'
    put(grants / 'candidate-authorization.json', auth)
    put(grants / 'controller-consumption.json', receipt)
    for directory, names in [(assets, d.SUBJECTS),
                             (grants, ['candidate-authorization.json', 'controller-consumption.json'])]:
        for name in names:
            for suffix in d.SUFFIXES[1:]:
                put(directory / (name + suffix), b'synthetic proof')
    tools = {}
    for name in ('gh', 'cosign'):
        raw = ('synthetic-' + name).encode()
        path = tmp_path / 'tools' / name
        put(path, raw, 0o700)
        tools[name] = (r.digest(raw), len(raw))
    monkeypatch.setattr(d, 'TOOLS', tools)
    proofs = []
    monkeypatch.setattr(d.provenance, 'verify_subject', lambda *a, **k: proofs.append((a, k)))
    monkeypatch.setattr(d, 'executable', lambda path: None)
    ledger = tmp_path / 'ledger' / (context['nonce'] + '.json')
    put(ledger, receipt)
    for name, raw in [('context.json', r.encode(context)), ('target.json', r.encode(target)),
                      ('key', b'private test key'), ('known_hosts', b'host test-key')]:
        put(tmp_path / 'context' / name, raw)
    calls = []
    def runner(argv, **kwargs):
        calls.append((argv, kwargs))
        return b''
    options = dict(assets=assets, grants=grants, context_file=tmp_path / 'context/context.json',
        target_file=tmp_path / 'context/target.json', ledger=ledger,
        gh=tmp_path / 'tools/gh', cosign=tmp_path / 'tools/cosign',
        ssh=Path('/usr/bin/ssh'), scp=Path('/usr/bin/scp'), key=tmp_path / 'context/key',
        known_hosts=tmp_path / 'context/known_hosts', host='127.0.0.1', port=2222,
        user='installer', home='/home/installer', clock=lambda: 100002, run=runner)
    return options, calls, proofs


@pytest.mark.parametrize("staged", ["ElevenID/marty-ui", "ElevenID/application"], indirect=True)
def test_full_dispatch_verifies_seven_and_transfers_only_exact_inputs(staged):
    options, calls, proofs = staged
    result = d.dispatch(**options)
    repository = r.decode((options['grants'] / 'candidate-authorization.json').read_bytes())['repository']
    assert len(proofs) == 7
    assert all(k['producer_repository'] == repository for _, k in proofs)
    assert [k['workflow'] for _, k in proofs[:2]] == [r.acceptance.WORKFLOW] * 2
    assert all(k['run_id'] == 42 and k['run_attempt'] == 2 for _, k in proofs[2:])
    assert len(calls) == 6  # setup, exact15, grant6, two tools, native invocation
    assert len(calls[1][0][calls[1][0].index(str(options['assets'] / d.SUBJECTS[0])):-1]) == 15
    for argv, kwargs in calls:
        assert kwargs['env'].keys() == {'HOME', 'PATH', 'LANG', 'LC_ALL'}
        assert 'StrictHostKeyChecking=yes' in argv and 'IdentityAgent=none' in argv
        assert 'ProxyCommand=none' in argv and 'ControlPath=none' in argv
    assert str(options['key']) not in calls[1][0][calls[1][0].index(str(options['assets'] / d.SUBJECTS[0])):]
    invoke = calls[-1][0][-1]
    assert 'install-candidate' in invoke and '--docker-engine-id engine-12345' in invoke
    assert 'exec env -i HOME=/home/installer' in invoke
    context = r.decode(options['context_file'].read_bytes())
    assert context['operator_sha256'] in invoke
    assert invoke.count('/usr/bin/sha256sum --check --status --strict') == 4
    for name in d.SUBJECTS:
        for suffix in d.SUFFIXES:
            asset = name + suffix
            digest = r.digest((options['assets'] / asset).read_bytes())
            assert f'{digest}  /home/installer/.marty-installer-dispatch-' in invoke
            assert f'/inputs/{asset}\n' in invoke
    assert invoke.index('/usr/bin/sha256sum') < invoke.index('exec env -i')
    assert result['installation_ready'] is False and result['acceptance_report'] is False
    assert Path(str(options['ledger']) + '.dispatch.json').is_file()
    invocation = Path(str(options['ledger']) + '.invoke.json').read_bytes()
    observation = r.decode(Path(str(options['ledger']) + '.staged-transfer.json').read_bytes())
    assert observation['schema'] == d.STAGED_TRANSFER_SCHEMA and observation['phase'] == 'staged'
    assert observation['target'] == r.decode(options['target_file'].read_bytes())
    assert observation['context_sha256'] == r.candidate_context_sha256(context)
    assert observation['controller_consumption_sha256'] == r.digest(options['ledger'].read_bytes())
    assert observation['invocation_sha256'] == r.digest(invocation)
    assert observation['remote_command_sha256'] == r.digest(invoke.encode())
    assert observation['native_response_sha256'] == r.digest(b'')
    assert observation['invoked_at'] == observation['returned_at'] == 100002
    assert observation['acceptance'] is observation['installation_ready'] is False
    assert observation['subjects'] == {
        name + suffix: r.digest((options['assets'] / (name + suffix)).read_bytes())
        for name in d.SUBJECTS for suffix in d.SUFFIXES}
    with pytest.raises(FileExistsError):
        d.dispatch(**options)
    assert len(calls) == 6


def test_staged_guest_readback_rejects_transferred_sidecar_replacement(staged):
    options, calls, _ = staged
    d.dispatch(**options)
    invoke = calls[-1][0][-1]
    start = invoke.index("printf '%s' ")
    end = invoke.index('; ', start)
    context = r.decode(options['context_file'].read_bytes())
    target = r.decode(options['target_file'].read_bytes())
    base, _, _ = d.remote_plan(options['home'], options['user'], context, target)
    readback = invoke[start:end].replace(base + '/inputs/', str(options['assets']) + '/')
    assert subprocess.run(['/bin/sh', '-c', readback], check=False).returncode == 0
    sidecar = options['assets'] / 'install.sh.provenance.jsonl'
    sidecar.write_bytes(sidecar.read_bytes() + b'changed')
    assert subprocess.run(['/bin/sh', '-c', readback], check=False).returncode != 0


@pytest.mark.parametrize('refused',[False,True])
def test_pre_invoke_probe_runs_after_transfer_before_native_intent(staged, refused):
    options, calls, _ = staged
    invocation = Path(str(options['ledger']) + '.invoke.json')

    def pre_invoke(probe):
        assert len(calls) == 5
        assert not invocation.exists()
        probe('fixed read-only host probe')
        assert calls[-1][0][-1] == 'fixed read-only host probe'
        assert calls[-1][1]['timeout'] == 120
        assert 'StrictHostKeyChecking=yes' in calls[-1][0]
        if refused:
            raise ValueError('qualification disk unavailable')

    if refused:
        with pytest.raises(ValueError, match='qualification disk unavailable'):
            d.dispatch(**options, pre_invoke=pre_invoke)
        assert len(calls) == 6 and not invocation.exists()
        assert not Path(str(options['ledger']) + '.dispatch-result.json').exists()
    else:
        result = d.dispatch(**options, pre_invoke=pre_invoke)
        assert len(calls) == 7 and invocation.exists()
        assert result['command_returned_zero'] is True


@pytest.mark.parametrize("staged", ["ElevenID/application"], indirect=True)
def test_dispatch_refuses_a_receipt_from_the_other_application_identity(staged):
    options, calls, _ = staged
    path = options["grants"] / "controller-consumption.json"
    receipt = r.decode(path.read_bytes())
    receipt["repository"] = r.REPOSITORY
    path.write_bytes(r.encode(receipt))
    with pytest.raises(ValueError, match="controller candidate differs"):
        d.dispatch(**options)
    assert not calls


@pytest.mark.parametrize('case_index', [0, 1, 2])
def test_versioned_dispatch_transfers_only_bound_fixed_hosting_and_staging_files(staged, case_index):
    options, calls, proofs = staged
    cases = json.loads((Path(__file__).resolve().parents[1] / 'rust/crates/deployment-catalog/tests/fixtures/installer-candidate-hosting-v2.json').read_text())
    case = cases[case_index]
    path = options['grants'] / 'candidate-authorization.json'
    auth = r.decode(path.read_bytes())
    raw = case['hosting_input'].encode()
    roots = None if case['staging_roots'] is None else case['staging_roots'].encode()
    auth.update(schema=r.CANDIDATE_SCHEMA_V2, hosting=r.candidate_hosting.from_bytes(raw, staging_roots=roots))
    auth_bytes = r.encode(auth); context = r.candidate_context(auth)
    path.write_bytes(auth_bytes)
    target = r.decode(options['target_file'].read_bytes())
    receipt = r.encode(r.controller_consumption(auth_bytes,
        (options['assets'] / 'installer-inventory.json').read_bytes(), expected=context,
        **target, consumed_at=100001, now=100001))
    (options['grants'] / 'controller-consumption.json').write_bytes(receipt)
    options['ledger'].write_bytes(receipt); options['context_file'].write_bytes(r.encode(context))
    for name, value in [(r.candidate_hosting.NAME,raw),(r.candidate_hosting.ROOTS_NAME,roots)]:
        if value is not None:
            file=options['grants']/name;file.write_bytes(value);file.chmod(0o600)
    public_startup = auth['hosting']['certificate_source']=='acme' and auth['hosting']['acme_environment']=='production'
    if public_startup:
        # The fixture's empty exit-zero stdout is insufficient for the new
        # typed signed startup completion. Transfer remains independently tested.
        with pytest.raises(ValueError):d.dispatch(**options)
        result=None
    else:result = d.dispatch(**options)
    grant_transfer = calls[2][0]
    assert str(options['grants']/r.candidate_hosting.NAME) in grant_transfer
    assert (str(options['grants']/r.candidate_hosting.ROOTS_NAME) in grant_transfer) is (roots is not None)
    assert '--hosting-file' not in calls[-1][0][-1]  # No arbitrary guest override.
    assert '/usr/bin/setpriv --no-new-privs --' in calls[-1][0][-1]
    assert len(proofs) == 7
    if result is not None:assert result['installation_ready'] is False
    else:assert not Path(str(options['ledger'])+'.dispatch-result.json').exists()


def test_dispatch_can_borrow_held_controller_lease(staged):
    options, calls, _ = staged
    with ControllerLease(options['ledger'].parent) as lease:
        result = d.dispatch(**options, lease=lease)
        assert result['command_returned_zero'] is True
        with pytest.raises(BlockingIOError):
            with ControllerLease(options['ledger'].parent):
                pass
    assert len(calls) == 6


def test_held_admission_gate_runs_after_verification_before_every_remote(staged):
    options, calls, proofs = staged
    stages = []
    approved = dict(key_sha256=r.digest(options['key'].read_bytes()),
                    known_hosts_sha256=r.digest(options['known_hosts'].read_bytes()))
    def gate(stage):
        assert len(proofs) == 7
        stages.append(stage)
        assert len(calls) == len(stages) - 1
    with ControllerLease(options['ledger'].parent) as lease:
        d.dispatch(**options, lease=lease, approved_ssh=approved,
                   admission_gate=gate)
    assert stages == ['setup', 'transfer', 'transfer', 'transfer', 'transfer',
                      'invoke']
    assert len(calls) == 6


def test_gate_refuses_stale_admission_after_transfers_before_native_invoke(staged):
    options, calls, _ = staged
    approved = dict(key_sha256=r.digest(options['key'].read_bytes()),
                    known_hosts_sha256=r.digest(options['known_hosts'].read_bytes()))
    def gate(stage):
        if stage == 'invoke':
            raise ValueError('VM admission expired after transfers')
    with ControllerLease(options['ledger'].parent) as lease:
        with pytest.raises(ValueError, match='VM admission expired'):
            d.dispatch(**options, lease=lease, approved_ssh=approved,
                       admission_gate=gate)
        assert lease.parent is not None
    assert len(calls) == 5
    assert Path(str(options['ledger']) + '.dispatch.json').is_file()
    assert Path(str(options['ledger']) + '.invoke.json').is_file()


def test_approved_ssh_replacement_after_gate_refuses_before_remote(staged):
    options, calls, _ = staged
    approved = dict(key_sha256=r.digest(options['key'].read_bytes()),
                    known_hosts_sha256=r.digest(options['known_hosts'].read_bytes()))
    def gate(stage):
        assert stage == 'setup'
        options['known_hosts'].write_bytes(b'substituted host key')
    with ControllerLease(options['ledger'].parent) as lease:
        with pytest.raises(ValueError, match='SSH custody changed'):
            d.dispatch(**options, lease=lease, approved_ssh=approved,
                       admission_gate=gate)
    assert calls == []
    assert Path(str(options['ledger']) + '.dispatch.json').is_file()


def test_dispatch_rejects_closed_or_other_registry_lease(staged):
    options, calls, _ = staged
    with ControllerLease(options['ledger'].parent) as lease:
        pass
    with pytest.raises(ValueError, match='not held'):
        d.dispatch(**options, lease=lease)
    other = options['ledger'].parent.parent / 'other-registry'
    other.mkdir(mode=0o700)
    with ControllerLease(other) as lease:
        with pytest.raises(ValueError, match='not held'):
            d.dispatch(**options, lease=lease)
    assert calls == []


def test_failed_borrowed_dispatch_retains_intent_and_caller_lock(staged):
    options, calls, _ = staged
    def refuse(argv, **kwargs):
        calls.append((argv, kwargs))
        raise ValueError('synthetic SSH failure')
    options['run'] = refuse
    with ControllerLease(options['ledger'].parent) as lease:
        with pytest.raises(ValueError, match='synthetic SSH failure'):
            d.dispatch(**options, lease=lease)
        assert Path(str(options['ledger']) + '.dispatch.json').is_file()
        with pytest.raises(BlockingIOError):
            with ControllerLease(options['ledger'].parent):
                pass
    assert len(calls) == 1


def test_borrowed_dispatch_refuses_replaced_registry_before_remote(staged):
    options, calls, _ = staged
    registry = options['ledger'].parent
    displaced = registry.parent / 'displaced-registry'
    with ControllerLease(registry) as lease:
        registry.rename(displaced)
        registry.mkdir(mode=0o700)
        with pytest.raises(ValueError, match='registry replaced'):
            d.dispatch(**options, lease=lease)
    assert calls == []
    assert not Path(str(options['ledger']) + '.dispatch.json').exists()


def published(staged):
    options, calls, proofs = staged
    inventory = (options['assets'] / 'installer-inventory.json').read_bytes()
    run = dict(repository=dict(full_name=r.REPOSITORY), path=r.acceptance.WORKFLOW,
               head_sha='c' * 40, head_branch='main', event='workflow_dispatch',
               status='in_progress', conclusion=None, id=99, run_attempt=3)
    auth = r.encode(r.candidate_authorization(inventory, source_sha='a' * 40,
        release_tag='v1.2.3', build_run_id=42, build_run_attempt=2,
        acceptance_run=run, phase='published', now=100000))
    context = {key: r.decode(auth)[key] for key in r.CONTEXT_FIELDS}
    target = r.decode(options['target_file'].read_bytes())
    receipt = r.encode(r.controller_consumption(auth, inventory, expected=context,
        **target, consumed_at=100001, now=100001))
    (options['grants'] / 'candidate-authorization.json').write_bytes(auth)
    (options['grants'] / 'controller-consumption.json').write_bytes(receipt)
    options['context_file'].write_bytes(r.encode(context))
    options['ledger'] = options['ledger'].with_name(context['nonce'] + '.json')
    options['ledger'].write_bytes(receipt)
    options['ledger'].chmod(0o600)
    return options, calls, proofs


def test_published_dispatch_transfers_no_release_payload_and_invokes_fixed_bootstrap(staged, monkeypatch):
    options, calls, proofs = published(staged)
    monkeypatch.setattr(d, 'verified_bootstrap', lambda source: "raise SystemExit('synthetic bootstrap')")
    result = d.dispatch(**options)
    assert len(calls) == 5  # setup, grant6, two pinned tools, guest bootstrap
    assert len(proofs) == 7
    assert all(str(options['assets']) not in str(argv) for argv, _ in calls)
    assert all('/inputs/' not in str(argv) for argv, _ in calls[1:4])
    invoke = calls[-1][0][-1]
    assert '/usr/bin/python3 -I -c' in invoke
    assert '--phase published' not in invoke  # phase is fixed inside the bootstrap code
    assert '--build-run-id 42' in invoke and '--build-run-attempt 2' in invoke
    assert '/marty-deploy install-candidate' not in invoke  # bootstrap authenticates first
    assert result['installation_ready'] is False and result['acceptance_report'] is False
    assert not Path(str(options['ledger']) + '.staged-transfer.json').exists()


def test_published_dispatch_refuses_unverified_bootstrap_before_remote_mutation(staged, monkeypatch):
    options, calls, _ = published(staged)
    monkeypatch.setattr(d, 'verified_bootstrap', lambda source: (_ for _ in ()).throw(ValueError('different source')))
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert calls == []
    assert not Path(str(options['ledger']) + '.dispatch.json').exists()


def test_authenticated_bootstrap_ignores_local_git_replace_refs(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    scripts = tmp_path / 'scripts'
    scripts.mkdir(mode=0o700)
    source = scripts / 'installer_candidate_public_bootstrap.py'
    source.write_bytes(b'print("authenticated")\n')
    def git(*args):
        result = subprocess.run(['/usr/bin/git', '-C', str(tmp_path), *args],
                                capture_output=True, text=True, check=True)
        return result.stdout.strip()
    git('init', '-q')
    git('config', 'user.name', 'Installer Test')
    git('config', 'user.email', 'installer-test@example.invalid')
    git('add', 'scripts/installer_candidate_public_bootstrap.py')
    git('commit', '-qm', 'authenticated source')
    authenticated = git('rev-parse', 'HEAD')
    monkeypatch.setattr(d, '__file__', str(scripts / 'installer_candidate_dispatch.py'))
    assert d.verified_bootstrap(authenticated) == 'print("authenticated")\n'
    source.write_bytes(b'x' * 65537)
    with pytest.raises(ValueError):
        d.verified_bootstrap(authenticated)
    source.write_bytes(b'print("substituted")\n')
    git('add', 'scripts/installer_candidate_public_bootstrap.py')
    git('commit', '-qm', 'substituted source')
    replacement = git('rev-parse', 'HEAD')
    git('replace', authenticated, replacement)
    with pytest.raises(ValueError):
        d.verified_bootstrap(authenticated)


@pytest.mark.parametrize('change', ['ledger', 'guest', 'engine', 'asset', 'proof', 'extra', 'tool'])
def test_refuses_before_any_ssh(staged, change):
    options, calls, _ = staged
    if change == 'ledger':
        options['ledger'].write_bytes(b'{}')
    elif change in ('guest', 'engine'):
        target = r.decode(options['target_file'].read_bytes())
        target['guest_id' if change == 'guest' else 'engine_id'] = (
            '33333333-3333-4333-8333-333333333333' if change == 'guest' else 'wrong-engine')
        options['target_file'].write_bytes(r.encode(target))
    elif change == 'asset':
        (options['assets'] / 'install.sh').write_bytes(b'tampered')
    elif change == 'proof':
        (options['grants'] / 'candidate-authorization.json.sigstore.json').unlink()
    elif change == 'extra':
        (options['assets'] / 'extra').write_bytes(b'unknown')
    else:
        options['gh'].write_bytes(b'tampered')
    with pytest.raises((ValueError, OSError)):
        d.dispatch(**options)
    assert not calls and not Path(str(options['ledger']) + '.dispatch.json').exists()


def test_uncertain_native_failure_retains_intent_and_forbids_retry(staged):
    options, calls, _ = staged
    original = options['run']
    def failed(argv, **kwargs):
        result = original(argv, **kwargs)
        if 'install-candidate' in argv[-1]:
            raise ValueError('synthetic SSH timeout')
        return result
    options['run'] = failed
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert Path(str(options['ledger']) + '.invoke.json').is_file()
    assert not Path(str(options['ledger']) + '.dispatch-result.json').exists()
    assert not Path(str(options['ledger']) + '.staged-transfer.json').exists()
    with pytest.raises(FileExistsError):
        d.dispatch(**options)
    assert len(calls) == 6


def test_expiry_after_transfer_prevents_native_invocation(staged):
    options, calls, _ = staged
    options['clock'] = lambda: 104000 if len(calls) >= 5 else 100002
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert len(calls) == 5
    assert not Path(str(options['ledger']) + '.invoke.json').exists()


def test_staged_invocation_returning_after_expiry_has_no_transfer_observation(staged):
    options, calls, _ = staged
    options['clock'] = lambda: 104000 if len(calls) == 6 else 100002
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert len(calls) == 6
    assert Path(str(options['ledger']) + '.invoke.json').is_file()
    assert not Path(str(options['ledger']) + '.staged-transfer.json').exists()
    assert not Path(str(options['ledger']) + '.dispatch-result.json').exists()


def test_expiry_during_verification_prevents_first_guest_mutation(staged):
    options, calls, proofs = staged
    options['clock'] = lambda: 104000 if len(proofs) == 7 else 100002
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert not calls and not Path(str(options['ledger']) + '.dispatch.json').exists()


def test_replaced_controller_registry_blocks_next_guest_operation(staged):
    options, calls, _ = staged
    original = options['run']
    def replace(argv, **kwargs):
        result = original(argv, **kwargs)
        if len(calls) == 1:
            parent = options['ledger'].parent
            parent.rename(parent.with_name('retained-ledger'))
            parent.mkdir(mode=0o700)
        return result
    options['run'] = replace
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert len(calls) == 1


def test_interrupted_unlock_retries_and_closes_owned_descriptor(staged, monkeypatch):
    options, _, _ = staged
    original = d.fcntl.flock
    unlocks = []
    def interrupted(fd, operation):
        if operation == d.fcntl.LOCK_UN:
            unlocks.append(fd)
            if len(unlocks) == 1:
                raise InterruptedError('synthetic signal')
        return original(fd, operation)
    monkeypatch.setattr(d.fcntl, 'flock', interrupted)
    d.dispatch(**options)
    assert len(unlocks) == 2 and unlocks[0] == unlocks[1]
    with pytest.raises(OSError):
        os.fstat(unlocks[0])
    # A genuinely separate open-file description can acquire immediately.
    fd = os.open(options['ledger'].parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        original(fd, d.fcntl.LOCK_EX | d.fcntl.LOCK_NB)
    finally:
        os.close(fd)


@pytest.mark.parametrize('field,value', [('host', '-oProxyCommand=evil'), ('user', 'root'),
    ('user', 'installer;evil'), ('home', '/tmp/installer'), ('port', 0)])
def test_unsafe_ssh_target_refused_without_remote_operation(staged, field, value):
    options, calls, _ = staged
    options[field] = value
    with pytest.raises(ValueError):
        d.dispatch(**options)
    assert not calls
