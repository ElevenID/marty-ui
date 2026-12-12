"""Actual verifier adapter and owned transport with synthetic API/tool results.

No GitHub mutation, authentic signature, browser run or installed pass is claimed.
"""
from contextlib import nullcontext
import copy
import os
from pathlib import Path
import shlex
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_installer_startup_observation import (paused_reboot_evidence, security_sealed_reboot_evidence, startup_case,
                                                put, staged, staged_dispatch_evidence)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import installer_release as r
import installer_acceptance_startup as startup
import installer_startup_transport as transport
import installer_candidate_rendezvous as rendezvous
import installer_acceptance_return as entry


class FakeClient:
    def __init__(self, case):
        self.case=case
        self.run=case.active
        self.release=rendezvous.identity(r.decode(case.authorization),17,12345)
        self.items=[self.metadata(rendezvous.RECEIPT,case.receipt,18)]
        self.raw=None
        self.on_download=None
        self.on_upload=None
        self.requests=[]
        self.uploads=0
    @staticmethod
    def metadata(name,raw,identifier):
        return dict(id=identifier,name=name,state='uploaded',size=len(raw),digest='sha256:'+r.digest(raw),
            uploader=dict(id=12345,type='User',login='controller'),created_at='2026-11-01T00:00:00Z',updated_at='2026-11-01T00:00:00Z')
    def request(self,method,path,body=None):
        self.requests.append((method,path,body))
        assert method=='GET' and body is None
        if '/actions/runs/' in path:return copy.deepcopy(self.run)
        if path.endswith('/assets?per_page=100'):return copy.deepcopy(self.items)
        assert path==rendezvous.REPO+'/releases/17'
        return {**self.release,'author':{'id':12345}}
    def whoami(self):return dict(id=12345,type='User',login='controller')
    def upload_startup(self,identifier,raw):
        return self._upload(identifier,raw,startup.NAME)
    def upload_functional(self,identifier,raw):
        return self._upload(identifier,raw,transport.FUNCTIONAL_NAME)
    def _upload(self,identifier,raw,name):
        assert identifier==17
        self.uploads+=1;self.raw=raw
        metadata=self.metadata(name,raw,19)
        self.items.append(metadata)
        if self.on_upload:self.on_upload()
        return copy.deepcopy(metadata)
    def download_startup(self,identifier,size):
        assert identifier==19 and size==len(self.raw)
        if self.on_download:self.on_download()
        return self.raw

    download_functional = download_startup

@pytest.fixture
def exchange(startup_case):
    c=startup_case;client=FakeClient(c)
    directory=c.root/'startup';directory.mkdir(mode=0o700)
    report=put(directory/startup.NAME,r.encode(c.report))
    descriptor=put(c.root/'context/descriptor.json',r.encode(dict(schema=rendezvous.SCHEMA,
        authorization_sha256=r.digest(c.authorization),inventory_sha256=r.digest(c.inventory),
        context_sha256=r.candidate_context_sha256(c.context),controller_user_id=12345,
        **{k:c.context[k] for k in ('nonce','run_id','run_attempt','harness_source_sha')},release=client.release)))
    options=dict(client=client,authorization=c.auth_path,receipt=c.receipt_path,
        inventory=c.options['assets']/'installer-inventory.json',assets=c.options['assets'],
        gh=c.options['gh'],cosign=c.options['cosign'],descriptor=descriptor,
        harness_source_sha=c.context['harness_source_sha'],run_id=c.context['run_id'],run_attempt=c.context['run_attempt'],
        controller_user_id=12345,clock=lambda:100020,verifier=c.verifier)
    return c,client,report,options


def receive_options(c, options):
    directory=c.root/'returned';directory.mkdir(mode=0o700)
    return dict(options,output=directory/startup.NAME)


@pytest.mark.parametrize('stage,change', [
    ('before', None), ('after', None), ('before', 'wrong-engine'), ('before', 'completed'),
    ('before', 'changed-key'), ('after', 'same-boot'), ('after', 'changed-prior'),
])
def test_capture_stopped_reboot_reads_only_the_authenticated_guest(exchange, monkeypatch, stage, change):
    c, client, report, options = exchange
    scripted = 'print("stock probe fixture")'

    def verified_source(source_sha, name):
        assert (source_sha, name) == (c.context['harness_source_sha'], 'installer_host_probe.py')
        return scripted

    def verify_executable(path):
        assert path == Path('/usr/bin/ssh')

    monkeypatch.setattr(startup, 'HarnessSources', lambda _: nullcontext(SimpleNamespace(check=lambda: None)))
    monkeypatch.setattr(transport.dispatch, 'verified_harness_script', verified_source)
    monkeypatch.setattr(transport.dispatch, 'executable', verify_executable)
    directory = c.root / 'ssh-reboot'
    directory.mkdir(mode=0o700)
    key = put(directory / 'identity', b'fixture private identity')
    known_hosts = put(directory / 'known_hosts', b'fixture host key')
    observation = paused_reboot_evidence(c, 'same-boot' if change == 'same-boot' else None)
    before = observation['before'].encode()
    after = r.decode(observation['after'].encode())['after']
    prior = put(directory / 'prior.json', before) if stage == 'after' else None
    output = directory / f'paused-{stage}-reboot.json'
    calls = []
    if change == 'completed':
        client.run = c.completed

    def execute(argv, **options):
        calls.append(argv)
        assert argv[-2] == 'qualification@guest.example.invalid'
        assert 'StrictHostKeyChecking=yes' in argv and 'ForwardAgent=no' in argv
        command = shlex.split(argv[-1])
        assert command[:10] == ['/usr/bin/env', '-i', 'HOME=/home/qualification', 'PATH=/usr/bin:/bin',
            '/usr/bin/setpriv', '--no-new-privs', '--', '/usr/bin/python3', '-I', '-c']
        assert command[10] == scripted
        assert command[command.index('--native-stop-operator-sha256') + 1] == c.context['operator_sha256']
        assert command[-2:] == ['--expect-stopped-container', c.after['resources']['containers']['gateway']['id']]
        assert options['limit'] == 65536
        if change == 'changed-key':
            key.write_bytes(b'changed key fixture')
        if change == 'changed-prior':
            prior.write_bytes(before + b' ')
        if change == 'wrong-engine':
            return r.encode(dict(r.decode(before), engine_id='unrelated-engine'))
        return before if stage == 'before' else r.encode(after)

    args = dict(options, report=report, ledger=c.options['ledger'], output=output, prior=prior,
                ssh=Path('/usr/bin/ssh'), key=key, known_hosts=known_hosts, host='guest.example.invalid',
                user='qualification', port=22, desired_state='paused', execute=execute, clock=lambda:100040)
    if change:
        with pytest.raises(ValueError):
            transport.capture_stopped_reboot(**args)
        assert not output.exists()
    else:
        result = transport.capture_stopped_reboot(**args)
        assert result['acceptance'] is False
        assert output.read_bytes() == (before if prior is None else observation['after'].encode())
    assert len(calls) == (0 if change == 'completed' else 1)
    assert client.uploads == 0


@pytest.mark.parametrize('change', [None, 'wrong-controller', 'completed', 'expired', 'changed-after', 'same-boot'])
def test_paused_reboot_component_uses_the_original_active_startup_authority(exchange, monkeypatch, change):
    c, client, report, options = exchange
    directory = c.root/'paused-reboot'
    directory.mkdir(mode=0o700)
    observations = paused_reboot_evidence(c, 'same-boot' if change == 'same-boot' else None)
    before = put(directory/'before.json', observations['before'].encode())
    after = put(directory/'after.json', observations['after'].encode())
    output = directory/transport.PAUSED_REBOOT_NAME
    if change == 'wrong-controller':
        monkeypatch.setattr(client, 'whoami', lambda: dict(id=12346, type='User', login='somebody-else'))
    elif change == 'completed':
        client.run = c.completed
    elif change == 'changed-after':
        replay = startup.paused_reboot_proof

        def change_after_replay(*args, **kwargs):
            result = replay(*args, **kwargs)
            after.write_bytes(after.read_bytes() + b' ')
            return result

        monkeypatch.setattr(startup, 'paused_reboot_proof', change_after_replay)
    args = dict(options, report=report, before=before, after=after, ledger=c.options['ledger'],
                output=output, clock=(lambda: 107201) if change == 'expired' else (lambda: 100040))
    if change:
        with pytest.raises(ValueError):
            transport.record_paused_reboot(**args)
        assert not output.exists()
    else:
        value = transport.record_paused_reboot(**args)
        assert r.decode(output.read_bytes()) == value
        assert value['acceptance'] is False
        assert value['paused_reboot_observation'] == observations
        assert value['startup_sha256'] == r.digest(report.read_bytes())
        assert value['controller_consumption_sha256'] == r.digest(c.receipt)
        assert r.decode(value['proof']['record'].encode())['status'] == 'passed'
    assert client.uploads == 0


@pytest.mark.parametrize('change', [None, 'missing-boot-service', 'wrong-boot'])
def test_sealed_reboot_component_requires_boot_service_and_owned_openbao(exchange, change):
    c, client, report, options = exchange
    records = dict(c.records)
    for stage in ('native_before', 'native_after'):
        native = r.decode(records[stage])
        containers = native['resources']['containers']
        containers['openbao'] = dict(containers.pop('gateway'), service='openbao')
        services = native['services']['services']
        services['openbao'] = services.pop('gateway')
        records[stage] = r.encode(native)
    browser = r.decode(records['browser'])
    browser['native_sha256'] = r.digest(records['native_before'])
    records['browser'] = r.encode(browser)
    startup_report = startup._assemble(records=records, context=c.context, target=c.target, authorization=c.authorization,
        receipt=c.receipt, inventory=c.inventory, pins=c.pins, host_raw=r.encode(c.host), observed_at=100016)
    report.write_bytes(r.encode(startup_report))
    directory = c.root/'sealed-reboot'
    directory.mkdir(mode=0o700)
    observations = security_sealed_reboot_evidence(c, change)
    before = put(directory/'before.json', observations['before'].encode())
    after = put(directory/'after.json', observations['after'].encode())
    output = directory/transport.SECURITY_SEALED_REBOOT_NAME
    args = dict(options, report=report, before=before, after=after, ledger=c.options['ledger'],
                output=output, clock=lambda:100040)
    if change:
        with pytest.raises(ValueError):
            transport.record_security_sealed_reboot(**args)
        assert not output.exists()
    else:
        value = transport.record_security_sealed_reboot(**args)
        assert r.decode(output.read_bytes()) == value and value['acceptance'] is False
        assert value['schema'] == 'elevenid.installer-security-sealed-reboot-component/v1'
        assert value['security_sealed_reboot_observation'] == observations
        proof = r.decode(value['proof']['record'].encode())
        assert proof['case'] == 'security-sealed-reboot-stays-stopped'
        assert proof['checks']['bao_memory_stopped'] is True
    assert client.uploads == 0


@pytest.mark.parametrize("staged", ["ElevenID/marty-ui", "ElevenID/application"], indirect=True)
def test_active_return_reverifies_all_seven_subjects_and_exact_report_artifact_proofs(exchange):
    c,client,report,options=exchange
    client.upload_startup(17,report.read_bytes())
    values=receive_options(c,options)
    result=transport.receive(**values)
    assert result==c.report and values['output'].read_bytes()==report.read_bytes()
    assert len(c.verification_calls)==14
    gh=[argv for argv in c.verification_calls if Path(argv[0]).name=='gh']
    assert len(gh)==7
    assert all(argv[argv.index("--repo") + 1] == c.report["repository"] for argv in gh)
    assert {Path(argv[3]).name for argv in gh}=={'candidate-authorization.json','controller-consumption.json',
        'installer-inventory.json','marty-deploy-linux-amd64','install.sh','prepared-selfhost-bundle.zip','prepared-selfhost-images.json'}
    assert sum('--signer-workflow' in argv and argv[argv.index('--signer-workflow')+1].endswith(r.acceptance.WORKFLOW) for argv in gh)==2
    metadata=r.decode(Path(str(values['output'])+'.transport.json').read_bytes())
    assert metadata['startup_sha256']==r.digest(report.read_bytes())
    assert metadata['installation_ready'] is metadata['functional_recovery_qualified'] is False


@pytest.mark.parametrize('altered', [False, True])
def test_active_return_replays_included_staged_transfer_and_rejects_altered_bytes(exchange, altered):
    c, client, _, options = exchange
    report = dict(c.report, staged_acquisition=staged_dispatch_evidence(c))
    if altered:
        item = report['staged_acquisition']['transfer']
        transfer = r.decode(item['record'].encode())
        transfer['subjects']['install.sh.provenance.jsonl'] = '0'*64
        raw = r.encode(transfer)
        item.update(sha256=r.digest(raw), record=raw.decode())
    client.upload_startup(17, r.encode(report))
    values = receive_options(c, options)
    if altered:
        with pytest.raises(ValueError, match='verified bytes differ'):
            transport.receive(**values)
        assert not values['output'].exists()
    else:
        received = transport.receive(**values)
        assert received == report
        assert received['installation_ready'] is received['functional_recovery_qualified'] is False
        assert len(received['cases']) == 5 and values['output'].read_bytes() == r.encode(report)


@pytest.mark.parametrize('kind,error', [
    ('startup-name', 'transport names differ'),
    ('relabeled-startup', 'functional qualification profile required'),
    ('incomplete-functional', 'versioned acceptance fields differ'),
    ('wrong-receipt', 'original controller receipt changed'),
    ('other-uploader', 'uploader differs'),
    ('other-attempt', 'startup invocation differs'),
])
def test_functional_return_refuses_missing_installed_evidence_and_wrong_authority(exchange, kind, error):
    c, client, _, options = exchange
    value = c.report
    if kind == 'incomplete-functional':
        value = dict(value, schema=transport.functional.SCHEMA, profile=transport.functional.FUNCTIONAL_PROFILE)
    client.raw = r.encode(value)
    name = startup.NAME if kind == 'startup-name' else transport.FUNCTIONAL_NAME
    item = client.metadata(name, client.raw, 19)
    client.items.append(item)
    if kind == 'wrong-receipt':
        client.items[0]['digest'] = 'sha256:' + 'a'*64
    elif kind == 'other-uploader':
        item['uploader']['id'] += 1
    elif kind == 'other-attempt':
        client.run = dict(c.active, run_attempt=c.active['run_attempt']+1)
    values = receive_options(c, options)
    values['output'] = values['output'].with_name(transport.FUNCTIONAL_NAME)
    with pytest.raises(ValueError, match=error):
        transport.receive_functional(**values)
    assert not list(values['output'].parent.iterdir())


@pytest.mark.parametrize('changed', [None, 'asset', 'archive'])
def test_functional_return_write_remains_bound_to_verified_grants_and_artifacts(exchange, monkeypatch, changed):
    import installer_candidate_staged_assets as staged
    c, client, _, options = exchange
    # Exercise transport after the validator seam. This synthetic input cannot
    # pass the actual full installed validator.
    record = dict(schema=transport.functional.SCHEMA, profile=transport.functional.FUNCTIONAL_PROFILE,
                  authority=c.report['authority'], startup_evidence={'owner_records':c.report['owner_records']},
                  observed_at=c.report['observed_at'], transport_test_padding='x'*70000,
                  pre_dispatch_download_interruption={'artifact_id':10,'archive_bytes':65537,
                      'archive_sha256':'a'*64,'partial_sha256':'b'*64})
    archive = record['pre_dispatch_download_interruption']
    readback = dict(archive, partial_sha256='c'*64) if changed == 'archive' else archive
    monkeypatch.setattr(staged, 'verify_interruption_archive', lambda **kwargs:readback)
    validation = []
    def validate(value, **scope):
        validation.append((value, scope))
        if changed == 'asset':
            client.items[-1]['id'] += 1

    monkeypatch.setattr(transport.functional, 'validate_active_functional', validate)
    client.raw = r.encode(record)
    client.items.append(client.metadata(transport.FUNCTIONAL_NAME, client.raw, 19))
    values = receive_options(c, options)
    values['output'] = values['output'].with_name(transport.FUNCTIONAL_NAME)
    if changed:
        error = 'report asset changed before signing' if changed == 'asset' else 'differs from independent signer readback'
        with pytest.raises(ValueError, match=error):
            transport.receive_functional(**values)
        assert not list(values['output'].parent.iterdir())
        return
    result = transport.receive_functional(**values)
    assert result == record and len(validation) == 1
    assert validation[0][1] == dict(inventory_bytes=c.inventory, source_sha=c.context['source_sha'],
        release_tag=c.context['release_tag'], phase=c.context['phase'], producer_repository=c.report['repository'],
        run=c.active)
    evidence = r.decode(Path(str(values['output'])+'.transport.json').read_bytes())
    assert evidence['schema'] == 'elevenid.installer-functional-transport/v1'
    assert evidence['phase'] == c.context['phase'] and evidence['report_sha256'] == r.digest(client.raw)
    assert values['output'].read_bytes() == client.raw


@pytest.mark.parametrize('startup_only,delay,failure', [
    (True, 1820, 'return deadline expired'),
    (False, 3800, None),
    (False, 3800, 'active invocation'),
    (False, 7200, 'return deadline expired'),
])
def test_return_wait_allows_successive_renewals_only_within_the_consumed_window(
        exchange, monkeypatch, startup_only, delay, failure):
    import installer_candidate_staged_assets as staged
    c, client, _, options = exchange
    consumed_at = r.decode(c.receipt)['consumed_at']
    elapsed = 20
    waits = []
    archive = {'artifact_id': 10, 'archive_bytes': 65537, 'archive_sha256': 'a'*64, 'partial_sha256': 'b'*64}
    record = dict(schema=transport.functional.SCHEMA, profile=transport.functional.FUNCTIONAL_PROFILE,
                  authority=c.report['authority'], startup_evidence={'owner_records': c.report['owner_records']},
                  observed_at=consumed_at + delay, pre_dispatch_download_interruption=archive)
    monkeypatch.setattr(transport.functional, 'validate_active_functional', lambda *args, **kwargs: None)
    monkeypatch.setattr(staged, 'verify_interruption_archive', lambda **kwargs: archive)
    upload = client.upload_startup if startup_only else client.upload_functional
    raw = r.encode(c.report if startup_only else record)

    def sleep(seconds):
        nonlocal elapsed
        waits.append(seconds)
        elapsed += seconds
        if elapsed == delay:
            upload(17, raw)
            if failure == 'active invocation':
                client.run = dict(c.active, status='completed', conclusion='cancelled')

    values = receive_options(c, options)
    values.update(clock=lambda: consumed_at + elapsed, sleep=sleep)
    if not startup_only:
        values['output'] = values['output'].with_name(transport.FUNCTIONAL_NAME)
    receive = transport.receive if startup_only else transport.receive_functional
    if failure:
        with pytest.raises(ValueError, match=failure):
            receive(**values)
        assert not list(values['output'].parent.iterdir())
    else:
        assert receive(**values) == record
    assert elapsed == delay and client.uploads == 1
    assert max(waits) == (5 if startup_only else 20)


def test_upload_is_exact_original_draft_and_uncertain_post_cannot_be_replayed(exchange):
    c,client,report,options=exchange
    values=dict(options,report=report,ledger=c.options['ledger'],output=c.root/'upload-result.json')
    def lost():raise ValueError('simulated lost accepted upload response')
    client.on_upload=lost
    with pytest.raises(ValueError):transport.upload(**values)
    assert client.uploads==1
    intent=c.options['ledger'].parent/(c.context['nonce']+'.startup.upload-intent.json')
    assert intent.is_file() and not values['output'].exists()
    # Even if a human removes the remote orphan asset, the durable intent holds.
    client.items=client.items[:1];client.on_upload=None
    with pytest.raises(FileExistsError):transport.upload(**values)
    assert client.uploads==1


def test_successful_fixed_upload_reads_back_exact_bytes_and_retains_public_result(exchange):
    c,client,report,options=exchange
    values=dict(options,report=report,ledger=c.options['ledger'],output=c.root/'upload-result.json')
    result=transport.upload(**values)
    assert client.raw==report.read_bytes() and client.uploads==1
    assert result['startup_sha256']==r.digest(client.raw)
    assert values['output'].exists()


@pytest.mark.parametrize('scenario', ['accepted', 'missing-proof', 'uncertain-post', 'different-intent', 'other-controller'])
def test_functional_upload_preserves_original_receipt_and_durable_post_intent(exchange, monkeypatch, scenario):
    c, client, startup_report, options = exchange
    record = dict(schema=transport.functional.SCHEMA, profile=transport.functional.FUNCTIONAL_PROFILE,
                  authority=c.report['authority'], startup_evidence={'owner_records':c.report['owner_records']},
                  observed_at=c.report['observed_at'])
    if scenario != 'missing-proof':
        # Only transport is exercised on this side of the validator. This
        # synthetic record is never authorized by the installed validator.
        monkeypatch.setattr(transport.functional, 'validate_active_functional', lambda *args,**kwargs: None)
    report = put(startup_report.with_name(transport.FUNCTIONAL_NAME), r.encode(record))
    ledger = c.options['ledger']
    nonce = c.context['nonce']
    output = c.root/'functional-upload-result.json'
    values = dict(options, report=report, ledger=ledger, output=output)
    intent = ledger.parent/f'{nonce}.functional.upload-intent.json'
    if scenario == 'different-intent':
        put(ledger.parent/f'{nonce}.startup.upload-intent.json', b'{}')
        with pytest.raises(ValueError, match='different report upload intent'):
            transport.upload_functional(**values)
    elif scenario == 'missing-proof':
        with pytest.raises(ValueError, match='versioned acceptance fields differ'):
            transport.upload_functional(**values)
    elif scenario == 'other-controller':
        client.whoami = lambda: dict(id=2,type='User',login='someone-else')
        with pytest.raises(ValueError, match='controller identity differs'):
            transport.upload_functional(**values)
    elif scenario == 'uncertain-post':
        def lost():
            raise ValueError('uncertain upload response')
        client.on_upload = lost
        with pytest.raises(ValueError, match='uncertain upload'):
            transport.upload_functional(**values)
        assert client.uploads == 1 and intent.is_file() and not output.exists()
        client.items = client.items[:1]
        client.on_upload = None
        with pytest.raises(FileExistsError):
            transport.upload_functional(**values)
        with pytest.raises(ValueError, match='different report upload intent'):
            transport.upload(**dict(values, report=startup_report))
        assert client.uploads == 1
        return
    else:
        result = transport.upload_functional(**values)
        assert result['schema'] == 'elevenid.installer-functional-upload/v1'
        assert result['phase'] == c.context['phase'] and result['report_sha256'] == r.digest(client.raw)
        assert result['receipt_sha256'] == r.digest(c.receipt) and result['asset']['name'] == transport.FUNCTIONAL_NAME
        assert client.uploads == 1 and intent.is_file() and output.is_file()
        return
    assert client.uploads == 0 and not output.exists() and not intent.exists()


@pytest.mark.parametrize('mutation',['operator','proof','same-inode-write','same-bytes-replace','parent-replace','parent-away-back','tool'])
def test_changed_exact_files_or_parent_custody_during_external_verifier_refuse(exchange,mutation):
    c,client,report,options=exchange
    client.upload_startup(17,report.read_bytes())
    values=receive_options(c,options)
    triggered=False
    def verifier(argv,**kwargs):
        nonlocal triggered
        result=c.verifier(argv,**kwargs)
        if not triggered:
            triggered=True
            target=c.options['assets']/'marty-deploy-linux-amd64'
            if mutation=='proof':target=Path(str(c.receipt_path)+'.sigstore.json')
            if mutation=='tool':target=c.options['gh']
            if mutation in ('operator','proof','tool'):target.write_bytes(target.read_bytes()+b' changed')
            elif mutation=='same-inode-write':
                raw=target.read_bytes();target.write_bytes(raw)
            elif mutation=='same-bytes-replace':
                raw=target.read_bytes();target.rename(target.with_name('moved'));put(target,raw)
            else:
                parent=target.parent;old=parent.with_name('moved-assets');parent.rename(old)
                if mutation=='parent-away-back':old.rename(parent)
                else:parent.mkdir(mode=0o700)
        return result
    values['verifier']=verifier
    with pytest.raises((ValueError,OSError)):transport.receive(**values)
    assert not values['output'].exists()


@pytest.mark.parametrize('mutation',['uploader','receipt','extra-asset','changed-asset','proof-map','artifact-proof','completed','wrong-run'])
def test_active_signer_rejects_transport_authority_and_owner_proof_substitution(exchange,mutation):
    c,client,report,options=exchange
    value=copy.deepcopy(c.report)
    if mutation=='proof-map':value['authority']['authenticated_evidence_sha256']['installer-controller-consumption.json.sigstore.json']='f'*64
    elif mutation=='artifact-proof':
        artifact=r.decode(value['owner_records']['artifacts']['record'].encode())
        artifact['subjects']['install.sh']['signature_sha256']='f'*64
        raw=r.encode(artifact);value['owner_records']['artifacts']=dict(sha256=r.digest(raw),record=raw.decode())
        # Matching generated case refs still cannot override independent verification.
        records={key:item['record'].encode() for key,item in value['owner_records'].items()}
        value['proofs']=startup._proofs(value['scope'],value['selection'],records,artifact['started_at'],c.after['completed_at'])
    client.upload_startup(17,r.encode(value))
    if mutation=='uploader':client.items[1]['uploader']['id']=999
    elif mutation=='receipt':client.items[0]['digest']='sha256:'+'f'*64
    elif mutation=='extra-asset':client.items.append(dict(client.items[1],id=20,name='foreign.json'))
    elif mutation=='changed-asset':client.on_download=lambda:client.items[1].update(id=20)
    elif mutation=='completed':client.run=c.completed
    elif mutation=='wrong-run':client.run=dict(c.active,run_attempt=4)
    values=receive_options(c,options)
    with pytest.raises(ValueError):transport.receive(**values)
    assert not values['output'].exists()


def final_options(exchange):
    c,client,report,options=exchange
    client.run=c.completed
    signature=put(Path(str(report)+'.sigstore.json'),b'synthetic final signature')
    proof=put(Path(str(report)+'.provenance.jsonl'),b'synthetic final provenance')
    return dict(client=client,report=report,signature_bundle=signature,provenance=proof,
        inventory=options['inventory'],gh=options['gh'],cosign=options['cosign'],verifier=c.verifier)


@pytest.mark.parametrize("staged", ["ElevenID/marty-ui", "ElevenID/application"], indirect=True)
def test_final_return_verifies_inventory_and_signed_startup_only_after_completed_success(exchange):
    c,client,report,_=exchange
    values=final_options(exchange)
    result=transport.verify_return(**values)
    assert len(c.verification_calls)==4
    assert result['startup_observed'] is True
    assert result['installation_ready'] is result['functional_recovery_qualified'] is result['load_characterized'] is False
    assert result['startup_sha256']==r.digest(report.read_bytes())


def test_completed_legacy_report_keeps_its_signer_after_repository_rename(exchange):
    case, client, _, _ = exchange
    options = final_options(exchange)
    route = {"full_name": "ElevenID/application", "id": 1140864197}
    client.run = dict(case.completed, repository=route, head_repository=dict(route))
    assert transport.verify_return(**options)["startup_observed"] is True
    gh = [argv for argv in case.verification_calls if Path(argv[0]).name == "gh"]
    assert len(gh) == 2
    assert all(argv[argv.index("--repo") + 1] == "ElevenID/marty-ui" for argv in gh)


@pytest.mark.parametrize('mutation',['active','failure','source','attempt','proof-during-verify','report-during-verify'])
def test_final_return_refuses_active_wrong_run_and_post_verification_change(exchange,mutation):
    c,client,report,_=exchange
    values=final_options(exchange)
    if mutation=='active':client.run=c.active
    elif mutation=='failure':client.run=dict(c.completed,conclusion='failure')
    elif mutation=='source':client.run=dict(c.completed,head_sha='f'*40)
    elif mutation=='attempt':client.run=dict(c.completed,run_attempt=4)
    else:
        def changed(argv,**kwargs):
            output=c.verifier(argv,**kwargs)
            target=values['provenance'] if mutation=='proof-during-verify' else report
            target.write_bytes(target.read_bytes()+b' ')
            return output
        values['verifier']=changed
    with pytest.raises(ValueError):transport.verify_return(**values)


def test_fixed_upload_and_download_never_accept_other_names_hosts_or_oversized_bytes(monkeypatch):
    client=transport.Client('test-only-token');calls=[]
    monkeypatch.setattr(client,'_read',lambda url,**kwargs:(calls.append((url,kwargs)) or b'{}'))
    assert client.download_startup(19,2)==b'{}'
    assert calls==[('https://api.github.com/repositories/1140864197/releases/assets/19',dict(binary=True,maximum=2))]
    for identifier,size in [(0,2),(19,0),(19,True),(19,startup.MAX_BYTES+1)]:
        with pytest.raises(ValueError):client.download_startup(identifier,size)
    with pytest.raises(ValueError):client.upload_startup(17,b'x'*(startup.MAX_BYTES+1))


def test_cli_exposes_explicit_startup_operations_without_changing_legacy_receive(monkeypatch,tmp_path):
    seen=[]
    monkeypatch.setattr(transport,'Client',lambda token:object())
    monkeypatch.setattr(transport,'receive',lambda **kwargs:seen.append(('startup',kwargs)))
    monkeypatch.setattr(transport,'receive_functional',lambda **kwargs:seen.append(('functional',kwargs)))
    monkeypatch.setattr(transport,'upload_functional',lambda **kwargs:seen.append(('upload-functional',kwargs)))
    paths=['authorization','inventory','receipt','descriptor','output','assets','gh','cosign']
    argv=['receive-startup-payload']
    for name in paths:argv+=['--'+name,str(tmp_path/name)]
    argv+=['--harness-source-sha','c'*40,'--run-id','99','--run-attempt','3','--controller-user-id','12345']
    assert entry.main(argv)==0 and len(seen)==1
    assert seen[0][0]=='startup' and seen[0][1]['output']==tmp_path/'output'
    argv[0]='receive-functional-payload'
    assert entry.main(argv)==0 and seen[1][0]=='functional'
    assert seen[1][1]['output']==tmp_path/'output'
    argv[0]='upload-functional-payload'
    argv+=['--report',str(tmp_path/'report'),'--ledger',str(tmp_path/'ledger')]
    assert entry.main(argv)==0 and seen[2][0]=='upload-functional'
    assert seen[2][1]['ledger']==tmp_path/'ledger'
    with pytest.raises(SystemExit):entry.main(['receive-startup-payload','--allow-active'])
