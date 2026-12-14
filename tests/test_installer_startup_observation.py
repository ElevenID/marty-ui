"""Closed owner/transport adapter regressions, not installed or cryptographic proof.

Native/browser fixture facts below are synthetic. Production invokes the signed
native owner, real Chromium and pinned external verifiers; these tests exercise
their record closure, refusal and orchestration boundaries only.
"""
import copy
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import uuid

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import installer_acceptance_runner as runner
import installer_acceptance_startup as startup
import installer_acceptance_v2 as v2
import installer_browser_runtime as runtime
import installer_candidate_dispatch as dispatch
import installer_candidate_rendezvous as rendezvous
import installer_release as r
import installer_startup_browser as browser
import installer_startup_observation as native
import installer_startup_transport as transport
import verify_installer_provenance as provenance
from test_installer_candidate_dispatch import staged
from test_installer_candidate_hosting import configuration, encoded
from test_installer_host_admission import observed_rootless_host_with_neighbors
from test_installer_acceptance_runner import public_trust
from test_installer_acceptance_v2 import typed_case

ACTUAL_VERIFY_SUBJECT = provenance.verify_subject


def put(path, raw, mode=0o600):
    path.write_bytes(raw)
    path.chmod(mode)
    return path


@pytest.fixture
def startup_case(staged, monkeypatch):
    options, calls, proofs = staged
    monkeypatch.setattr(provenance, 'verify_subject', ACTUAL_VERIFY_SUBJECT)
    root = options['assets'].parent
    config = configuration('acme')
    config['public_entry_origin'] = 'https://8.8.4.4'
    hosting_bytes = encoded(config)
    grant = r.decode((options['grants']/'candidate-authorization.json').read_bytes())
    grant.update(schema=r.CANDIDATE_SCHEMA_V2, hosting=r.candidate_hosting.from_bytes(hosting_bytes))
    authorization = r.encode(grant)
    context = r.candidate_context(grant)
    target = r.decode(options['target_file'].read_bytes())
    inventory = (options['assets']/'installer-inventory.json').read_bytes()
    receipt = r.encode(r.controller_consumption(authorization, inventory, expected=context, **target,
        consumed_at=100001, now=100001))
    auth_path = put(options['grants']/'candidate-authorization.json', authorization)
    receipt_path = put(options['grants']/'controller-consumption.json', receipt)
    put(options['grants']/r.candidate_hosting.NAME, hosting_bytes)
    put(options['ledger'], receipt)
    put(options['context_file'], r.encode(context))
    files = {}
    for directory, names in ((options['assets'], dispatch.SUBJECTS),
                              (options['grants'], ('candidate-authorization.json','controller-consumption.json'))):
        for name in names:
            for suffix in dispatch.SUFFIXES:
                path=directory/(name+suffix)
                files[path]=(r.digest(path.read_bytes()),path.stat().st_size)
    pins=runner.authenticated_source_digests(files,options['assets'],options['grants'])
    artifact=native.artifact_record(files=files,assets=options['assets'],grants=options['grants'],context=context,
        target=target,authorization=authorization,receipt=receipt,inventory=inventory,started_at=100002,completed_at=100005)
    host=observed_rootless_host_with_neighbors()
    host['engine_id']=target['engine_id']
    selection=dict(kind='current',sequence=0,attempt=0,current_binding_sha256='5'*64,
        session_sha256='6'*64,configuration_sha256='7'*64,
        selected_evidence_sha256={key:'5'*64 for key in native.INITIAL_EVIDENCE})
    trust=public_trust()
    trust['installation_id']=target['installation_id']
    trust['origin']=context['hosting']['public_origin']
    trust['evidence_sha256'].update({'hosting-input.json':context['hosting']['input_sha256'],
        'hosting-selection.json':'8'*64,'compose-session.json':'5'*64,'application-generation-selection.json':'5'*64})
    admission=trust['public_certificate_admission']
    admission.update(installation_id=target['installation_id'],
        transit_key_name='installer-ingress-'+target['installation_id'].replace('-',''),
        dns_names=['marty.example.com'],ip_addresses=['8.8.4.4'])
    page=dict(origin=context['hosting']['public_entry_origin'],app_name='Actual fixture brand',
        alias_api_isolation_observed=True,assets=[])
    for path in sorted(('/', '/runtime-config.js','/startup.js','/config.json','/assets/main-123.js')):
        raw=('fixture public asset '+path).encode()
        page['assets'].append(dict(path=path,media_type='text/html' if path=='/' else
            'application/json' if path=='/config.json' else 'application/javascript',size_bytes=len(raw),sha256=r.digest(raw)))
    resources=dict(containers={'gateway':dict(id='9'*64,service='gateway',image=r.decode(inventory)['images']['gateway'],
        config_hash='0'*64,setup=False,setup_execution=None,health_required=True,cap_add=[],cap_drop=[],
        read_only=False,memory_limit=268435456)},networks={'default':'f'*64},volumes=['owned-app-data'])
    services=dict(services_observed=True,all_expected_states_observed=True,not_atomic_snapshot=True,installation_ready=False,
        services={'gateway':dict(container_id='9'*64,status='running',health='healthy',exit_code=0,expected='healthy',
            expected_state_observed=True,configuration_verified=True,observation_source='docker_compose_ps',
            oom_kill_history_observed=False,restart_history_observed=False)})
    bundle=dict(schema='elevenid.installer-bundle-validation/v1',file_count=42,directory_count=4,
        marker_sha256='a'*64,image_lock_sha256=next(i['sha256'] for i in r.decode(inventory)['artifacts']
                                                   if i['name']=='prepared-selfhost-images.json'),runtime_observed=False)
    base=dict(schema=native.NATIVE_SCHEMA,status='startup_observed',installation_id=target['installation_id'],
        engine_id=target['engine_id'],operator_sha256=context['operator_sha256'],context_sha256=r.candidate_context_sha256(context),
        authority=dict(authorization_sha256=r.digest(authorization),controller_consumption_sha256=r.digest(receipt),
            inventory_sha256=r.digest(inventory),consumption_id=native.consumption_id(context,target,authorization),
            authenticated_evidence_sha256=pins,consumed_at=100001),
        runtime=dict(profile='rootless',uid=1000,docker_host='unix:///run/user/1000/docker.sock',no_new_privileges=True),
        hosting=grant['hosting'],selection=selection,canary_evidence_sha256={**dict.fromkeys(native.CANARY_EVIDENCE,'e'*64),**pins},
        bundle_validation=bundle,bundle_validation_sha256=r.digest(r.encode(bundle)),resources=resources,services=services,
        trust=trust,page=page,not_atomic_snapshot=True,installation_ready=False,functional_recovery_qualified=False,load_characterized=False)

    def observed(started_at):
        value=copy.deepcopy(base)
        value.update(request=dict(observation_id=str(uuid.uuid4()),challenge='a'*64),started_at=started_at,completed_at=started_at+1)
        validation_id=str(uuid.uuid4())
        record=dict(schema='elevenid.deployment-validation/v1',validation_id=validation_id,installation_id=target['installation_id'],
            release=dict(source_sha=context['source_sha'],release_tag=context['release_tag'],inventory_sha256='sha256:'+r.digest(inventory)),
            engine_id=target['engine_id'],scope='read_only_deployment',observed_at=started_at,elapsed_ms=100,status='passed',
            checks=[dict(name=name,required=name!='Credential journey',status='skip' if name=='Credential journey' else 'pass',
                code='isolated_test_fixtures_required' if name=='Credential journey' else
                'local_listener_observation' if name==native.VALIDATION_CHECKS[-1] else 'observed')
                for name in (*native.VALIDATION_CHECKS,'Credential journey')],
            not_atomic_snapshot=True,installation_ready=False,host_trust_observed=False,qualification='not_assessed',
            browser_rendering_observed=False,public_network_reachability_observed=False,container_security_posture=None,
            trust_evidence_sha256=value['trust']['evidence_sha256'])
        raw=r.encode(record)
        value['validation']=dict(name='validation-'+validation_id+'.json',record=raw.decode(),sha256=r.digest(raw))
        return value
    before,after=observed(100010),observed(100014)
    runtime_identity=dict(runtime._load_policy().identity)
    request=browser.request(r.encode(before),before,runtime_identity)
    browser_value={key:request[key] for key in ('request','native_sha256','installation_id','engine_id','operator_sha256',
        'context_sha256','selection_sha256','runtime','canonical_origin','public_entry_origin')}
    browser_value.update(schema=browser.SCHEMA,started_at=100012,completed_at=100013,https_errors_ignored=False,
        installation_ready=False,functional_recovery_qualified=False,load_characterized=False,
        observations=dict(ip_requests=15,ip_session_requests=0,ip_credential_headers=0,ip_response_cookies=0,
            ip_stored_cookies=0,page_errors=0,failed_asset_requests=0),
        landing=dict(url=request['public_entry_origin']+'/',heading_count=1,branding_visible=True,image_count=1,images_loaded=True,
            screenshot_sha256='1'*64,assets=[dict(item,status=200) for item in page['assets']],
            certificate_der_sha256=trust['certificate_der_sha256']),
        actions={name:dict(selector=selector,source_url=request['public_entry_origin']+'/',
            document_requests=[dict(origin=request['canonical_origin'],path=path,method='GET')],
            final_origin=request['canonical_origin'],final_path='/login',certificate_der_sha256=trust['certificate_der_sha256'])
            for name,selector,path in [('sign_in','login-button','/v1/auth/login'),('console','public-entry-console','/console')]})
    host_after=copy.deepcopy(host)
    host_after['resources']['containers'].append('9'*64)
    host_after['resources']['volumes'].append('owned-app-data')
    host_after['resources']['networks'].append(dict(id='f'*64,name='owned-default',driver='bridge',attached_count=1))
    for key in ('containers','images','volumes'):host_after['resources'][key].sort()
    for name in host_after['resources']:host_after['resource_counts'][name]=len(host_after['resources'][name])
    records=dict(artifacts=r.encode(artifact),native_before=r.encode(before),native_after=r.encode(after),
                 browser=r.encode(browser_value),host_after=r.encode(host_after))
    report=startup._assemble(records=records,context=context,target=target,authorization=authorization,receipt=receipt,
        inventory=inventory,pins=pins,host_raw=r.encode(host),observed_at=100016)
    repository=grant['repository']
    active=dict(repository=dict(full_name=repository,id=1140864197),path=r.acceptance.WORKFLOW,event='workflow_dispatch',head_branch='main',
        head_sha=context['harness_source_sha'],id=context['run_id'],run_attempt=context['run_attempt'],status='in_progress',conclusion=None)
    completed=dict(active,status='completed',conclusion='success')
    verification_calls=[]
    def verifier(argv,**kwargs):
        verification_calls.append(argv)
        if Path(argv[0]).name=='cosign':return 'mocked signature success, not cryptographic evidence'
        workflow=argv[argv.index('--signer-workflow')+1].removeprefix(repository+'/')
        source=argv[argv.index('--source-digest')+1]
        run_id,attempt=(context['run_id'],context['run_attempt']) if workflow==r.acceptance.WORKFLOW else (42,2)
        cert=dict(issuer=provenance.ISSUER,runnerEnvironment='github-hosted',sourceRepositoryURI='https://github.com/'+repository,
            sourceRepositoryIdentifier=provenance.REPOSITORY_ID,sourceRepositoryDigest=source,sourceRepositoryRef='refs/heads/main',
            runInvocationURI=f'https://github.com/{repository}/actions/runs/{run_id}/attempts/{attempt}',
            buildSignerURI=f'https://github.com/{repository}/{workflow}@refs/heads/main')
        return json.dumps([dict(attestation={},verificationResult=dict(signature=dict(certificate=cert)))])
    return SimpleNamespace(options=options,root=root,context=context,target=target,authorization=authorization,receipt=receipt,
        inventory=inventory,pins=pins,host=host,host_after=host_after,before=before,after=after,browser=browser_value,
        artifact=artifact,records=records,report=report,active=active,completed=completed,verifier=verifier,
        verification_calls=verification_calls,auth_path=auth_path,receipt_path=receipt_path)


@pytest.mark.parametrize('failure', [None, 'no-baseline', 'restarted', 'pid-replaced'])
def test_stack_isolation_needs_live_neighbor_continuity(startup_case, failure):
    c = startup_case
    container = c.host['resources']['containers'][0]
    workload = dict(image='sha256:'+'e'*64, pid=42, started_at='2026-12-04T03:10:22Z',
                    restart_count=0, status='running')
    c.host['running_workloads'] = {} if failure == 'no-baseline' else {container: workload}
    c.host_after['running_workloads'] = {container: dict(workload)}
    if failure == 'restarted':
        c.host_after['running_workloads'][container]['restart_count'] = 1
    if failure == 'pid-replaced':
        c.host_after['running_workloads'][container]['pid'] = 43
    c.records['host_after'] = r.encode(c.host_after)
    report = startup._assemble(records=c.records, context=c.context, target=c.target, authorization=c.authorization,
        receipt=c.receipt, inventory=c.inventory, pins=c.pins, host_raw=r.encode(c.host), observed_at=100016)
    startup.validate_active_payload(report, inventory_bytes=c.inventory, source_sha=c.context['source_sha'],
        release_tag=c.context['release_tag'], phase=c.context['phase'], run=c.active)
    item = startup.existing_stack_isolation_proof(report, scope=report['scope'], host_before=c.host, artifact=c.artifact)
    if failure:
        assert item is None
    else:
        proof = r.decode(item['record'].encode())
        assert proof['case'] == 'existing-stack-isolation'
        assert set(proof['native_evidence']) == set(v2.CASE_OWNERS[proof['case']])
        assert proof['native_evidence']['rootless-host-before']['sha256'] == r.digest(r.encode(c.host))
        assert proof['native_evidence']['rootless-host-after']['sha256'] == r.digest(c.records['host_after'])
        assert all(proof['checks'].values())


def paused_reboot_evidence(c, mutation=None):
    from installer_host_probe import native_stop_intent
    from test_installer_host_probe import lifecycle_check

    installation = c.target['installation_id']
    observed_installation = '36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae' if mutation == 'wrong-installation' else installation
    native = r.encode(lifecycle_check(observed_installation, 'security_sealed' if mutation == 'sealed' else 'paused'))
    before = copy.deepcopy(c.host_after)
    container = c.after['resources']['containers']['gateway']['id']
    before['stopped_workloads'] = dict(boot_id='36ae9cf5-04a0-49fb-8cc7-9aee34ef10ae', containers={
        container: dict(image='sha256:'+'a'*64, pid=0, started_at='2026-12-04T03:10:22Z',
                        finished_at='2026-12-04T03:10:23Z', restart_count=0, status='exited')})
    before['native_stop_intent'] = native_stop_intent(native, observed_installation, 1000)
    before['native_stop_checks'] = dict(before_docker=native.decode(), after_docker=native.decode())
    before['native_stop_window'] = dict(operator_sha256=c.context['operator_sha256'], started_at=100018, completed_at=100020)
    after = copy.deepcopy(before)
    after['native_stop_window'].update(started_at=100024, completed_at=100028)
    if mutation != 'same-boot':
        after['stopped_workloads']['boot_id'] = '18f84a24-fa21-4241-8daf-4c0dbeb8ca75'
    if mutation == 'wrong-operator':
        after['native_stop_window']['operator_sha256'] = 'f'*64
    elif mutation == 'no-bracket':
        del after['native_stop_checks']
    elif mutation == 'bad-order':
        after['native_stop_window']['started_at'] = 100019
    elif mutation == 'too-late':
        after['native_stop_window']['completed_at'] = 100041
    elif mutation == 'new-start':
        after['stopped_workloads']['containers'][container]['started_at'] = '2026-12-04T03:11:22Z'
    elif mutation == 'partial-roster':
        after['stopped_workloads']['containers'] = {}
    raw = r.encode(before)
    final = dict(schema='elevenid.installer-stopped-reboot-observation/v1', after=after, acceptance=False,
                 before_sha256='0'*64 if mutation == 'wrong-prior' else r.digest(raw))
    return dict(before=raw.decode(), after=r.encode(final).decode())


@pytest.mark.parametrize('mutation', [None, 'wrong-operator', 'wrong-installation', 'same-boot', 'no-bracket',
                                     'bad-order', 'too-late', 'wrong-prior', 'sealed', 'new-start', 'partial-roster'])
def test_paused_reboot_replays_authorized_native_roster_and_time_window(startup_case, mutation):
    report = startup_case.report
    observations = paused_reboot_evidence(startup_case, mutation)
    args = dict(scope=report['scope'], startup_evidence=report, observed_at=100040)
    if mutation:
        with pytest.raises(ValueError):
            startup.paused_reboot_proof(observations, **args)
    else:
        item = startup.paused_reboot_proof(observations, **args)
        proof = r.decode(item['record'].encode())
        assert proof['status'] == 'passed' and all(proof['checks'].values())
        assert proof['selection'] == report['selection']
        assert proof['native_evidence']['guest-reboot']['sha256'] == r.digest(observations['after'].encode())
        assert proof['native_evidence']['native-compose']['sha256'] == report['owner_records']['native_after']['sha256']


def security_sealed_reboot_evidence(c, change=None):
    observations = paused_reboot_evidence(c, 'sealed')
    before = r.decode(observations['before'].encode())
    final = r.decode(observations['after'].encode())
    after = final['after']
    boot_service = dict(boot_id=after['stopped_workloads']['boot_id'],
        unit='lifecycle-marty-'+c.target['installation_id']+'.service', unit_sha256='f'*64,
        invocation_id='a'*32, started_monotonic_usec=1, finished_monotonic_usec=2)
    if change != 'missing-boot-service':
        after['boot_service'] = boot_service
    if change == 'wrong-boot':
        boot_service['boot_id'] = before['stopped_workloads']['boot_id']
    if change == 'reused-invocation':
        before['boot_service'] = dict(boot_service, boot_id=before['stopped_workloads']['boot_id'])
    before_raw = r.encode(before)
    final['before_sha256'] = r.digest(before_raw)
    return dict(before=before_raw.decode(), after=r.encode(final).decode())


@pytest.mark.parametrize('change', [None, 'missing-boot-service', 'missing-bao', 'wrong-boot', 'reused-invocation'])
def test_security_sealed_reboot_requires_owned_bao_and_completed_boot_service(startup_case, change):
    c = startup_case
    observations = security_sealed_reboot_evidence(c, change)
    startup_evidence = copy.deepcopy(c.report)
    if change != 'missing-bao':
        native = copy.deepcopy(c.after)
        containers = native['resources']['containers']
        containers['openbao'] = dict(containers.pop('gateway'), service='openbao')
        native_raw = r.encode(native)
        startup_evidence['owner_records']['native_after'] = dict(sha256=r.digest(native_raw), record=native_raw.decode())
    args = dict(scope=c.report['scope'], startup_evidence=startup_evidence, observed_at=100040)
    if change:
        with pytest.raises(ValueError):
            startup.security_sealed_reboot_proof(observations, **args)
    else:
        item = startup.security_sealed_reboot_proof(observations, **args)
        proof = r.decode(item['record'].encode())
        assert proof['case'] == 'security-sealed-reboot-stays-stopped' and all(proof['checks'].values())
        assert proof['native_evidence']['boot-service']['sha256'] == r.digest(observations['after'].encode())


@pytest.mark.parametrize('failure', [None, 'wrong-run', 'unrelated-refusal', 'provenance-tool-error'])
def test_pre_dispatch_tamper_collector_exercises_the_actual_inventory_guard(startup_case, monkeypatch, failure):
    from contextlib import nullcontext
    import installer_acceptance_acquisition as acquisition

    c = startup_case
    output = c.root/'tamper-output'
    output.mkdir(mode=0o700)
    assets = c.options['assets']
    paths = {path: path.read_bytes() for path in assets.iterdir()}
    files = {path:(r.digest(data),len(data)) for path,data in paths.items()}
    gh, cosign = c.options['gh'], c.options['cosign']
    for tool in (gh, cosign):
        files[tool] = (r.digest(tool.read_bytes()),tool.stat().st_size)
    monkeypatch.setattr(startup, 'HarnessSources', lambda _:nullcontext(SimpleNamespace(check=lambda: None)))
    run = c.active if failure != 'wrong-run' else dict(c.active, run_attempt=c.active['run_attempt']+1)
    calls = []

    def request(method, endpoint):
        assert method == 'GET' and endpoint.endswith(f"/runs/{c.context['run_id']}")
        return run

    original_verifier = r.verify_inventory_assets
    def verify(directory, **build):
        assert directory != assets
        calls.append(directory)
        if failure == 'unrelated-refusal':
            raise ValueError('fixture I/O or provenance failure')
        return original_verifier(directory, **build)

    monkeypatch.setattr(r, 'verify_inventory_assets', verify)
    def unchanged():
        assert all(path.read_bytes() == data for path,data in paths.items())

    def verify_provenance(argv, **kwargs):
        if failure == 'provenance-tool-error':
            raise ValueError('fixture cryptographic verifier failure')
        return c.verifier(argv, **kwargs)

    values = dict(output=output,assets=assets,files=files,context=c.context,target=c.target,
                  authorization=c.authorization,receipt=c.receipt,inventory=c.inventory,
                  unchanged=unchanged,client=SimpleNamespace(request=request),clock=lambda:100006,
                  provenance_tools=(gh,cosign,verify_provenance))
    if failure:
        message = {'wrong-run':'startup invocation differs','unrelated-refusal':'fixture I/O or provenance failure',
                   'provenance-tool-error':'fixture cryptographic verifier failure'}[failure]
        with pytest.raises(ValueError,match=message):
            acquisition.collect_pre_dispatch_tamper(**values)
        assert {path.name for path in output.iterdir()} == (
            {acquisition.TAMPER_NAME} if failure == 'provenance-tool-error' else set())
    else:
        value = acquisition.collect_pre_dispatch_tamper(**values)
        captured = r.decode((output/acquisition.TAMPER_NAME).read_bytes())
        assert captured == value and captured['subject'] == acquisition.TAMPER_SUBJECT
        proof = acquisition.replay_pre_dispatch_tamper(captured, artifact=c.artifact,scope=c.report['scope'],
            context=c.context,target=c.target,authorization=c.authorization,receipt=c.receipt,
            inventory=c.inventory,before_guest_observation=c.before['started_at'])
        assert r.decode(proof['record'].encode())['checks'] == {
            'payload_mutation_applied':True, 'verification_refused_before_mutation':True}
        captured = r.decode((output/acquisition.PROVENANCE_NAME).read_bytes())
        proof = acquisition.replay_pre_dispatch_provenance(captured, artifact=c.artifact,scope=c.report['scope'],
            context=c.context,target=c.target,authorization=c.authorization,receipt=c.receipt,
            inventory=c.inventory,before_guest_observation=c.before['started_at'])
        assert r.decode(proof['record'].encode())['checks'] == {
            'wrong_invocation_proof_applied':True, 'verification_refused_before_mutation':True}
    assert len(calls) == (0 if failure == 'wrong-run' else 1) and all(not path.exists() for path in calls)
    unchanged()


def expected(case):
    return dict(inventory_bytes=case.inventory,source_sha=case.context['source_sha'],
                release_tag=case.context['release_tag'],phase=case.context['phase'])


def native_expected(case):
    return dict(context=case.context,target=case.target,authorization=case.authorization,receipt=case.receipt,
                inventory=case.inventory,pins=case.pins,observed_at=100020,host_runtime=case.host['runtime'])


def test_five_derived_cases_require_closed_owner_records_and_keep_full_qualification_closed(startup_case):
    c=startup_case
    assert startup.validate_active_payload(c.report,run=c.active,**expected(c))==c.report
    assert startup.validate_completed_return(c.report,run=c.completed,**expected(c))==c.report
    assert set(c.report['cases'])==set(v2.STARTUP_CASES)
    assert c.report['selection']['selected_evidence_sha256']
    assert all(c.report[key] is False for key in ('installation_ready','functional_recovery_qualified','load_characterized'))
    assert c.report['neighbor_preservation']['neighbor_data_qualified'] is False
    with pytest.raises(ValueError,match='startup evidence cannot promote'):
        r.acceptance.validate(c.report,run=c.completed,**expected(c))
    with pytest.raises(ValueError,match='installed functional qualification profile required'):
        v2.validate_active_functional(c.report,run=c.active,**expected(c))


@pytest.mark.parametrize('mutation', ['none', 'proof', 'other-run', 'future', 'missing-owner',
                                      'substituted-staged-transfer', 'untested-tamper', 'untested-provenance',
                                      'historical-route', 'wrong-historical-repository'])
@pytest.mark.parametrize('active_signer', [False, True])
def test_full_report_replays_startup_owners_but_still_requires_remaining_cases(startup_case, mutation, active_signer):
    import base64
    from installer_acceptance_acquisition import (
        replay_pre_dispatch_tamper, replay_pre_dispatch_provenance, replay_staged_case, replay_staged_interruption,
        _tamper_identity, _tampered_bytes, _provenance_build, PROVENANCE_SCHEMA, PROVENANCE_SUBJECT,
        STAGED_INTERRUPTION_SCHEMA, TAMPER_SUBJECT,
    )

    c = startup_case
    report = copy.deepcopy(c.report)
    retained = {key: report[key] for key in ('owner_records', 'observed_at', 'selection')}
    for key in ('owner_records', 'installation_ready', 'functional_recovery_qualified'):
        del report[key]
    prefix = 'generation-00000000000000000002-'
    selection = dict(current_binding_sha256='8'*64, rollback_binding_sha256='5'*64,
        selected_evidence_sha256={'application-generation-current.json': '8'*64,
            **{prefix+name+'.json': '8'*64 for name in ('intent','public-ingress-plan','helper','candidate',
                'binding','activation-intent','activation','session','selection')}})
    phase = c.context['phase']
    report.update(profile=v2.FUNCTIONAL_PROFILE, startup_evidence=retained, selection=selection,
                  observed_at=110000, cases=dict.fromkeys(v2.cases_for(v2.FUNCTIONAL_PROFILE, phase=phase), 'passed'),
                  staged_acquisition=staged_dispatch_evidence(c))
    original = (c.options['assets']/TAMPER_SUBJECT).read_bytes()
    report['pre_dispatch_tamper'] = dict(
        **_tamper_identity(c.context,c.target,c.authorization,c.receipt,c.inventory,100005,100006),
        subject=TAMPER_SUBJECT, original=base64.b64encode(original).decode(),
        changed_sha256=r.digest(_tampered_bytes(original)), digest_refused=True)
    report['proofs']['tampered-artifact-rejected'] = replay_pre_dispatch_tamper(
        report['pre_dispatch_tamper'], artifact=c.artifact, scope=report['scope'],
        context=c.context, target=c.target, authorization=c.authorization, receipt=c.receipt,
        inventory=c.inventory, before_guest_observation=c.before['started_at'])
    expected_build = _provenance_build(r.decode(c.inventory),c.report['repository'])
    subject = c.options['assets']/PROVENANCE_SUBJECT
    certificate = provenance.verify_subject(subject,Path(str(subject)+'.provenance.jsonl'),
        gh=c.options['gh'],runner=c.verifier,**expected_build)
    report['pre_dispatch_provenance'] = dict(
        **_tamper_identity(c.context,c.target,c.authorization,c.receipt,c.inventory,100006,100007,
                           schema=PROVENANCE_SCHEMA),
        subject=PROVENANCE_SUBJECT, certificate=certificate, wrong_attempt=expected_build['run_attempt']+1,
        provenance_sha256=c.artifact['subjects'][PROVENANCE_SUBJECT]['provenance_sha256'],invocation_refused=True)
    report['proofs']['wrong-provenance-rejected'] = replay_pre_dispatch_provenance(report['pre_dispatch_provenance'],
        artifact=c.artifact,scope=report['scope'],context=c.context,target=c.target,authorization=c.authorization,
        receipt=c.receipt,inventory=c.inventory,before_guest_observation=c.before['started_at'])
    report['pre_dispatch_download_interruption'] = dict(
        **_tamper_identity(c.context,c.target,c.authorization,c.receipt,c.inventory,100006,100007,
                           schema=STAGED_INTERRUPTION_SCHEMA),
        artifact_id=10, archive_bytes=65537, archive_sha256='a'*64, partial_sha256='b'*64,
        interrupted_bytes=65536, partial_mode='0600', fresh_path_verified=True)
    report['proofs']['interrupted-download-recovery'] = replay_staged_interruption(
        report['pre_dispatch_download_interruption'], artifact=c.artifact,scope=report['scope'],
        context=c.context,target=c.target,authorization=c.authorization,receipt=c.receipt,
        inventory=c.inventory,before_guest_observation=c.before['started_at'])
    report['proofs'].update({case: {} for case in v2.missing_writers(v2.FUNCTIONAL_PROFILE, phase=phase)})
    report['proofs']['existing-stack-isolation'] = {}
    report['proofs']['staged-transfer'] = replay_staged_case(report['staged_acquisition'], artifact=c.artifact,
        scope=report['scope'], context=c.context, target=c.target, authorization=c.authorization,
        receipt=c.receipt, inventory=c.inventory, pins=c.pins, observed_at=retained['observed_at'])
    case = 'browser-tls-login'
    proof, _ = typed_case(case)
    proof.update(scope=report['scope'], selection=selection, started_at=100020, completed_at=100021)
    for reference in proof['native_evidence'].values():
        reference.update({key: report['scope'][key] for key in ('installation_id','engine_id','operator_sha256','context_sha256')},
                         selection=selection, started_at=100020, completed_at=100021)
    raw = r.encode(proof)
    report['proofs'][case] = dict(name=f'installed-{case}.json', sha256=r.digest(raw), record=raw.decode())
    error = 'native proof adapter unavailable'
    active_run, completed_run = c.active, c.completed
    if mutation == 'proof':
        proof = report['proofs']['canonical-origin-routing']
        record = json.loads(proof['record'])
        record['selection'] = selection
        raw = r.encode(record)
        proof.update(record=raw.decode(), sha256=r.digest(raw))
        error = 'startup proof differs from its native owners'
    elif mutation == 'other-run':
        record = json.loads(retained['owner_records']['artifacts']['record'])
        record['context_sha256'] = 'f'*64
        raw = r.encode(record)
        retained['owner_records']['artifacts'].update(record=raw.decode(),sha256=r.digest(raw))
        error = 'artifact owner scope differs'
    elif mutation == 'future':
        retained['observed_at'] = report['observed_at'] + 1
        error = 'startup integer bound differs'
    elif mutation == 'missing-owner':
        retained['owner_records'].pop('browser')
        error = 'startup owner closure fields differ'
    elif mutation == 'substituted-staged-transfer':
        acquisition = report['staged_acquisition']
        transfer = r.decode(acquisition['transfer']['record'].encode())
        transfer['subjects']['install.sh.provenance.jsonl'] = '0'*64
        raw = r.encode(transfer)
        acquisition['transfer'].update(record=raw.decode(), sha256=r.digest(raw))
        proof = report['proofs']['staged-transfer']
        record = r.decode(proof['record'].encode())
        record['native_evidence']['staged-guest-transfer']['sha256'] = r.digest(r.encode(acquisition))
        raw = r.encode(record)
        proof.update(record=raw.decode(), sha256=r.digest(raw))
        error = 'staged transfer authority, command or verified bytes differ'
    elif mutation == 'untested-tamper':
        report['pre_dispatch_tamper']['changed_sha256'] = '0'*64
        error = 'tamper probe evidence differs'
    elif mutation == 'untested-provenance':
        report['pre_dispatch_provenance']['wrong_attempt'] += 1
        error = 'wrong provenance evidence differs'
    elif mutation in ('historical-route', 'wrong-historical-repository'):
        route = dict(full_name=r.acceptance.APPLICATION_REPOSITORY, id=int(provenance.REPOSITORY_ID))
        head = route if mutation == 'historical-route' else dict(route, id=route['id'] + 1)
        active_run = dict(c.active, repository=route, head_repository=head)
        completed_run = dict(c.completed, repository=route, head_repository=head)
        if active_signer or mutation == 'wrong-historical-repository':
            error = 'qualification run identity differs'
    if active_signer:
        with pytest.raises(ValueError,match='requires the exact active invocation'):
            v2.validate_active_functional(report,run=c.completed,**expected(c))
        for invalid in (dict(c.active, run_attempt=c.active['run_attempt']+1),
                        dict(c.active, head_sha='2'*40), dict(c.active, head_branch='staging')):
            with pytest.raises(ValueError,match='qualification run identity differs'):
                v2.validate_active_functional(report,run=invalid,**expected(c))
        with pytest.raises(ValueError,match=error):
            v2.validate_active_functional(report,run=active_run,**expected(c))
    else:
        with pytest.raises(ValueError,match='not the exact successful main invocation'):
            r.acceptance.validate(report,run=c.active,**expected(c))
        with pytest.raises(ValueError,match=error):
            r.acceptance.validate(report,run=completed_run,**expected(c))


@pytest.mark.parametrize('mode',['completed-production','active-consumption','failed-consumption','wrong-attempt','wrong-source','other-workflow','pull-request'])
def test_active_writer_and_completed_consumer_authorities_are_distinct(startup_case,mode):
    c=startup_case
    production=mode=='completed-production'
    run=copy.deepcopy(c.active if production or mode=='active-consumption' else c.completed)
    if mode=='completed-production':run=c.completed
    elif mode=='failed-consumption':run['conclusion']='failure'
    elif mode=='wrong-attempt':run['run_attempt']+=1
    elif mode=='wrong-source':run['head_sha']='e'*40
    elif mode=='other-workflow':run['path']='.github/workflows/ci.yml'
    elif mode=='pull-request':run['event']='pull_request'
    with pytest.raises(ValueError):
        (startup.validate_active_payload if production else startup.validate_completed_return)(c.report,run=run,**expected(c))


@pytest.mark.parametrize('mutation',['scope','ready','functional','challenge','root','socket','missing-pin','canary','image','container',
    'setup','validation','expiry','staging','alias','asset','brand','isolated-api','current','initial-missing'])
def test_native_owner_refuses_scope_runtime_trust_and_current_selection_substitutions(startup_case,mutation):
    c=startup_case;value=copy.deepcopy(c.before)
    if mutation=='scope':value['installation_id']=str(uuid.uuid4())
    elif mutation=='ready':value['installation_ready']=True
    elif mutation=='functional':value['functional_recovery_qualified']=True
    elif mutation=='challenge':value['request']['challenge']='not-a-sha'
    elif mutation=='root':value['runtime']['uid']=0
    elif mutation=='socket':value['runtime']['docker_host']='unix:///var/run/docker.sock'
    elif mutation=='missing-pin':value['authority']['authenticated_evidence_sha256'].pop('installer-inventory.json.sigstore.json')
    elif mutation=='canary':value['canary_evidence_sha256']['installer-controller-consumption.json']='b'*64
    elif mutation=='image':value['resources']['containers']['gateway']['image']='ghcr.io/other@sha256:'+'c'*64
    elif mutation=='container':value['services']['services']['gateway']['container_id']='a'*64
    elif mutation=='setup':value['resources']['containers']['gateway']['setup']=True
    elif mutation=='validation':value['validation']['record']+=' '
    elif mutation=='expiry':value['trust']['certificate_expires_at']=100010
    elif mutation=='staging':value['trust']['public_certificate_admission']['trust_class']='staging_test'
    elif mutation=='alias':value['page']['origin']=value['hosting']['public_origin']
    elif mutation=='asset':value['page']['assets'][1]['path']='/v1/auth/me'
    elif mutation=='brand':value['page']['app_name']=None
    elif mutation=='isolated-api':value['page']['alias_api_isolation_observed']=False
    elif mutation=='current':value['selection']['kind']='rollback'
    elif mutation=='initial-missing':value['selection']['selected_evidence_sha256']={}
    with pytest.raises(ValueError):native.native(r.encode(value),**native_expected(c))


@pytest.mark.parametrize('mutation',['cookies','session','credential-header','javascript','missing-asset','asset-body','tls','runtime',
    'native','selection','early','late','no-click','ip-click','registration','console','redirect','leaf','branding'])
def test_real_browser_adapter_refuses_missing_action_asset_session_and_public_tls_facts(startup_case,mutation):
    c=startup_case;value=copy.deepcopy(c.browser)
    if mutation=='cookies':value['observations']['ip_stored_cookies']=1
    elif mutation=='session':value['observations']['ip_session_requests']=1
    elif mutation=='credential-header':value['observations']['ip_credential_headers']=1
    elif mutation=='javascript':value['observations']['page_errors']=1
    elif mutation=='missing-asset':value['landing']['assets'].pop()
    elif mutation=='asset-body':value['landing']['assets'][0]['sha256']='0'*64
    elif mutation=='tls':value['https_errors_ignored']=True
    elif mutation=='runtime':value['runtime']['chromium_version']='unreviewed'
    elif mutation=='native':value['native_sha256']='0'*64
    elif mutation=='selection':value['selection_sha256']='0'*64
    elif mutation=='early':value['started_at']=100009
    elif mutation=='late':value['completed_at']=100163
    elif mutation=='no-click':value['actions']['sign_in']['document_requests']=[]
    elif mutation=='ip-click':value['actions']['sign_in']['document_requests'][0]['origin']=value['public_entry_origin']
    elif mutation=='registration':value['actions']['registration']=value['actions']['sign_in']
    elif mutation=='console':value['actions']['console']['document_requests'][0]['path']='/v1/auth/login'
    elif mutation=='redirect':value['actions']['sign_in']['document_requests'].append(dict(origin='https://foreign.example',path='/login',method='GET'))
    elif mutation=='leaf':value['actions']['console']['certificate_der_sha256']='0'*64
    elif mutation=='branding':value['landing']['branding_visible']=False
    with pytest.raises(ValueError):browser.validate(r.encode(value),native_raw=c.records['native_before'],native=c.before,now=100020)


@pytest.mark.parametrize('mutation',['generic-case','missing-owner','changed-native','rewritten-owner','neighbor','engine','proof-reference','extra-case'])
def test_whole_report_does_not_accept_caller_passes_or_splice_owner_windows(startup_case,mutation):
    c=startup_case;value=copy.deepcopy(c.report)
    if mutation=='generic-case':value['proofs']['ip-entry-browser']=dict(status='passed')
    elif mutation=='missing-owner':value['owner_records'].pop('native_after')
    elif mutation=='changed-native':value['owner_records']['native_after']['record']+=' '
    elif mutation=='rewritten-owner':
        native_value=copy.deepcopy(c.after);native_value['selection']['configuration_sha256']='0'*64
        raw=r.encode(native_value);value['owner_records']['native_after']=dict(record=raw.decode(),sha256=r.digest(raw))
    elif mutation=='neighbor':value['neighbor_preservation']['neighbor_data_qualified']=True
    elif mutation=='engine':value['scope']['engine_id']='foreign-engine'
    elif mutation=='proof-reference':value['proofs']['startup-runtime']['sha256']='0'*64
    elif mutation=='extra-case':value['cases']['backup-restore']='passed'
    with pytest.raises(ValueError):startup.validate_active_payload(value,run=c.active,**expected(c))


@pytest.mark.parametrize('attempt',[0,3])
def test_public_successor_evidence_pins_one_sequence_attempt_plan_and_current_selector(startup_case,attempt):
    value=copy.deepcopy(startup_case.before['selection'])
    value.update(sequence=2,attempt=attempt)
    prefix=f'generation-{2:020}'+(f'-attempt-{attempt:020}' if attempt else '')
    kinds=('intent','public-ingress-plan','helper','candidate','binding','activation-intent','activation','session','selection')
    value['selected_evidence_sha256']={prefix+'-'+kind+'.json':'5'*64 for kind in kinds}
    value['selected_evidence_sha256']['application-generation-current.json']='6'*64
    assert native.current_selection(value)==value
    for mutation in ('mixed-attempt','mixed-sequence','managed-plan','empty'):
        wrong=copy.deepcopy(value);records=wrong['selected_evidence_sha256']
        if mutation=='empty':records.clear()
        elif mutation=='managed-plan':records[prefix+'-managed-renewal-plan.json']=records.pop(prefix+'-public-ingress-plan.json')
        else:
            key=prefix+'-binding.json';new=(f'generation-{3:020}' if mutation=='mixed-sequence' else f'generation-{2:020}-attempt-{4:020}')+'-binding.json'
            records[new]=records.pop(key)
        with pytest.raises(ValueError):native.current_selection(wrong)


@pytest.mark.parametrize('mode',['typed','empty','nonzero','ready','wrong-installation'])
def test_signed_dispatch_requires_the_typed_native_owner_output_and_retains_uncertainty(startup_case,mode):
    c=startup_case;options=dict(c.options)
    value=copy.deepcopy(c.before)
    if mode=='ready':value['installation_ready']=True
    elif mode=='wrong-installation':value['installation_id']=str(uuid.uuid4())
    calls=[]
    def execute(argv,**kwargs):
        calls.append(argv)
        if 'install-candidate' in argv[-1]:
            if mode=='nonzero':raise ValueError('simulated nonzero native result')
            return b'' if mode=='empty' else r.encode(value)
        return b''
    options.update(clock=lambda:100020,verifier=c.verifier,run=execute)
    if mode=='typed':
        result=dispatch.dispatch(**options)
        assert result['schema']=='elevenid.installer-candidate-dispatch-result/v2'
        assert result['installation_ready'] is result['acceptance_report'] is False
        assert result['native_startup_observation_sha256']==r.digest(r.encode(value))
        assert (options['ledger'].parent/result['native_startup_observation_name']).read_bytes()==r.encode(value)
    else:
        with pytest.raises(ValueError):dispatch.dispatch(**options)
        assert Path(str(options['ledger'])+'.invoke.json').is_file()
        assert not Path(str(options['ledger'])+'.dispatch-result.json').exists()
    assert len(calls)==6
    with pytest.raises(FileExistsError):dispatch.dispatch(**options)
    assert len(calls)==6


def staged_dispatch_evidence(c):
    calls = []

    def execute(argv, **kwargs):
        calls.append(argv)
        return r.encode(c.before) if 'install-candidate' in argv[-1] else b''

    result = dispatch.dispatch(**dict(c.options, run=execute, verifier=c.verifier,
        clock=lambda: 100012 if len(calls) == 6 else 100008))
    ledger = c.options['ledger']
    paths = dict(transfer=Path(str(ledger)+'.staged-transfer.json'),
                 invocation=Path(str(ledger)+'.invoke.json'),
                 native_response=ledger.parent/result['native_startup_observation_name'])
    bundle = {name: dict(sha256=r.digest(path.read_bytes()), record=path.read_text())
              for name, path in paths.items()}
    bundle['guest_user'] = c.options['user']
    return bundle


@pytest.mark.parametrize('mutation', ['none', 'subject', 'command', 'guest', 'expiry', 'invocation', 'response'])
def test_staged_transfer_replays_exact_dispatch_and_typed_response(startup_case, mutation):
    from installer_acceptance_acquisition import replay_staged_case

    c = startup_case
    bundle = staged_dispatch_evidence(c)
    transfer = r.decode(bundle['transfer']['record'].encode())
    if mutation == 'guest':
        bundle['guest_user'] = 'another'
    elif mutation == 'subject':
        transfer['subjects']['install.sh.provenance.jsonl'] = '0'*64
    elif mutation == 'command':
        transfer['remote_command_sha256'] = '0'*64
    elif mutation == 'expiry':
        transfer['returned_at'] = r.decode(c.authorization)['expires_at']
    elif mutation in ('invocation', 'response'):
        key = 'invocation' if mutation == 'invocation' else 'native_response'
        bad = dict(r.decode(bundle[key]['record'].encode()), installation_id=str(uuid.uuid4()))
        raw = r.encode(bad)
        bundle[key] = dict(sha256=r.digest(raw), record=raw.decode())
        transfer[key+'_sha256'] = bundle[key]['sha256']
    raw = r.encode(transfer)
    bundle['transfer'] = dict(sha256=r.digest(raw), record=raw.decode())
    args = dict(artifact=c.artifact, scope=c.report['scope'], context=c.context, target=c.target,
                authorization=c.authorization, receipt=c.receipt, inventory=c.inventory, pins=c.pins,
                observed_at=104000 if mutation == 'expiry' else 100020)
    if mutation != 'none':
        with pytest.raises(ValueError):
            replay_staged_case(bundle, **args)
        return
    proof = replay_staged_case(bundle, **args)
    assert proof['name'] == 'installed-staged-transfer.json'
    assert r.decode(proof['record'].encode())['native_evidence']['staged-guest-transfer']['sha256'] == r.digest(r.encode(bundle))


@pytest.mark.parametrize('failure', [None, 'old-attempt', 'replaced-receipt'])
def test_runner_collects_staged_evidence_from_its_original_held_dispatch(startup_case, monkeypatch, failure):
    import installer_acceptance_acquisition as acquisition

    c = startup_case
    output = c.root/'output'
    output.mkdir(mode=0o700)
    options = dict(c.options)
    options.pop('run')
    calls = []
    workflow_queries = []
    changed = Path(str(options['ledger'])+'.staged-transfer.json')

    class Sources:
        def __init__(self, sha): assert sha == c.context['harness_source_sha']
        def check(self): pass
        def __enter__(self): return self
        def __exit__(self, *_): pass

    class Client:
        def request(self, method, path):
            assert method == 'GET' and path.endswith('/actions/runs/'+str(c.context['run_id']))
            workflow_queries.append(path)
            if failure == 'old-attempt':
                return dict(c.active, run_attempt=c.active['run_attempt']+1)
            if failure == 'replaced-receipt':
                raw = changed.read_bytes()
                saved = changed.with_suffix('.original')
                changed.rename(saved)
                put(changed, raw)
            return c.active

    def execute(argv, **kwargs):
        calls.append(argv[-1])
        if 'installer-host-probe' in argv[-1]:
            return r.encode(c.host)
        if 'install-candidate' in argv[-1]:
            return r.encode(c.before)
        if ' status --install-dir ' in argv[-1]:
            raise ValueError('synthetic post-dispatch status unavailable')
        return b''

    monkeypatch.setattr(acquisition.startup, 'HarnessSources', Sources)
    monkeypatch.setattr(dispatch, 'verified_harness_script', lambda _, name:
        (Path(__file__).resolve().parents[1]/'scripts'/name).read_text())
    options.update(output=output, verifier=c.verifier, execute=execute, startup_client=Client(),
        clock=lambda: 100012 if any('install-candidate' in call for call in calls) else 100008,
        observe_staged_acquisition=True)
    if failure:
        with pytest.raises(ValueError):
            runner.run(**options)
        assert not (output/acquisition.STAGED_NAME).exists()
    else:
        result = runner.run(**options)
        assert result['host_preflight'] == 'passed' and result['dispatch'] == 'returned_zero_unqualified'
        assert result['acceptance'] is result['installation_ready'] is False
        path = output/acquisition.STAGED_NAME
        assert path.stat().st_mode & 0o777 == 0o600
        assert r.decode(path.read_bytes())['native_response']['sha256'] == r.digest(r.encode(c.before))
        assert len(workflow_queries) == 2
    assert sum('install-candidate' in call for call in calls) == 1
    assert all('observe-acquisition' not in call for call in calls)
