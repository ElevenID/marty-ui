"""Fresh signed operator successor admission; never rewrites selected history."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

import selfhost_windows_renewal as renewal
import selfhost_windows_renewal_native as native
import verify_installer_provenance as provenance


@contextmanager
def admitted_operator(config, assets, expected, *, gh, cosign, verifier_sha256, docker_prefix,
                      runner=provenance.command):
    """Hold a separately published stable operator through its consumer action.

    The caller supplies already pinned verifier executables. Local admission
    receipts cannot substitute for fresh release/run and signature verification.
    """
    require = renewal.require
    fields = {'source_sha', 'release_tag', 'run_id', 'run_attempt', 'binary_sha256'}
    require(set(expected) in (fields, fields | {'producer_repository'}))
    producer = expected.get('producer_repository', provenance.REPOSITORY)
    require(producer in provenance.PRODUCER_REPOSITORIES)
    repository_api = f'repositories/{provenance.REPOSITORY_ID}'
    require(re.fullmatch(r'[0-9a-f]{40}', expected['source_sha'])
            and re.fullmatch(r'v\d+\.\d+\.\d+', expected['release_tag'])
            and re.fullmatch(r'[0-9a-f]{64}', expected['binary_sha256']))
    require(all(type(expected[key]) is int and expected[key] > 0 for key in ('run_id','run_attempt')))
    assets, gh, cosign = Path(assets), Path(gh), Path(cosign)
    require(assets.is_absolute() and gh.is_absolute() and cosign.is_absolute())
    require(set(verifier_sha256)=={'gh','cosign'} and all(
        type(value) is str and re.fullmatch(r'[0-9a-f]{64}',value) for value in verifier_sha256.values()))
    binary = assets/'marty-deploy-linux-amd64'
    with ExitStack() as stack:
        for name, path in (('gh',gh),('cosign',cosign)):
            verifier = stack.enter_context(renewal.hold_private_input(path, max_bytes=256*1024*1024))
            require(hashlib.sha256(verifier).hexdigest()==verifier_sha256[name])
        stack.enter_context(renewal.hold_storage_namespace(assets))
        from selfhost_windows_inputs import _held_private_input
        stack.enter_context(_held_private_input(assets, directory=True))
        payload = stack.enter_context(renewal.hold_private_input(binary, max_bytes=256*1024*1024))
        require(hashlib.sha256(payload).hexdigest() == expected['binary_sha256'])
        for suffix in ('.provenance.jsonl', '.sigstore.json'):
            stack.enter_context(renewal.hold_private_input(assets/(binary.name+suffix), max_bytes=4*1024*1024))
        published = json.loads(runner([str(gh),'api',f'{repository_api}/releases/tags/{expected["release_tag"]}']))
        require(published.get('tag_name') == expected['release_tag'] and published.get('draft') is False
                and published.get('prerelease') is False and bool(published.get('published_at')))
        if producer != provenance.REPOSITORY:
            require(published.get('immutable') is True)
        subjects = [asset for asset in published.get('assets',[]) if asset.get('name') == binary.name]
        require(len(subjects)==1 and subjects[0].get('size')==len(payload)
                and subjects[0].get('digest')=='sha256:'+expected['binary_sha256'])
        run = json.loads(runner([str(gh),'api',f'{repository_api}/actions/runs/{expected["run_id"]}/attempts/{expected["run_attempt"]}']))
        run_repository = run.get('repository')
        require(isinstance(run_repository, dict)
                and run_repository.get('id') == int(provenance.REPOSITORY_ID)
                and run_repository.get('full_name') in provenance.PRODUCER_REPOSITORIES)
        require(run.get('id')==expected['run_id'] and run.get('run_attempt')==expected['run_attempt']
                and run.get('head_sha')==expected['source_sha'] and run.get('status')=='completed'
                and run.get('conclusion')=='success' and run.get('path')=='.github/workflows/cd.yml')
        provenance.verify_subject(binary, assets/(binary.name+'.provenance.jsonl'), gh=gh,
            workflow='.github/workflows/cd.yml',source_sha=expected['source_sha'],
            run_id=expected['run_id'],run_attempt=expected['run_attempt'],cosign=cosign,
            signature_bundle=assets/(binary.name+'.sigstore.json'),runner=runner,
            producer_repository=producer)
        successor = deepcopy(config)
        successor.update(binary=str(binary),binary_sha256=expected['binary_sha256'],
                         source_sha=expected['source_sha'],release_tag=expected['release_tag'])
        native.require_recovery_capability(successor, docker_prefix)
        version = 2 if 'producer_repository' in expected else 1
        admission={'schema':f'marty.windows-recovery-operator-admission/v{version}', **expected,
                   'verifier_sha256':dict(verifier_sha256),
                   'historical_operator_sha256':config['binary_sha256']}
        from selfhost_windows_recovery_journal import checked_successor_binding
        checked_successor_binding({'native':config},{'native':successor},admission)
        yield successor, admission
