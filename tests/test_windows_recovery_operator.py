"""Successor signatures/API state are reverified under real private NTFS holds."""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name != 'nt', reason='Actual Windows private ACL and held asset leases')
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_selfhost_windows_inputs import private_fixture
import selfhost_windows_recovery_operator as recovery


@pytest.mark.parametrize('producer', [None, 'ElevenID/application'])
@pytest.mark.parametrize('fault', [None, 'draft', 'failed-run', 'source', 'unsigned', 'capability',
    'digest', 'published-digest', 'verifier', 'mutable-release', 'repository-id', 'repository-name'])
def test_operator_admission_preserves_history_and_requires_fresh_proofs(monkeypatch, fault, producer):
    with private_fixture() as (root, _):
        binary=root/'marty-deploy-linux-amd64'
        binary.write_bytes(b'PUBLIC_SYNTHETIC_OPERATOR')
        for name in ('gh','cosign'):(root/name).write_bytes(b'PUBLIC_SYNTHETIC_VERIFIER')
        verifiers={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in ('gh','cosign')}
        if fault=='verifier':verifiers['gh']='0'*64
        for suffix in ('.provenance.jsonl','.sigstore.json'):
            (root/(binary.name+suffix)).write_bytes(b'PUBLIC_SYNTHETIC_PROOF')
        expected={'source_sha':'1'*40,'release_tag':'v1.2.3','run_id':42,'run_attempt':2,
                  'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
        if producer is not None:
            expected['producer_repository'] = producer
        if fault=='digest':expected['binary_sha256']='0'*64
        original={'binary':'historical-operator','binary_sha256':'a'*64,'source_sha':'a'*40,
                  'release_tag':'v1.2.2','network':'preserved-network'}
        calls=[]
        def runner(args):
            calls.append(args)
            assert args[-1].startswith('repositories/1140864197/')
            if '/releases/' in args[-1]:
                return json.dumps({'tag_name':'v1.2.3','draft':fault=='draft','prerelease':False,
                    'immutable': fault != 'mutable-release', 'published_at':'2026-01-01T00:00:00Z','assets':[{'name':binary.name,'size':binary.stat().st_size,
                    'digest':'sha256:'+('0'*64 if fault=='published-digest' else hashlib.sha256(binary.read_bytes()).hexdigest())}]})
            return json.dumps({'id':42,'run_attempt':2,'head_sha':'0'*40 if fault=='source' else '1'*40,
                'status':'completed','conclusion':'failure' if fault=='failed-run' else 'success',
                'path':'.github/workflows/cd.yml',
                'repository': {'id': 1140864198 if fault == 'repository-id' else 1140864197,
                               'full_name': 'ElevenID/platform' if fault == 'repository-name' else 'ElevenID/application'}})
        def verify(subject,bundle,**kwargs):
            assert subject==binary and kwargs['signature_bundle']==root/(binary.name+'.sigstore.json')
            assert kwargs['source_sha']=='1'*40 and kwargs['run_id']==42 and kwargs['run_attempt']==2
            assert kwargs['producer_repository'] == (producer or 'ElevenID/marty-ui')
            calls.append('signature')
            if fault=='unsigned':raise ValueError('SYNTHETIC_SIGNATURE_REFUSAL')
        def capability(config,prefix):
            assert config['network']=='preserved-network' and config['binary']==str(binary)
            calls.append('capability')
            if fault=='capability':raise ValueError('SYNTHETIC_CAPABILITY_REFUSAL')
        monkeypatch.setattr(recovery.provenance,'verify_subject',verify)
        monkeypatch.setattr(recovery.native,'require_recovery_capability',capability)
        def admit():
            with recovery.admitted_operator(original,root,expected,gh=root/'gh',cosign=root/'cosign',
                                             verifier_sha256=verifiers,docker_prefix=[],runner=runner) as (successor,proof):
                assert successor['release_tag']=='v1.2.3'
                assert proof['historical_operator_sha256']=='a'*64
                if producer is None:
                    assert proof['schema'] == 'marty.windows-recovery-operator-admission/v1'
                    assert 'producer_repository' not in proof
                else:
                    assert proof['schema'] == 'marty.windows-recovery-operator-admission/v2'
                    assert proof['producer_repository'] == producer
        if fault and (fault != 'mutable-release' or producer is not None):
            with pytest.raises(ValueError):admit()
        else:
            admit()
            assert calls[-2:]==['signature','capability']
        assert original['release_tag']=='v1.2.2' and original['binary']=='historical-operator'
