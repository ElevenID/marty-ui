"""Public native qualification must execute the retained NTFS source cases."""
import os
from contextlib import contextmanager
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/windows-owner-source.yml'
SOURCE_CASES = {
    'test_native_install_publishes_private_source_and_refuses_overwrite',
    'test_native_source_inventory_refuses_unsafe_placement[broad-acl]',
    'test_native_source_inventory_refuses_unsafe_placement[hardlink]',
    'test_native_source_inventory_refuses_unsafe_placement[untracked-bytecode]',
    'test_native_source_inventory_refuses_unsafe_placement[junction]',
    'test_native_allocation_replacement_is_rejected_before_source_write',
    'test_native_late_source_acl_failure_preserves_pending_without_ready',
    'test_isolated_generated_runner_resolves_original_anchor_and_refuses_late_source_failure',
}
CALLER_CASES = {
    'test_isolated_caller_check_replays_original_anchor_without_runtime_or_log_writes',
    'test_isolated_caller_refuses_wrong_profile_pin_without_owner_or_log_changes',
    'test_isolated_caller_refuses_preloaded_owner_module',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[source-bytes]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[source-hardlink]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[source-extra]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[source-cache]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[source-junction]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[caller-bytes]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[caller-hardlink]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[caller-extra]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[caller-cache]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[caller-junction]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[profile-bytes]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[profile-hardlink]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[helper-bytes]',
    'test_isolated_caller_refuses_unreviewed_or_aliased_inputs[helper-hardlink]',
    'test_isolated_caller_requires_private_acl_for_every_new_input[caller]',
    'test_isolated_caller_requires_private_acl_for_every_new_input[profile]',
    'test_isolated_caller_requires_private_acl_for_every_new_input[helper]',
    'test_native_caller_log_append_preserves_prefix_and_verifies_appended_bytes',
    'test_native_caller_log_refusal_never_repairs_or_truncates_existing_bytes[partial-prefix]',
    'test_native_caller_log_refusal_never_repairs_or_truncates_existing_bytes[full-log]',
    'test_native_caller_log_refusal_never_repairs_or_truncates_existing_bytes[hardlink]',
    'test_native_caller_log_refusal_never_repairs_or_truncates_existing_bytes[broad-acl]',
    'test_native_caller_log_refusal_never_repairs_or_truncates_existing_bytes[junction]',
    'test_native_hook_journal_publishes_and_replays_exact_completed_pair',
    'test_native_hook_history_refuses_pending_or_corrupt_records_without_changes[pending]',
    'test_native_hook_history_refuses_pending_or_corrupt_records_without_changes[empty-intent]',
    'test_native_hook_history_refuses_pending_or_corrupt_records_without_changes[empty-completion]',
    'test_native_hook_history_refuses_pending_or_corrupt_records_without_changes[changed-intent]',
    'test_native_hook_history_refuses_pending_or_corrupt_records_without_changes[boolean-completion-attempt]',
    'test_native_hook_history_refuses_pending_or_corrupt_records_without_changes[unexpected-entry]',
    'test_native_hook_record_allocation_replacement_preserves_failed_evidence[intent]',
    'test_native_hook_record_allocation_replacement_preserves_failed_evidence[complete]',
    'test_native_hook_intent_survives_late_source_failure_without_completion',
    'test_native_hook_state_requires_private_exclusive_custody[lock-hardlink]',
    'test_native_hook_state_requires_private_exclusive_custody[owner-hardlink]',
    'test_native_hook_state_requires_private_exclusive_custody[owner-broad-acl]',
    'test_native_hook_state_requires_private_exclusive_custody[junction]',
    'test_native_hook_state_requires_private_exclusive_custody[held-lock]',
}
NATIVE_CASES = {('tests.test_windows_source_install_ntfs', name) for name in SOURCE_CASES}
NATIVE_CASES |= {('tests.test_windows_source_caller_ntfs', name) for name in CALLER_CASES}


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))


def native_step():
    return workflow()['jobs']['source-custody']['steps'][-1]


def test_windows_source_workflow_uses_only_public_native_synthetic_execution():
    document = workflow()
    events = document.get('on') or document[True]
    assert events == {'pull_request': {'branches-ignore': ['main']}, 'workflow_call': None}
    assert document['permissions'] == {'contents': 'read'}
    assert document['concurrency'] == {
        'group': 'windows-owner-source-${{ github.workflow }}-${{ github.event.pull_request.number || github.event.merge_group.head_sha || github.ref }}',
        'cancel-in-progress': "${{ github.event_name == 'pull_request' }}",
    }
    assert set(document['jobs']) == {'custody-scope', 'source-custody', 'custody-gate'}
    job = document['jobs']['source-custody']
    assert job['needs'] == 'custody-scope'
    assert 'github.event.repository.private == false' in job['if']
    assert "needs.custody-scope.result != 'success'" in job['if']
    assert "needs.custody-scope.outputs.result != 'unchanged'" in job['if']
    scope = document['jobs']['custody-scope']
    assert scope['runs-on'] == 'ubuntu-26.04'
    assert scope['if'] == "github.event.repository.private == false && github.event_name == 'merge_group'"
    compare = scope['steps'][-1]['run']
    assert 'git fetch --no-tags --depth=1 origin "$BASE_SHA"' in compare
    assert 'scripts/ci/check_windows_custody_scope.py "$BASE_SHA" "$GITHUB_SHA"' in compare
    assert 'git diff --quiet "$BASE_SHA" "$GITHUB_SHA" -- .github/workflows/ci.yml' in compare
    assert '--only-binary=:all: --no-deps PyYAML==6.0.3' in compare
    assert '"$compare_python" scripts/ci/check_windows_custody_scope.py' in compare
    assert job['runs-on'] == 'windows-2022' and job['timeout-minutes'] == 20
    assert job['defaults']['run']['shell'] == 'pwsh'
    assert 'permissions' not in job and 'environment' not in job
    assert not job.get('continue-on-error')
    steps = job['steps']
    assert [step['uses'] for step in steps if 'uses' in step] == [
        'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
        'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
    ]
    assert steps[0]['with'] == {'persist-credentials': False}
    assert steps[1]['with'] == {'python-version': '3.12'}
    assert all(not step.get('continue-on-error') and 'if' not in step for step in steps)
    source = WORKFLOW.read_text(encoding='utf-8')
    assert 'secrets.' not in source and 'github.token' not in source
    commands = '\n'.join(step.get('run', '') for step in steps)
    assert "assert os.name == 'nt'" in commands
    assert "assert revision == os.environ['GITHUB_SHA']" in commands
    assert "'HEAD^{tree}'" in commands and "print('Native Windows source tree:', tree)" in commands
    assert re.findall(r'\btests/[^\s`]+\.py', commands) == [
        'tests/test_windows_owner_source_bundle.py',
        'tests/test_windows_source_install.py',
        'tests/test_windows_source_caller.py',
    ]
    native_commands = native_step()['run']
    assert '[IO.DriveInfo]' in native_commands and "-ne 'NTFS'" in native_commands
    assert '$env:TMPDIR = $nativeTemp' in native_commands
    assert ('python -X faulthandler scripts/ci/run_windows_source_tests.py '
            '"--junitxml=$env:MARTY_NATIVE_EVIDENCE_REPORT"') in native_commands
    assert "if ($LASTEXITCODE -ne 0)" in native_step()['run']


@pytest.mark.parametrize(
    "event,scope_job,scope,native,accepted",
    [
        ("merge_group", "success", "unchanged", "skipped", True),
        ("merge_group", "success", "verify", "success", True),
        ("merge_group", "failure", "", "success", True),
        ("merge_group", "failure", "unchanged", "skipped", False),
        ("merge_group", "success", "verify", "skipped", False),
        ("push", "skipped", "unchanged", "skipped", False),
        ("pull_request", "skipped", "", "success", True),
    ],
)
def test_windows_custody_gate_requires_comparison_or_native(event, scope_job, scope, native, accepted):
    shell = shutil.which("bash")
    if os.name == "nt" or not shell:
        pytest.skip("Custody gate is executed by the Linux runner")
    gate = workflow()["jobs"]["custody-gate"]
    assert gate["needs"] == ["custody-scope", "source-custody"]
    command = gate["steps"][0]["run"]
    result = subprocess.run([shell, "-c", command], env={
        **os.environ, "EVENT_NAME": event, "SCOPE_JOB": scope_job,
        "SCOPE_RESULT": scope, "NATIVE_JOB": native,
    }, check=False, timeout=10)
    assert (result.returncode == 0) == accepted


def test_native_workflow_is_a_required_same_commit_protected_dependency():
    ci = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
    events = ci.get('on') or ci[True]
    assert events['pull_request']['branches'] == ['main']
    assert events['merge_group'] == {'types': ['checks_requested']}
    job = ci['jobs']['test-windows-owner-source']
    assert job == {'name': 'Windows owner source',
                   'needs': 'changes',
                   'if': "github.event.repository.private == false && (github.event_name == 'merge_group' || github.event_name == 'workflow_dispatch')",
                   'uses': './.github/workflows/windows-owner-source.yml'}
    gate = ci['jobs']['ci-gate']
    assert 'test-windows-owner-source' in gate['needs']
    assert gate['env']['WINDOWS_SOURCE_RESULT'] == '${{ needs.test-windows-owner-source.result }}'
    assert gate['env']['REPOSITORY_PRIVATE'] == '${{ github.event.repository.private }}'
    assert gate['env']['ENTRYPOINT_DOCS_ONLY'] == '${{ needs.changes.outputs.entrypoint_docs_only }}'
    assert gate['if'] == "always() && (github.event_name != 'pull_request' || github.event.pull_request.draft != true)"
    assert not gate.get('continue-on-error')
    # GitHub supplies the parent workflow name to a reusable call.
    workflow_name = '${{ github.workflow }}'
    custody = workflow()
    custody_group = custody['concurrency']['group']
    parent_group = ci['concurrency']['group'].replace(workflow_name, ci['name'])
    required_group = custody_group.replace(workflow_name, ci['name'])
    standalone_group = custody_group.replace(workflow_name, custody['name'])
    assert len({group.casefold() for group in (parent_group, required_group, standalone_group)}) == 3


@pytest.mark.parametrize('fault', [None, 'additional-case', 'missing-source', 'missing-caller', 'empty', 'skipped',
                                  'failure', 'error', 'duplicate', 'wrong-module', 'counter'])
def test_native_completion_gate_executes_and_rejects_missing_or_skipped_evidence(tmp_path, fault):
    root = ET.Element('testsuites')
    suite = ET.SubElement(root, 'testsuite', tests=str(len(NATIVE_CASES)),
                          errors='0', failures='0', skipped='0')
    for module, name in sorted(NATIVE_CASES):
        ET.SubElement(suite, 'testcase', classname=module, name=name)
    first = suite[0]
    if fault == 'additional-case':
        ET.SubElement(suite, 'testcase', classname='tests.test_windows_source_install_ntfs', name='test_future_case')
        suite.set('tests', str(len(NATIVE_CASES) + 1))
    elif fault in {'missing-source', 'missing-caller'}:
        module = ('tests.test_windows_source_install_ntfs' if fault == 'missing-source'
                  else 'tests.test_windows_source_caller_ntfs')
        suite.remove(next(case for case in suite if case.get('classname') == module))
        suite.set('tests', str(len(NATIVE_CASES) - 1))
    elif fault == 'empty':
        suite.clear()
        suite.attrib.update(tests='0', errors='0', failures='0', skipped='0')
    elif fault in {'skipped', 'failure', 'error'}:
        # Tags alone must refuse even if a counter falsely claims zero.
        ET.SubElement(first, fault)
    elif fault == 'duplicate':
        ET.SubElement(suite, 'testcase', **first.attrib)
        suite.set('tests', str(len(NATIVE_CASES) + 1))
    elif fault == 'wrong-module':
        first.set('classname', 'tests.unrelated')
    elif fault == 'counter':
        suite.set('skipped', '1')
    report = tmp_path / 'native source report.xml'
    ET.ElementTree(root).write(report, encoding='utf-8')
    code = re.search(r"@'\n(.*?)\n'@ \| python -", native_step()['run'], re.DOTALL)
    assert code is not None
    result = subprocess.run([sys.executable, '-c', code.group(1)], capture_output=True, text=True,
                            env={**os.environ, 'MARTY_NATIVE_EVIDENCE_REPORT': str(report)}, timeout=10)
    if fault in {None, 'additional-case'}:
        assert result.returncode == 0, result.stderr
        assert 'Qualified ' in result.stdout
    else:
        assert result.returncode != 0 and result.stdout == ''
        assert 'zero skips or failures' in result.stderr


def environment_probe():
    spec = importlib.util.spec_from_file_location('windows_environment_probe',
        ROOT / 'scripts/ci/probe_windows_source_environment.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_environment_probe_retains_guard_failure_and_restores_trace(monkeypatch):
    module = environment_probe()
    monkeypatch.setattr(module.ctypes, 'get_last_error', lambda: 32, raising=False)
    guard = {}
    exec(compile("def require(value):\n if not value: raise ValueError('DO_NOT_LOG_PAYLOAD')\n",
                 'selfhost_windows_inputs.py', 'exec'), guard)

    @contextmanager
    def refused():
        guard['require'](False)
        yield

    previous = sys.gettrace()
    result = module.probe('synthetic-refusal', refused())
    assert result['passed'] is False and result['error_type'] == 'ValueError'
    assert result['failed_checks'] == [{'function': 'refused', 'line': refused.__wrapped__.__code__.co_firstlineno + 2,
                                        'win32_last_error': 32}]
    assert 'DO_NOT_LOG_PAYLOAD' not in repr(result)
    assert sys.gettrace() is previous


@pytest.mark.parametrize('fault', ['process', 'timeout', 'malformed', 'non-record', 'oversized'])
def test_metadata_query_failure_returns_safe_status_without_aborting_guard_diagnostics(monkeypatch, fault):
    module = environment_probe()

    def run(*_args, **kwargs):
        assert kwargs['check'] is False and kwargs['timeout'] == 15
        if fault == 'timeout':
            raise subprocess.TimeoutExpired('DO_NOT_LOG_COMMAND', 15, stderr='DO_NOT_LOG_PAYLOAD')
        value = {'process': '', 'malformed': 'bad', 'non-record': '[]', 'oversized': ' ' * 8193}[fault]
        return subprocess.CompletedProcess([], 1 if fault == 'process' else 0,
                                           value, 'DO_NOT_LOG_PAYLOAD')

    monkeypatch.setattr(module.subprocess, 'run', run)
    result = module.fixture_metadata(Path('synthetic-root'), Path('synthetic-root/token'))
    assert result['metadata_query_succeeded'] is False
    assert result['metadata_error_type']
    assert 'DO_NOT_LOG_' not in repr(result)
