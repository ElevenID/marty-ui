import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { qualifyBrowser } from './qualify-application-browser.mjs';

function fixture(t, alter = () => {}) {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'application-browser-retry-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const runtimeFile = path.join(dir, 'runtime.json');
  const browserFile = path.join(dir, 'browser.json');
  const common = { status: 'failed', fixture: false, exact_committed_source: true,
    context_unchanged: true, source_commit: 'a'.repeat(40), context_sha256: 'context' };
  const route = { context_closed: true, violations: ['request-failed', 'console-error-unexpected'],
    failed_requests: [
      { disposition: 'asset', resource_type: 'script', error: 'net::ERR_NETWORK_CHANGED' },
      { disposition: 'session-check', resource_type: 'fetch', error: 'net::ERR_ABORTED' },
    ] };
  const browser = { ...common, schema: 'marty.application-browser-startup/v1',
    failure: { phase: 'browser-worker', route },
    cleanup: { worker_descendants_reaped: true, browser_closed: true, chromium_exited: true, profile_removed: true } };
  const runtime = { ...common, schema: 'marty.application-runtime-container/v1',
    failure: { phase: 'browser-worker' }, cleanup: { container_removed: true, image_removed: true },
    browser_startup: { report_path: browserFile, schema: browser.schema, status: 'failed',
      worker_descendants_reaped: true } };
  alter(browser, runtime);
  const bytes = Buffer.from(JSON.stringify(browser));
  runtime.browser_startup.bytes = bytes.length;
  runtime.browser_startup.sha256 ??= 'sha256:' + createHash('sha256').update(bytes).digest('hex');
  return { args: ['--report', runtimeFile, '--browser-report', browserFile], runtimeFile, browserFile, bytes, dir,
    write() { writeFileSync(browserFile, bytes); writeFileSync(runtimeFile, JSON.stringify(runtime)); } };
}

for (const second of [0, 1]) {
  test('a clean transient failure preserves both reports and returns the single retry status ' + second, (t) => {
    const f = fixture(t);
    let count = 0;
    const status = qualifyBrowser(f.args, (args) => {
      assert.deepEqual(args, f.args);
      if (++count === 1) { f.write(); return { status: 1 }; }
      assert.equal(existsSync(f.runtimeFile), false);
      assert.equal(existsSync(f.browserFile), false);
      assert.deepEqual(readFileSync(path.join(f.dir, 'browser-first-attempt.json')), f.bytes);
      assert.equal(JSON.parse(readFileSync(path.join(f.dir, 'runtime-first-attempt.json'))).status, 'failed');
      return { status: second };
    });
    assert.equal(status, second);
    assert.equal(count, 2);
  });
}

for (const [name, alter] of [
  ['a script timeout', (b) => { b.failure.route.failed_requests[0].error = 'net::ERR_TIMED_OUT'; }],
  ['an unrelated execution error', (b) => { b.failure.route.violations.push('page-error'); }],
  ['a second unexpected request', (b) => { b.failure.route.failed_requests[1].error = 'net::ERR_FAILED'; }],
  ['uncertain browser cleanup', (b) => { b.cleanup.worker_descendants_reaped = false; }],
  ['uncertain container cleanup', (_, r) => { r.cleanup.container_removed = false; }],
  ['a changed context', (b) => { b.context_unchanged = false; }],
  ['an unbound browser report', (_, r) => { r.browser_startup.sha256 = 'sha256:' + 'b'.repeat(64); }],
]) {
  test('does not retry ' + name, (t) => {
    const f = fixture(t, alter);
    let count = 0;
    assert.equal(qualifyBrowser(f.args, () => { ++count; f.write(); return { status: 1 }; }), 1);
    assert.equal(count, 1);
    assert.equal(existsSync(f.browserFile), true);
  });
}
