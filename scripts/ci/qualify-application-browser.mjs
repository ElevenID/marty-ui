import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants, copyFileSync, lstatSync, readFileSync, unlinkSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const tool = fileURLToPath(new URL('../../ui/scripts/application-runtime-context.mjs', import.meta.url));
const browserSchema = 'marty.application-browser-startup/v1';
const runtimeSchemas = new Set(['marty.application-runtime-container/v1', 'marty.application-image-check/v1']);
const allowedViolations = new Set(['request-failed', 'console-error-unexpected']);

function reportPath(args, option) {
  const index = args.indexOf(option);
  const file = args[index + 1] || '';
  if (index < 0 || index !== args.lastIndexOf(option) || !path.isAbsolute(file) || !file.endsWith('.json')) {
    throw new Error('Expected one absolute Application qualification report path');
  }
  return file;
}

function readReport(file) {
  const info = lstatSync(file);
  if (!info.isFile() || info.size < 1 || info.size > 1024 * 1024) return null;
  const bytes = readFileSync(file);
  return bytes.length === info.size ? { bytes, value: JSON.parse(bytes) } : null;
}

function isScriptNetworkChange(requests) {
  if (!Array.isArray(requests) || requests.length < 1 || requests.length > 2) return false;
  const scriptChanged = (entry) => entry?.disposition === 'asset' && entry.resource_type === 'script'
    && entry.error === 'net::ERR_NETWORK_CHANGED';
  const sessionAborted = (entry) => entry?.disposition === 'session-check' && entry.resource_type === 'fetch'
    && entry.error === 'net::ERR_ABORTED';
  return requests.filter(scriptChanged).length === 1
    && requests.every((entry) => scriptChanged(entry) || sessionAborted(entry));
}

function eligible(runtime, browser, bytes, browserFile) {
  const pin = runtime?.browser_startup;
  const route = browser?.failure?.route;
  return runtimeSchemas.has(runtime?.schema) && browser?.schema === browserSchema
    && runtime.status === 'failed' && browser.status === 'failed'
    && runtime.fixture === false && browser.fixture === false
    && runtime.exact_committed_source === true && browser.exact_committed_source === true
    && runtime.context_unchanged === true && browser.context_unchanged === true
    && runtime.source_commit === browser.source_commit && runtime.context_sha256 === browser.context_sha256
    && pin?.report_path === browserFile && pin?.schema === browserSchema && pin.status === 'failed'
    && pin.bytes === bytes.length && pin.sha256 === 'sha256:' + createHash('sha256').update(bytes).digest('hex')
    && runtime.cleanup?.container_removed === true && runtime.cleanup?.image_removed === true
    && pin.worker_descendants_reaped === true && browser.cleanup?.worker_descendants_reaped === true
    && browser.cleanup.browser_closed === true && browser.cleanup.chromium_exited === true
    && browser.cleanup.profile_removed === true && route?.context_closed === true
    && browser.failure.phase === 'browser-worker' && runtime.failure?.phase === 'browser-worker'
    && Array.isArray(route.violations) && route.violations.includes('request-failed')
    && route.violations.every((code) => allowedViolations.has(code))
    && isScriptNetworkChange(route.failed_requests);
}

export function qualifyBrowser(args, run = (input) => spawnSync(process.execPath, [tool, ...input], { stdio: 'inherit' })) {
  const runtimeFile = reportPath(args, '--report');
  const browserFile = reportPath(args, '--browser-report');
  if (path.resolve(runtimeFile) === path.resolve(browserFile)) throw new Error('Qualification reports must be distinct');
  const first = run(args);
  if (first.status !== 1) return first.status ?? 1;
  try {
    const runtime = readReport(runtimeFile);
    const browser = readReport(browserFile);
    if (!runtime || !browser || !eligible(runtime.value, browser.value, browser.bytes, browserFile)) return 1;
  } catch {
    return 1;
  }
  const files = [runtimeFile, browserFile];
  for (const file of files) copyFileSync(file, file.slice(0, -5) + '-first-attempt.json', constants.COPYFILE_EXCL);
  for (const file of files) unlinkSync(file);
  console.log('Retrying Application browser qualification once after a verified Chromium network change and cleanup.');
  return run(args).status ?? 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = qualifyBrowser(process.argv.slice(2));
}
