#!/usr/bin/env node
'use strict';

// The operator enters credentials and completes MFA in the isolated browser.
// This runner never reads the native callback body or saves session state.
const path = require('node:path');
const { parseArgs } = require('node:util');
const { randomUUID, createHash } = require('node:crypto');
const { QualificationError, anonymous, identity, membership, prepareOutput } =
  require('./run-external-oidc-login.cjs');

function check(value, code) { if (!value) throw new QualificationError(code); }

function https(value) {
  const url = new URL(value);
  check(url.protocol === 'https:' && !url.username && !url.password && !url.hash
    && url.href.length <= 2048, 'invalid_https_url');
  return url;
}

function options(argv) {
  const required = ['website-login-url', 'console-origin', 'api-origin', 'companion-origin',
    'user-id', 'email', 'organization-id', 'console-source-sha',
    'console-marker-sha256', 'console-marker-bytes', 'output-dir'];
  const { values: cfg, tokens } = parseArgs({ args: argv, tokens: true, options: Object.fromEntries(
    [...required, 'timeout-seconds'].map(key => [key, { type: 'string' }])) });
  check(new Set(tokens.map(token => token.name)).size === tokens.length, 'duplicate_argument');
  check(required.every(key => typeof cfg[key] === 'string' && cfg[key].length > 0
    && cfg[key].length <= 2048 && cfg[key].trim() === cfg[key] && !/[\u0000-\u001f\u007f]/.test(cfg[key])),
  'required_argument_missing');
  const origins = ['console-origin', 'api-origin', 'companion-origin'].map(key => {
    check(https(cfg[key]).origin === cfg[key], 'exact_origin_required');
    return cfg[key];
  });
  const website = https(cfg['website-login-url']);
  check(website.href === cfg['website-login-url'] && website.pathname === '/login'
    && website.searchParams.size === 1 && website.searchParams.get('next') === '/console'
    && !origins.includes(website.origin) && new Set(origins).size === origins.length, 'distinct_public_origins_required');
  check(/^[a-f0-9]{40}$/.test(cfg['console-source-sha']), 'console_source_sha_required');
  check(/^sha256:[a-f0-9]{64}$/.test(cfg['console-marker-sha256']), 'invalid_console_marker_digest');
  check(/^[1-9][0-9]{0,5}$/.test(cfg['console-marker-bytes'])
    && Number(cfg['console-marker-bytes']) <= 262144, 'invalid_console_marker_size');
  cfg['console-marker-bytes'] = Number(cfg['console-marker-bytes']);
  check(/^[a-zA-Z0-9_-]{1,128}$/.test(cfg['organization-id']), 'invalid_organization_id');
  check(path.isAbsolute(cfg['output-dir']) && path.resolve(cfg['output-dir']) === cfg['output-dir'],
    'absolute_output_directory_required');
  cfg.timeout = Number(cfg['timeout-seconds'] ?? '300');
  check(/^[0-9]+$/.test(cfg['timeout-seconds'] ?? '300') && cfg.timeout >= 30 && cfg.timeout <= 900,
    'invalid_timeout');
  check(process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0' && !process.env.DEBUG
    && !process.env.PWDEBUG && !process.env.PW_TEST_CONNECT_WS_ENDPOINT, 'unsafe_runtime_environment');
  return cfg;
}

function redirectSource(request, start) {
  for (let previous = request.redirectedFrom(); previous; previous = previous.redirectedFrom()) {
    if (previous.url() === start) return true;
  }
  return false;
}

function observeNativeCallback(page, cfg) {
  let loginStarted = false;
  return page.waitForResponse(async response => {
    const request = response.request();
    const url = new URL(response.url());
    if (url.origin !== cfg['api-origin'] || !request.isNavigationRequest() || request.frame() !== page.mainFrame()) {
      return false;
    }
    if (url.pathname === '/v1/auth/login') {
      check(!loginStarted && request.method() === 'GET' && [302, 303].includes(response.status()),
        'login_start_failed');
      loginStarted = true;
      return false;
    }
    if (url.pathname !== '/v1/auth/callback') return false;
    check(loginStarted && request.method() === 'POST' && url.search === ''
      && (await request.allHeaders()).origin === cfg['companion-origin'], 'native_callback_request_mismatch');
    check(response.status() === 303, 'native_callback_failed');
    const location = response.headers().location;
    check(typeof location === 'string' && location.length > 0, 'native_callback_return_missing');
    const target = https(new URL(location, url.origin).href);
    check(target.origin === cfg['console-origin'] && !target.searchParams.has('auth_error')
      && !target.searchParams.has('error') && target.pathname !== '/login', 'native_callback_return_mismatch');
    return true;
  }, { timeout: cfg.timeout * 1000 });
}

async function browserRead(page, consoleOrigin, url, { captureDigest = false } = {}) {
  return page.evaluate(async ({ origin, target, captureDigest }) => {
    if (location.origin !== origin) throw new Error('console origin changed');
    const response = await fetch(target, { credentials: 'include', redirect: 'error', cache: 'no-store',
      signal: AbortSignal.timeout(15000), headers: { Accept: 'application/json' } });
    if (response.status === 401) return { status: 401 };
    if (response.status !== 200 || !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) {
      throw new Error('application did not return JSON');
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8', { fatal: true });
    let size = 0;
    let body = '';
    const chunks = [];
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 262144) throw new Error('application response exceeded bound');
        body += decoder.decode(value, { stream: true });
        if (captureDigest) chunks.push(value);
      }
      body += decoder.decode();
      const result = { status: 200, body: JSON.parse(body) };
      if (captureDigest) {
        const bytes = new Uint8Array(size);
        let offset = 0;
        for (const chunk of chunks) {
          bytes.set(chunk, offset);
          offset += chunk.byteLength;
        }
        const hash = await crypto.subtle.digest('SHA-256', bytes);
        const hex = Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('');
        result.observation = { bytes: size, sha256: 'sha256:' + hex };
      }
      return result;
    } finally { await reader.cancel(); }
  }, { origin: consoleOrigin, target: url, captureDigest });
}

async function qualify(cfg, playwright, notify = () => {}) {
  const write = prepareOutput(cfg['output-dir']);
  const receipt = {
    schema: 'elevenid.public-console-browser-qualification/v2', runId: randomUUID(), result: 'stopped',
    startedAt: new Date().toISOString(), websiteOrigin: https(cfg['website-login-url']).origin,
    consoleOrigin: cfg['console-origin'], apiOrigin: cfg['api-origin'], companionOrigin: cfg['companion-origin'],
    expectedIdentitySha256: createHash('sha256')
      .update(JSON.stringify([cfg.email, cfg['user-id'], cfg['organization-id']])).digest('hex'),
    websiteHandoffVerified: false, consoleSourceVerified: false, consoleMarkerVerified: false, anonymousDenied: false,
    nativeCallbackVerified: false, authenticatedSessionVerified: false, protectedConsoleVerified: false,
  };
  let stage = 'browser_launch';
  let browser;
  let context;
  try {
    browser = await playwright.chromium.launch({ headless: false });
    context = await browser.newContext({ ignoreHTTPSErrors: false, serviceWorkers: 'block' });
    const page = await context.newPage();
    const consoleOrigin = cfg['console-origin'];
    const api = cfg['api-origin'];
    const detail = '/v1/organizations/' + encodeURIComponent(cfg['organization-id']);
    const read = (origin, route) => browserRead(page, consoleOrigin, origin + route);
    stage = 'website_handoff';
    const entry = await page.goto(cfg['website-login-url'], { waitUntil: 'domcontentloaded', timeout: 30000 });
    const target = https(entry?.url());
    check(entry.status() === 200 && target.origin === consoleOrigin && target.pathname === '/login'
      && target.search === https(cfg['website-login-url']).search
      && redirectSource(entry.request(), cfg['website-login-url']), 'website_handoff_mismatch');
    receipt.websiteHandoffVerified = true;
    stage = 'console_source';
    const marker = await browserRead(page, consoleOrigin, consoleOrigin + '/marty-web-routes.json',
      { captureDigest: true });
    check(marker.status === 200 && marker.body?.schema === 'marty.application-web-compatibility/v1'
      && marker.body.source_sha === cfg['console-source-sha'], 'console_source_mismatch');
    receipt.observedConsoleSourceSha = marker.body.source_sha;
    receipt.consoleSourceVerified = true;
    check(marker.observation?.bytes === cfg['console-marker-bytes']
      && marker.observation?.sha256 === cfg['console-marker-sha256'], 'console_marker_mismatch');
    receipt.observedConsoleMarker = marker.observation;
    receipt.consoleMarkerVerified = true;
    stage = 'anonymous_baseline';
    const before = await read(api, '/v1/auth/me');
    anonymous(before.status === 401 ? { authenticated: false } : before.body);
    check((await read(api, detail)).status === 401, 'anonymous_organization_must_be_denied');
    receipt.anonymousDenied = true;
    stage = 'native_callback';
    const callback = observeNativeCallback(page, cfg);
    notify({ event: 'complete_login_in_isolated_test_browser' });
    await callback;
    receipt.nativeCallbackVerified = true;
    stage = 'protected_console';
    await page.waitForURL(url => url.origin === consoleOrigin && url.pathname === '/console/org',
      { timeout: cfg.timeout * 1000, waitUntil: 'domcontentloaded' });
    const account = await read(api, '/v1/auth/me');
    check(account.status === 200, 'authenticated_session_required');
    identity(account.body, cfg);
    receipt.authenticatedSessionVerified = true;
    const organizations = await read(api, '/v1/organizations/mine');
    check(organizations.status === 200, 'authenticated_membership_required');
    membership(organizations.body, cfg);
    const organization = await read(api, detail);
    check(organization.status === 200 && organization.body?.id === cfg['organization-id'],
      'authorized_organization_detail_required');
    receipt.protectedConsoleVerified = true;
    receipt.result = 'passed';
  } catch (error) {
    receipt.stage = stage;
    receipt.code = error instanceof QualificationError ? error.code : 'qualification_step_failed';
  } finally {
    for (const resource of [context, browser]) {
      if (!resource) continue;
      try { await resource.close(); } catch {
        receipt.result = 'stopped'; receipt.stage = 'cleanup'; receipt.code = 'browser_cleanup_failed';
      }
    }
  }
  receipt.finishedAt = new Date().toISOString();
  write('receipt.json', receipt);
  return receipt;
}

async function main(argv) {
  if (argv.length === 1 && argv[0] === '--help') {
    process.stdout.write('Usage: node tests/scripts/run-public-console-login.cjs\n'
      + '  --website-login-url URL --console-origin ORIGIN --api-origin ORIGIN --companion-origin ORIGIN\n'
      + '  --email EXPECTED_EMAIL --user-id EXPECTED_MARTY_ID --organization-id EXPECTED_ORG_ID\n'
      + '  --console-source-sha EXACT_COMMIT --console-marker-sha256 SHA256_DIGEST --console-marker-bytes BYTES\n'
      + '  --output-dir NEW_ABSOLUTE_DIRECTORY [--timeout-seconds 30..900]\n'
      + 'Complete sign-in in the isolated browser when prompted.\n');
    return;
  }
  const cfg = options(argv);
  const result = await qualify(cfg, require('@playwright/test'),
    value => process.stdout.write(JSON.stringify(value) + '\n'));
  process.stdout.write(JSON.stringify(result) + '\n');
  if (result.result !== 'passed') process.exitCode = 1;
}

if (require.main === module) main(process.argv.slice(2)).catch(error => {
  process.stdout.write(JSON.stringify({ result: 'stopped', code:
    error instanceof QualificationError ? error.code : 'qualification_setup_failed' }) + '\n');
  process.exitCode = 1;
});
module.exports = { options, observeNativeCallback, browserRead, qualify };
