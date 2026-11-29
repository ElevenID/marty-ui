'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const {
  credentialLoginSelection, validateManagedLoginBinding,
  managedLoginBindingReady, requireManagedLoginBindingReady,
} = require('./managed-credential-login-readiness');

const origin = 'https://beta.elevenidllc.com';
const organizationId = '10000000-0000-4000-8000-000000000001';
const selection = { organizationId, applicationId: 'credential-login' };
function binding() {
  return {
    organization_id: organizationId, application_id: selection.applicationId,
    definition: { organization_id: organizationId,
      definition_id: '10000000-0000-4000-8000-000000000002', version: 3 },
    issuer_did: 'did:web:beta.elevenidllc.com:orgs:qualified',
    policy_configuration_digest: `sha256:${'a'.repeat(64)}`,
    account_policy: 'existing_principal_subject', enabled: true, revision: 7,
    updated_at: '2026-11-29T11:00:00Z',
  };
}
function transport({ auth = { authenticated: true }, authStatus = 200,
  selected = binding(), bindingStatus = 200, definition = null, definitionStatus = 200,
  pageOrigin = origin, rejectFetch = false } = {}) {
  const calls = [];
  const expected = binding();
  const current = definition || { id: expected.definition.definition_id, organization_id: organizationId,
    version: expected.definition.version, status: 'ACTIVE', flow_type: 'oid4vp_presentation' };
  const page = {
    url: () => `${pageOrigin}/console/org`,
    evaluate: (operation, input) => vm.runInNewContext(`(${operation.toString()})(input)`, {
      input,
      fetch: async (url, options) => {
        calls.push({ url, options });
        if (rejectFetch) throw new Error('PRIVATE_TRANSPORT_DETAIL');
        const [status, body] = url === '/v1/auth/me' ? [authStatus, auth]
          : url.startsWith('/v1/flows/application-bindings/') ? [bindingStatus, selected]
            : [definitionStatus, current];
        return { ok: status >= 200 && status < 300, status, json: async () => body };
      },
    }),
  };
  return { page, calls };
}

test('managed application selection defaults only when absent and matches the configured organization', () => {
  assert.deepEqual(credentialLoginSelection({}, organizationId), selection);
  assert.deepEqual(credentialLoginSelection({ BETA_AUDIT_ORG_ID: ` ${organizationId} `,
    CREDENTIAL_LOGIN_ORGANIZATION_ID: organizationId, MARTY_ORG_ID: 'unused-fallback',
    CREDENTIAL_LOGIN_APPLICATION_ID: 'org.login_1-2' }, 'unused-default'),
  { organizationId, applicationId: 'org.login_1-2' });
  assert.equal(credentialLoginSelection({ MARTY_ORG_ID: organizationId }, organizationId).organizationId, organizationId);
  assert.equal(credentialLoginSelection({ CREDENTIAL_LOGIN_APPLICATION_ID: 'a'.repeat(64) }, organizationId).applicationId.length, 64);
  for (const value of ['', ' ', undefined, null, 'Credential-login', '.login', '-login', '_login',
    'login/other', 'login?other', 'login\n', 'login ', 'é', 'a'.repeat(65)]) {
    assert.throws(() => credentialLoginSelection({ CREDENTIAL_LOGIN_APPLICATION_ID: value }, organizationId), /CREDENTIAL_LOGIN_APPLICATION_ID/);
  }
  for (const environment of [
    { BETA_AUDIT_ORG_ID: '' }, { BETA_AUDIT_ORG_ID: ' ' },
    { CREDENTIAL_LOGIN_ORGANIZATION_ID: '', MARTY_ORG_ID: organizationId },
    { CREDENTIAL_LOGIN_ORGANIZATION_ID: 'different' }, { MARTY_ORG_ID: '' }, { MARTY_ORG_ID: 'different' },
  ]) assert.throws(() => credentialLoginSelection(environment, organizationId), /organization|BETA_AUDIT_ORG_ID/);
});

test('readiness uses authenticated, uncached Gateway GETs and retains exact binding/definition pins', async () => {
  const fixture = transport();
  const ready = await requireManagedLoginBindingReady(fixture.page, selection, origin);
  assert.deepEqual(ready, { ...binding(), authenticatedRead: true, definitionCurrent: true });
  assert.equal(managedLoginBindingReady(ready, selection), true);
  assert.deepEqual(fixture.calls.map(call => call.url), [
    '/v1/auth/me',
    `/v1/flows/application-bindings/credential-login?organization_id=${organizationId}`,
    `/v1/flows/definitions/${binding().definition.definition_id}?organization_id=${organizationId}`,
  ]);
  for (const { options } of fixture.calls) {
    assert.equal(options.method, 'GET');
    assert.equal(options.credentials, 'include');
    assert.equal(options.redirect, 'error');
    assert.equal(options.cache, 'no-store');
    assert.equal(options.body, undefined);
  }
});

test('missing binding reports the required qualified binding without attempting migration', async () => {
  const fixture = transport({ bindingStatus: 404, selected: {
    error: 'FLOW.APPLICATION_BINDING_NOT_FOUND', detail: 'PRIVATE_SERVER_DETAIL',
  } });
  await assert.rejects(requireManagedLoginBindingReady(fixture.page, selection, origin), error => {
    assert.match(error.message, /no binding is configured/);
    assert.match(error.message, /Configure and enable a qualified organization\/application Flow binding/);
    assert.match(error.message, /holder proof/);
    assert.match(error.message, /directly disclosed issuer-signed sub/);
    assert(!error.message.includes('PRIVATE_SERVER_DETAIL'));
    return true;
  });
  assert.equal(fixture.calls.length, 2);
  assert(fixture.calls.every(call => call.options.method === 'GET'));
});

test('unauthenticated, wrong-origin and failed transports cannot qualify a binding', async () => {
  for (const options of [{ auth: { authenticated: false } }, { authStatus: 401 },
    { auth: null }, { pageOrigin: 'https://foreign.example' }, { rejectFetch: true }]) {
    const fixture = transport(options);
    await assert.rejects(requireManagedLoginBindingReady(fixture.page, selection, origin), /Managed credential sign-in prerequisite failed/);
    assert(fixture.calls.length <= 1);
  }
});

test('disabled, foreign, unpinned or malformed bindings fail before the definition read', async () => {
  const mutations = [
    row => { row.enabled = false; }, row => { row.enabled = 'true'; },
    row => { row.organization_id = 'foreign'; }, row => { row.application_id = 'other'; },
    row => { row.definition.organization_id = 'foreign'; },
    row => { row.definition.definition_id = ''; }, row => { row.definition.definition_id = 'bad\n'; },
    row => { row.definition.version = 0; }, row => { row.definition.version = -1; },
    row => { row.definition.version = '3'; }, row => { row.definition.version = 0x100000000; },
    row => { row.revision = 0; }, row => { row.revision = 1.5; },
    row => { row.revision = Number.MAX_SAFE_INTEGER + 1; },
    row => { row.account_policy = 'email'; }, row => { row.issuer_did = ''; },
    row => { row.issuer_did = 'did: '; }, row => { row.policy_configuration_digest = ''; },
    row => { row.updated_at = 'not-a-date'; }, row => { delete row.definition; },
  ];
  for (const change of mutations) {
    const selected = binding(); change(selected);
    assert.throws(() => validateManagedLoginBinding(selected, selection), /scope or pinned definition\/revision is invalid/);
    const fixture = transport({ selected });
    await assert.rejects(requireManagedLoginBindingReady(fixture.page, selection, origin));
    assert.equal(fixture.calls.length, 2);
  }
});

test('stale, paused, foreign or missing pinned definitions fail without policy edits or login start', async () => {
  const current = { id: binding().definition.definition_id, organization_id: organizationId,
    version: binding().definition.version, status: 'ACTIVE', flow_type: 'oid4vp_presentation' };
  for (const patch of [{ version: 4 }, { organization_id: 'foreign' }, { id: 'other' },
    { status: 'PAUSED' }, { flow_type: 'custom' }, { version: '3' }]) {
    const fixture = transport({ definition: { ...current, ...patch } });
    await assert.rejects(requireManagedLoginBindingReady(fixture.page, selection, origin), /pinned definition is missing, stale/);
    assert.equal(fixture.calls.length, 3);
    assert(fixture.calls.every(call => call.options.method === 'GET'));
  }
  await assert.rejects(requireManagedLoginBindingReady(transport({ definitionStatus: 404 }).page, selection, origin), /pinned definition/);
});

test('summary prerequisite refuses absent authentication, current-definition evidence or expected scope', () => {
  const ready = { ...binding(), authenticatedRead: true, definitionCurrent: true };
  for (const row of [null, binding(), { ...ready, authenticatedRead: false },
    { ...ready, definitionCurrent: false }, { ...ready, revision: 0 }]) {
    assert.equal(managedLoginBindingReady(row, selection), false);
  }
  assert.equal(managedLoginBindingReady(ready, undefined), false);
  assert.equal(managedLoginBindingReady(ready, { ...selection, organizationId: 'foreign' }), false);
  assert.equal(managedLoginBindingReady(ready, { ...selection, applicationId: 'other' }), false);
});

function qualificationDriver(environment = {}) {
  const calls = [], reports = [];
  const fixture = transport({ bindingStatus: 404, selected: { error: 'FLOW.APPLICATION_BINDING_NOT_FOUND' } });
  const adminContext = {
    newPage: async () => fixture.page,
    cookies: async () => [{ name: 'sessionId', value: 'PRIVATE_ORIGINAL_OPERATOR_COOKIE' }],
    request: {
      post: async url => {
        assert.equal(url, `${origin}/v1/auth/logout`); calls.push('operator-logout');
        return { status: () => 302 };
      },
      get: async (url, options) => {
        assert.equal(url, `${origin}/v1/auth/me`);
        assert.equal(options.headers.Cookie, 'sessionId=PRIVATE_ORIGINAL_OPERATOR_COOKIE');
        calls.push('original-operator-cookie-denied');
        return { status: () => 200, json: async () => ({ authenticated: false }) };
      },
    },
    close: async () => calls.push('operator-context-closed'),
  };
  const forbidden = async () => { calls.push('FORBIDDEN_BADGE_EFFECT'); throw new Error('Badge work must not start'); };
  const browser = { newContext: async () => {
    calls.push('operator-context');
    assert.equal(calls.filter(value => value === 'operator-context').length, 1);
    return adminContext;
  }, close: async () => calls.push('browser-closed') };
  const process = { env: { BETA_AUDIT_ORG_ID: organizationId, ...environment }, argv: [] };
  const dependencies = {
    fs: { writeFileSync: (filename, value) => {
      assert(filename.endsWith('/report.json'));
      reports.push(JSON.parse(value));
    } }, path, 'node:assert/strict': assert,
    './beta-demo-resource-helpers': {},
    './managed-credential-login-readiness': require('./managed-credential-login-readiness'),
    './beta-credential-contract': require('./beta-credential-contract'),
    './audit-beta-credential-lifecycle': { login: async () => calls.push('operator-login') },
    './demo-owned-membership': { createOwnedMembership: forbidden },
    './demo-wallet-session': { acquireWalletSession: forbidden },
    '@playwright/test': { chromium: { launch: async () => { calls.push('browser-launch'); return browser; } } },
    './verify-beta-waltid-acceptance': { loadEnvFile: () => {}, redact: value => value,
      collectBetaOffer: forbidden },
    './demo-recording': { createArtifactDir: () => { calls.push('artifacts'); return '/unused/test-artifacts'; } },
    './local-ui-candidate': { resolveUiCandidateDist: () => null },
  };
  const source = fs.readFileSync(path.join(__dirname, 'verify-beta-credential-login.js'), 'utf8');
  const run = vm.runInNewContext(`${source}\nrunCredentialLogin`, {
    require: name => dependencies[name] || {}, module: { exports: {} },
    __dirname, process, URL, Buffer, console: { log: () => {} }, setTimeout, clearTimeout,
  });
  return { run, calls, reports, process, fixture };
}

test('actual beta runner refuses a missing binding before wallet, offer or badge actions and retires its operator session', async () => {
  const driver = qualificationDriver();
  await driver.run();
  assert.equal(driver.process.exitCode, 1);
  assert.equal(driver.reports.length, 1);
  const report = driver.reports[0];
  assert.equal(report.engineeringReady, false);
  assert.equal(report.releaseReady, false);
  assert.equal(report.badge, undefined);
  assert.equal(report.managedBinding, undefined);
  assert.match(report.error, /no binding is configured/);
  assert.match(report.error, /Configure and enable a qualified/);
  assert(!JSON.stringify(report).includes('PRIVATE_ORIGINAL_OPERATOR_COOKIE'));
  assert(!driver.calls.includes('FORBIDDEN_BADGE_EFFECT'));
  assert.deepEqual(driver.calls, ['artifacts', 'browser-launch', 'operator-context', 'operator-login',
    'operator-logout', 'original-operator-cookie-denied', 'operator-context-closed', 'browser-closed']);
  assert.equal(driver.fixture.calls.length, 2);
});

test('actual beta runner rejects an explicitly blank application before artifacts, browser or service actions', async () => {
  const driver = qualificationDriver({ CREDENTIAL_LOGIN_APPLICATION_ID: '' });
  await assert.rejects(driver.run(), /CREDENTIAL_LOGIN_APPLICATION_ID/);
  assert.deepEqual(driver.calls, []);
  assert.deepEqual(driver.fixture.calls, []);
  assert.deepEqual(driver.reports, []);
});
