'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { options, qualify } = require('./run-public-console-login.cjs');

const WEBSITE = 'https://website.example.invalid/login?next=%2Fconsole';
const CONSOLE = 'https://console.example.invalid';
const API = 'https://api.example.invalid';
const COMPANION = 'https://authorize.example.invalid';
const SHA = 'a'.repeat(40);
const PRIVATE = 'DO_NOT_RETAIN_CALLBACK_OR_API_DATA';

function input(output = '/private/new-run', overrides = {}) {
  return Object.entries({
    'website-login-url': WEBSITE, 'console-origin': CONSOLE, 'api-origin': API,
    'companion-origin': COMPANION, 'user-id': 'test-user', email: 'test@example.invalid',
    'organization-id': 'test-org', 'console-source-sha': SHA, 'output-dir': output, ...overrides,
  }).flatMap(([name, value]) => ['--' + name, value]);
}

test('requires distinct HTTPS origins and the website console login link', () => {
  assert.equal(options(input()).timeout, 300);
  assert.throws(() => options([...input(), '--api-origin', API]), { message: 'duplicate_argument' });
  for (const invalid of [
    { 'api-origin': CONSOLE },
    { 'console-origin': CONSOLE + '/' },
    { 'companion-origin': 'https://name:secret@authorize.example.invalid' },
    { 'website-login-url': WEBSITE + '&token=' + PRIVATE },
    { 'organization-id': '../test-org' },
    { 'console-source-sha': 'main' },
  ]) assert.throws(() => options(input(undefined, invalid)));
});

function fakeBrowser(cfg, faults) {
  const frame = {};
  let authenticated = false;
  let closed = 0;
  const redirect = { url: () => WEBSITE, redirectedFrom: () => null };
  const callback = (url, method, status, location, origin) => ({
    url: () => url, status: () => status, headers: () => ({ location }),
    request: () => ({ method: () => method, frame: () => frame, isNavigationRequest: () => true,
      allHeaders: async () => ({ origin, cookie: PRIVATE }), postData: () => assert.fail('read callback body') }),
  });
  const page = {
    mainFrame: () => frame,
    goto: async url => {
      assert.equal(url, WEBSITE);
      return { url: () => CONSOLE + '/login?next=%2Fconsole', status: () => 200,
        request: () => ({ redirectedFrom: () => faults.missingHandoff ? null : redirect }) };
    },
    waitForResponse: async predicate => {
      assert.equal(await predicate(callback(API + '/v1/auth/login', 'GET', 302)), false);
      assert.equal(await predicate(callback(API + '/v1/auth/callback', faults.getCallback ? 'GET' : 'POST', 303,
        faults.missingLocation ? undefined : CONSOLE + '/console',
        faults.wrongCallbackOrigin ? 'https://foreign.example.invalid' : COMPANION)), true);
      authenticated = true;
    },
    waitForURL: async predicate => {
      assert.equal(predicate(new URL(CONSOLE + '/console/org')), true);
      assert.equal(predicate(new URL(CONSOLE + '/console/org/setup')), false);
      assert.equal(predicate(new URL(API + '/console/org')), false);
    },
    reload: async opts => {
      assert.deepEqual(opts, { waitUntil: 'domcontentloaded', timeout: 30000 });
      return {
        url: () => CONSOLE + (faults.protectedRedirect ? '/login' : '/console/org'),
        status: () => faults.protectedGatewayError ? 502 : 200,
        headers: () => ({ 'content-type': faults.nonHtmlConsole ? 'application/json' : 'text/html; charset=utf-8' }),
      };
    },
    getByTestId: id => {
      assert.equal(id, 'console.dashboard.page');
      return { getByRole: (role, options) => {
        assert.equal(role, 'heading');
        assert.deepEqual(options, { level: 1 });
        return { waitFor: async options => {
          assert.deepEqual(options, { state: 'visible', timeout: 30000 });
          if (faults.missingDashboard) throw new Error(PRIVATE);
        } };
      } };
    },
    url: () => CONSOLE + (faults.leftDashboard ? '/login' : '/console/org'),
    evaluate: async (read, args) => {
      const priorFetch = globalThis.fetch;
      const priorLocation = globalThis.location;
      globalThis.location = new URL(CONSOLE);
      globalThis.fetch = async (url, opts) => {
        assert.equal(opts.credentials, 'include');
        assert.equal(opts.redirect, 'error');
        assert.equal(opts.cache, 'no-store');
        const json = (body, status = 200) => new Response(JSON.stringify(body),
          { status, headers: { 'Content-Type': 'application/json' } });
        if (url === CONSOLE + '/marty-web-routes.json') {
          return json({ schema: 'marty.application-web-compatibility/v1',
            surface: faults.wrongSurface ? 'website' : 'application',
            source_sha: faults.wrongSource || (authenticated && faults.changedConsoleSource) ? 'b'.repeat(40) : SHA });
        }
        if (url === API + '/v1/auth/me') {
          return authenticated ? json({ authenticated: true, user:
            { id: cfg['user-id'], email: faults.wrongAccount ? 'foreign@example.invalid' : cfg.email, other: PRIVATE } })
            : json({ authenticated: false });
        }
        if (url === API + '/v1/organizations/mine') return json([{ id: cfg['organization-id'] }]);
        if (url === API + '/v1/organizations/' + cfg['organization-id']) {
          if (!authenticated && !faults.anonymousDetailReadable) return new Response(null, { status: 401 });
          return json({ id: faults.wrongOrganization ? 'foreign-org' : cfg['organization-id'], details: PRIVATE });
        }
        throw new Error(PRIVATE);
      };
      try { return await read(args); } finally {
        globalThis.fetch = priorFetch;
        if (priorLocation === undefined) delete globalThis.location;
        else globalThis.location = priorLocation;
      }
    },
  };
  return {
    playwright: { chromium: { launch: async opts => {
      assert.deepEqual(opts, { headless: false });
      return {
        newContext: async context => {
          assert.deepEqual(context, { ignoreHTTPSErrors: false, serviceWorkers: 'block' });
          return { newPage: async () => page, close: async () => { closed++; } };
        },
        close: async () => {
          closed++;
          if (faults.failedCleanup) throw new Error(PRIVATE);
        },
      };
    } } },
    get closed() { return closed; },
  };
}

for (const [fault, expectedStage] of [
  [null, undefined],
  ['missingHandoff', 'website_handoff'],
  ['wrongSource', 'console_source'],
  ['wrongSurface', 'console_source'],
  ['anonymousDetailReadable', 'anonymous_baseline'],
  ['getCallback', 'native_callback'],
  ['wrongCallbackOrigin', 'native_callback'],
  ['missingLocation', 'native_callback'],
  ['protectedGatewayError', 'protected_console'],
  ['protectedRedirect', 'protected_console'],
  ['nonHtmlConsole', 'protected_console'],
  ['missingDashboard', 'protected_console'],
  ['leftDashboard', 'protected_console'],
  ['wrongAccount', 'protected_console'],
  ['wrongOrganization', 'protected_console'],
  ['changedConsoleSource', 'post_login_console_source'],
  ['failedCleanup', 'cleanup'],
]) {
  test(fault ? 'stops at ' + fault : 'verifies browser handoff, native callback, account and protected organization', async t => {
    const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'public-console-browser-test-'));
    t.after(() => fs.rmSync(temporary, { recursive: true, force: true }));
    const cfg = options(input(path.join(temporary, 'run')));
    const fixture = fakeBrowser(cfg, fault ? { [fault]: true } : {});
    const result = await qualify(cfg, fixture.playwright);
    assert.equal(result.result, fault ? 'stopped' : 'passed');
    assert.equal(result.stage, expectedStage);
    assert.equal(fixture.closed, 2);
    if (!fault) {
      assert.equal(result.observedConsoleSourceSha, SHA);
      assert.equal(result.postLoginConsoleSourceSha, SHA);
      assert.equal(result.protectedConsoleDocumentStatus, 200);
      for (const field of ['websiteHandoffVerified', 'consoleSourceVerified', 'anonymousDenied',
        'nativeCallbackVerified', 'authenticatedSessionVerified', 'protectedConsoleRendered',
        'protectedConsoleVerified']) assert.equal(result[field], true);
    }
    if (fault === 'changedConsoleSource') {
      assert.equal(result.protectedConsoleRendered, true);
      assert.equal(result.authenticatedSessionVerified, true);
      assert.equal(result.consoleSourceVerified, false);
      assert.equal(result.protectedConsoleVerified, false);
    }
    assert.deepEqual(fs.readdirSync(cfg['output-dir']), ['receipt.json']);
    const publicBytes = fs.readFileSync(path.join(cfg['output-dir'], 'receipt.json'), 'utf-8');
    assert(!publicBytes.includes(PRIVATE));
    assert(!publicBytes.includes(cfg.email));
    assert.deepEqual(JSON.parse(publicBytes), result);
  });
}
