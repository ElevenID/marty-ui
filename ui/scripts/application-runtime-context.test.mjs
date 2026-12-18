import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync,
  rmSync, symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { APPLICATION_RETAINED_PUBLIC_FILES, APPLICATION_RESOURCE_MIME_TYPES } from './application-public-assets.mjs';
import {
  APPLICATION_RELEASE_IMAGE, APPLICATION_RUNTIME_BASE_IMAGE, APPLICATION_RUNTIME_INPUTS, checkApplicationRuntimeContainer,
  createApplicationRuntimeContext, expectedDefaultRuntimeBytes, validateApplicationRuntimeContext, runApplicationBrowserProcess,
  verifyApplicationBrowserResult,
} from './application-runtime-context.mjs';
import { APPLICATION_BROWSER_ROUTES } from './application-browser-startup.mjs';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const execFileAsync = promisify(execFile);
const COMMIT = 'a'.repeat(40);
const SDK = 'assets/marty_api_client_bg-fixture.wasm';
function digest(bytes) { return `sha256:${createHash('sha256').update(bytes).digest('hex')}`; }
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function write(root, relative, bytes, mode = 0o644) {
  const target = path.join(root, relative);
  mkdirSync(path.dirname(target), { recursive: true, mode: 0o755 });
  writeFileSync(target, bytes);
  chmodSync(target, mode);
}
function files(root, relative = '') {
  return readdirSync(path.join(root, relative), { withFileTypes: true }).flatMap((entry) => {
    const name = relative ? `${relative}/${entry.name}` : entry.name;
    return entry.isDirectory() ? files(root, name) : [name];
  }).sort();
}
function record(root, relative) {
  const bytes = readFileSync(path.join(root, relative));
  return { path: relative, bytes: bytes.length, sha256: digest(bytes), mode: lstatSync(path.join(root, relative)).mode & 0o777 };
}
function byteRecord({ path: name, bytes, sha256 }) { return { path: name, bytes, sha256 }; }
function fixture(t, marker = COMMIT) {
  const temporary = mkdtempSync(path.join(os.tmpdir(), 'marty-runtime-context-'));
  t.after(() => rmSync(temporary, { recursive: true, force: true }));
  const sourceRoot = path.join(temporary, 'source');
  const outputRoot = path.join(temporary, 'output');
  mkdirSync(sourceRoot);
  mkdirSync(outputRoot);
  for (const input of APPLICATION_RUNTIME_INPUTS) write(sourceRoot, input.path, readFileSync(path.join(ROOT, input.path)));
  for (const name of APPLICATION_RETAINED_PUBLIC_FILES) write(outputRoot, name, readFileSync(path.join(ROOT, 'ui/public', name)), 0o600);
  const html = '<!doctype html><html><head><meta name="google-site-verification" content="old"></head><body>Application</body></html>\n';
  write(outputRoot, 'index.html', html);
  write(outputRoot, 'console/index.html', html);
  write(outputRoot, 'assets/application.js', 'export const application = true;\n');
  write(outputRoot, 'assets/application.css', 'body { color: black; }\n');
  write(outputRoot, SDK, Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]));
  write(outputRoot, 'marty-web-routes.json', JSON.stringify({ schema: 'marty.application-web-compatibility/v1',
    surface: 'application', source_sha: marker, route_contract: { version: 1, sha256: `sha256:${'b'.repeat(64)}` } }));
  const outputFiles = files(outputRoot).map((name) => record(outputRoot, name));
  const publicResources = APPLICATION_RETAINED_PUBLIC_FILES.map((name) => byteRecord(record(outputRoot, name)));
  const outputInventory = { files: outputFiles, inventory_sha256: digest(canonical(outputFiles)), public_resources: publicResources };
  const resourceResult = { schema: 'marty.application-resource-smoke/v1', status: 'passed',
    public_resources: publicResources,
    served_resources: outputFiles.filter((item) => item.path !== 'marty-web-routes.json').map((item) => ({
      ...byteRecord(item), content_type: APPLICATION_RESOURCE_MIME_TYPES[path.extname(item.path)][0], status: 200,
    })), preview: { host: '127.0.0.1', port: 12345, closed: true },
    qualification: { resources_served: true, locale_fallback_observed: true, browser_startup_observed: false,
      host_deployment_tested: false, oidc_journey_tested: false } };
  return { temporary, sourceRoot, outputRoot, destination: path.join(temporary, 'context'),
    sourceCommit: COMMIT, outputInventory, resourceResult };
}

test('closed runtime context preserves bytes and records all public mode conversions', (t) => {
  const input = fixture(t);
  const created = createApplicationRuntimeContext(input);
  const checked = validateApplicationRuntimeContext(input.destination);
  assert.equal(created.manifest_sha256, checked.manifest_sha256);
  assert.equal(created.base_image, APPLICATION_RUNTIME_BASE_IMAGE);
  assert.equal(created.exact_committed_source, true);
  assert.equal(created.effective_source_sha, COMMIT);
  for (const name of APPLICATION_RETAINED_PUBLIC_FILES) {
    const original = record(input.outputRoot, name);
    const packaged = record(input.destination, `html/${name}`);
    assert.equal(original.mode, 0o600);
    assert.equal(packaged.mode, 0o644);
    assert.equal(packaged.sha256, original.sha256);
    assert.deepEqual(created.mode_transformations.find((item) => item.path === `html/${name}`),
      { path: `html/${name}`, source_mode: 0o600, packaged_mode: 0o644 });
  }
  for (const name of ['scripts/ui-production-start.sh', 'scripts/load-secrets-env.sh']) {
    assert.equal(record(input.destination, name).mode, 0o755);
    assert.deepEqual(readFileSync(path.join(input.destination, name)), readFileSync(path.join(ROOT, name)));
  }
  assert.deepEqual(created.output_inventory, input.outputInventory);
  assert.equal(created.qualification.container_image_built, false);
  assert.equal(created.qualification.host_deployment_tested, false);
  assert.deepEqual(files(input.destination), [...created.context_inventory.map((item) => item.path), 'application-runtime-context.json'].sort());
});

test('development output never acquires exact-commit qualification from its base HEAD', (t) => {
  const input = fixture(t, 'development');
  const created = createApplicationRuntimeContext(input);
  assert.equal(created.source_commit, COMMIT);
  assert.equal(created.effective_source_sha, 'development');
  assert.equal(created.exact_committed_source, false);
  validateApplicationRuntimeContext(input.destination);
});

test('the original output inventory digest stays bound before packaging mode normalization', (t) => {
  const input = fixture(t);
  createApplicationRuntimeContext(input);
  const filename = 'application-runtime-context.json';
  const manifest = JSON.parse(readFileSync(path.join(input.destination, filename)));
  manifest.output_inventory.inventory_sha256 = `sha256:${'0'.repeat(64)}`;
  write(input.destination, filename, JSON.stringify(manifest));
  assert.throws(() => validateApplicationRuntimeContext(input.destination), /Original runtime output inventory digest differs/);
});

test('changed output, incomplete resource evidence, missing SDK and changed hooks fail before publication', (t) => {
  const input = fixture(t);
  const original = readFileSync(path.join(input.outputRoot, 'assets/application.js'));
  write(input.outputRoot, 'assets/application.js', 'changed');
  assert.throws(() => createApplicationRuntimeContext(input), /verified output inventory/);
  write(input.outputRoot, 'assets/application.js', original);
  const removed = input.resourceResult.served_resources.pop();
  assert.throws(() => createApplicationRuntimeContext(input), /omitted a required runtime resource/);
  input.resourceResult.served_resources.push(removed);
  const sdkBytes = readFileSync(path.join(input.outputRoot, SDK));
  unlinkSync(path.join(input.outputRoot, SDK));
  assert.throws(() => createApplicationRuntimeContext(input), /verified output inventory/);
  write(input.outputRoot, SDK, sdkBytes);
  write(input.sourceRoot, 'scripts/ui-production-start.sh', '#!/bin/sh\nexit 0\n');
  assert.throws(() => createApplicationRuntimeContext(input), /reviewed source/);
  assert.equal(existsSync(input.destination), false);
});

for (const alteration of ['extra-file', 'empty-directory', 'asset-bytes', 'unreadable-asset', 'script-mode', 'symlink']) {
  test(`context checker refuses ${alteration} before Docker use`, async (t) => {
    const input = fixture(t);
    createApplicationRuntimeContext(input);
    if (alteration === 'extra-file') write(input.destination, 'unreviewed.txt', 'extra');
    if (alteration === 'empty-directory') mkdirSync(path.join(input.destination, 'extra'));
    if (alteration === 'asset-bytes') write(input.destination, 'html/config.json', '{}');
    if (alteration === 'unreadable-asset') chmodSync(path.join(input.destination, 'html/config.json'), 0o600);
    if (alteration === 'script-mode') chmodSync(path.join(input.destination, 'scripts/ui-production-start.sh'), 0o644);
    if (alteration === 'symlink') {
      unlinkSync(path.join(input.destination, 'html/config.json'));
      symlinkSync(path.join(input.outputRoot, 'config.json'), path.join(input.destination, 'html/config.json'));
    }
    let called = false;
    await assert.rejects(checkApplicationRuntimeContainer({ context: input.destination, reportPath: path.join(input.temporary, 'runtime.json') },
      { docker: async () => { called = true; throw new Error('Docker must not run'); } }));
    assert.equal(called, false);
  });
}

test('context destination must be new and outside the source and output', (t) => {
  const input = fixture(t);
  assert.throws(() => createApplicationRuntimeContext({ ...input, destination: path.join(input.sourceRoot, 'context') }), /outside source and output/);
  assert.throws(() => createApplicationRuntimeContext({ ...input, destination: path.join(input.outputRoot, 'context') }), /outside source and output/);
  mkdirSync(input.destination);
  assert.throws(() => createApplicationRuntimeContext(input), /already exists/);
});

test('expected runtime transformations match the actual unchanged shell hook with default settings', async (t) => {
  const input = fixture(t);
  const actualRoot = path.join(input.temporary, 'hook-output');
  mkdirSync(actualRoot);
  for (const name of files(input.outputRoot)) write(actualRoot, name, readFileSync(path.join(input.outputRoot, name)));
  const originalHook = readFileSync(path.join(ROOT, 'scripts/ui-production-start.sh'), 'utf8');
  // All published HTML currently ends in a newline. GNU sed preserves an
  // unterminated line; the Alpine runtime model separately accounts for the
  // BusyBox/POSIX newline, so this host fixture covers their common behavior.
  for (const name of files(input.outputRoot).filter((name) => name.endsWith('.html'))) {
    assert.equal(readFileSync(path.join(input.outputRoot, name)).at(-1), 10);
  }
  const hook = originalHook.replace('TARGET_DIR="/usr/share/nginx/html"', `TARGET_DIR="${actualRoot}"`)
    .replace('. /scripts/load-secrets-env.sh', `. "${path.join(input.sourceRoot, 'scripts/load-secrets-env.sh')}"`);
  write(input.temporary, 'isolated-hook.sh', hook);
  await execFileAsync('/bin/sh', [path.join(input.temporary, 'isolated-hook.sh')], { env: { PATH: process.env.PATH }, timeout: 5000 });
  for (const name of files(input.outputRoot)) {
    assert.deepEqual(readFileSync(path.join(actualRoot, name)), expectedDefaultRuntimeBytes(name, readFileSync(path.join(input.outputRoot, name))), name);
  }
});

async function dockerFixture(t, input, { corrupt, unreadable = false, badPort = false, buildFails = false, cleanupFails = false,
  releaseImage = false, imageReference, imageChange = () => {}, pullFails = false,
  extraOutput = false, corruptFileDigest = false, preexistingImage = false, networkCleanupFails = false } = {}) {
  const manifest = createApplicationRuntimeContext(input);
  const requests = [];
  const expected = new Map(input.outputInventory.files.map((item) => [item.path,
    expectedDefaultRuntimeBytes(item.path, readFileSync(path.join(input.outputRoot, item.path)))]));
  const server = createServer((request, response) => {
    const relative = new URL(request.url, 'http://127.0.0.1').pathname.slice(1);
    requests.push(relative);
    if (!expected.has(relative)) { response.writeHead(404); response.end('absent'); return; }
    const bytes = relative === corrupt ? Buffer.from('corrupted runtime bytes') : expected.get(relative);
    response.setHeader('Content-Type', APPLICATION_RESOURCE_MIME_TYPES[path.extname(relative)][0]);
    response.end(bytes);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  const imageId = `sha256:${'1'.repeat(64)}`;
  const containerId = '2'.repeat(64);
  const networkId = '3'.repeat(64);
  const ownerLabel = 'io.elevenid.application-runtime.owner';
  let network;
  const calls = [];
  let tag;
  let name;
  let owner;
  let imageExists = preexistingImage;
  let containerExists = false;
  const image = () => {
    const value = { Id: imageId, ...(releaseImage ? { Os: 'linux', Architecture: 'amd64', RepoDigests: imageReference ? [imageReference] : [] } : {}),
      Config: { Labels: releaseImage ? {
        'org.opencontainers.image.source': 'https://github.com/ElevenID/marty-ui',
        'org.opencontainers.image.revision': COMMIT,
        'io.elevenid.ui.audience': 'production',
        'io.elevenid.ui.surface': 'application',
        'io.elevenid.application.context-sha256': manifest.manifest_sha256,
      } : {
        'io.elevenid.application-runtime.scope': 'diagnostic',
        'io.elevenid.application-runtime.context-sha256': manifest.manifest_sha256,
      } } };
    imageChange(value);
    return [value];
  };
  const docker = async (args) => {
    calls.push(args);
    const okay = (stdout = '') => ({ code: 0, stdout, stderr: '' });
    if (args[0] === 'build') {
      tag = args[args.indexOf('--tag') + 1];
      if (buildFails) throw new Error('fixture Docker build failed');
      assert.ok(args.includes('--pull'));
      assert.ok(args.includes('--network=none'));
      if (releaseImage) {
        assert.ok(args.includes(`APPLICATION_SOURCE_SHA=${COMMIT}`));
        assert.equal(args[args.indexOf('--file') + 1], path.join(ROOT, 'docker/application.Dockerfile'));
        assert.equal(args[args.indexOf('--platform') + 1], 'linux/amd64');
      }
      imageExists = true;
      return okay();
    }
    if (args[0] === 'pull') {
      assert.equal(releaseImage, true);
      assert.deepEqual(args, ['pull', '--platform', 'linux/amd64', imageReference]);
      if (pullFails) throw new Error('fixture Docker pull failed');
      imageExists = true;
      return okay();
    }
    if (args[0] === 'image' && args[1] === 'inspect') return imageExists ? okay(JSON.stringify(image()))
      : { code: 1, stdout: '', stderr: 'Error: No such image' };
    if (args[0] === 'network' && args[1] === 'create') {
      assert.deepEqual(args.slice(2, 5), ['--driver', 'bridge', '--label']);
      assert.match(args[5], /^io\.elevenid\.application-runtime\.owner=[a-f0-9]{32}$/);
      network = { Id: networkId, Name: args[6], Driver: 'bridge', Labels: { [ownerLabel]: args[5].split('=')[1] } };
      return okay(networkId);
    }
    if (args[0] === 'network' && args[1] === 'inspect') {
      assert.equal(args[2], networkId);
      return network ? okay(JSON.stringify([network])) : { code: 1, stdout: '', stderr: 'Error: No such network' };
    }
    if (args[0] === 'network' && args[1] === 'rm') {
      assert.equal(args[2], networkId);
      if (networkCleanupFails || containerExists) throw new Error('fixture network cleanup failed');
      network = undefined;
      return okay();
    }
    if (args[0] === 'run') {
      assert.equal(args[args.indexOf('--publish') + 1], '127.0.0.1::80');
      name = args[args.indexOf('--name') + 1];
      if (network) {
        assert.equal(args[args.indexOf('--network') + 1], networkId);
        assert.equal(network.Name, `${name}-bridge`);
      } else assert.equal(args.includes('--network'), false);
      owner = args[args.indexOf('--label') + 1].split('=')[1];
      containerExists = true;
      return okay(containerId);
    }
    if (args[0] === 'container' && args[1] === 'inspect') return containerExists ? okay(JSON.stringify([{
      Id: containerId, State: { Running: true }, Image: imageId,
      Config: { Labels: { 'io.elevenid.application-runtime.owner': owner } },
      NetworkSettings: { Ports: { '80/tcp': [{ HostIp: badPort ? '0.0.0.0' : '127.0.0.1', HostPort: String(server.address().port) }] },
        ...(network ? { Networks: { [network.Name]: { NetworkID: networkId } } } : {}) },
    }])) : { code: 1, stdout: '', stderr: 'Error: No such container' };
    if (args[0] === 'exec' && args[1] === '--user') {
      assert.equal(args[2], 'nginx');
      if (unreadable) throw new Error('fixture Nginx user cannot read output');
      return okay(input.outputInventory.files.map((item) => `644:${expected.get(item.path).length}:/usr/share/nginx/html/${item.path}`).join('\n') + '\n');
    }
    if (args[0] === 'exec' && args[2] === 'find') {
      assert.equal(releaseImage, true);
      const paths = input.outputInventory.files.map((item) => `/usr/share/nginx/html/${item.path}`);
      return okay([...paths, ...(extraOutput ? ['/usr/share/nginx/html/unreviewed.html'] : [])].join('\n') + '\n');
    }
    if (args[0] === 'exec' && args[2] === 'sha256sum') {
      assert.equal(releaseImage, true);
      return okay(input.outputInventory.files.map((item) => `${corruptFileDigest ? '0'.repeat(64) : digest(expected.get(item.path)).slice(7)}  /usr/share/nginx/html/${item.path}`).join('\n') + '\n');
    }
    if (args[0] === 'exec') { assert.deepEqual(args.slice(2), ['nginx', '-t']); return okay(); }
    if (args[0] === 'container' && args[1] === 'rm') {
      assert.equal(args.at(-1), name);
      if (cleanupFails) throw new Error('fixture container cleanup failed');
      containerExists = false;
      return okay();
    }
    if (args[0] === 'image' && args[1] === 'rm') {
      assert.equal(args.at(-1), tag);
      imageExists = false;
      return okay();
    }
    throw new Error(`Unexpected fixture Docker command: ${JSON.stringify(args)}`);
  };
  return { docker, calls, requests, states: () => ({ imageExists, containerExists }) };
}

test('a mock Docker protocol fixture cannot claim real container qualification', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input);
  const reportPath = path.join(input.temporary, 'runtime.json');
  const result = await checkApplicationRuntimeContainer({ context: input.destination, reportPath }, protocol);
  assert.equal(result.status, 'fixture-passed');
  assert.equal(result.fixture, true);
  assert.equal(result.qualification.container_image_built, false);
  assert.equal(result.qualification.container_resources_checked, false);
  assert.equal(result.served_resources.length, input.resourceResult.served_resources.length);
  assert.deepEqual(result.public_resources_readable, [...APPLICATION_RETAINED_PUBLIC_FILES]);
  assert.equal(result.served_resources.find((item) => item.path === SDK).content_type, 'application/wasm');
  assert.deepEqual(result.cleanup, { container_removed: true, image_removed: true });
  assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  assert.deepEqual(JSON.parse(readFileSync(reportPath)), result);
  assert.equal(Object.hasOwn(result, 'browser_startup'), false, 'Default v1 reports retain their original field set');
});

const RELEASE_REFERENCE = `${APPLICATION_RELEASE_IMAGE}@sha256:${'3'.repeat(64)}`;

test('a local production-image check builds only the reviewed recipe and preserves its distinct evidence scope', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input, { releaseImage: true });
  const result = await checkApplicationRuntimeContainer({ context: input.destination,
    reportPath: path.join(input.temporary, 'image-check.json'), buildReleaseImage: true }, protocol);
  assert.equal(result.schema, 'marty.application-image-check/v1');
  assert.equal(result.image_mode, 'local-release-build');
  assert.equal(result.image_reference, null);
  assert.deepEqual(result.recipe_input, record(ROOT, 'docker/application.Dockerfile'));
  assert.equal(result.status, 'fixture-passed');
  assert.equal(result.qualification.container_image_built, false);
  assert.equal(result.qualification.immutable_image_verified, false);
  assert.equal(result.output_resources_verified.length, input.outputInventory.files.length);
  assert.ok(result.output_resources_verified.every((item) => item.mode === 0o644));
  assert.deepEqual(result.cleanup, { container_removed: true, image_removed: true, image_cache_retained: false });
  assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  assert.ok(protocol.calls.some((args) => args[0] === 'build'));
  assert.ok(!protocol.calls.some((args) => args[0] === 'pull'));
});

test('a published digest image is checked without rebuilding or deleting the shared image cache', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input, { releaseImage: true, imageReference: RELEASE_REFERENCE, preexistingImage: true });
  const result = await checkApplicationRuntimeContainer({ context: input.destination,
    reportPath: path.join(input.temporary, 'image-check.json'), imageReference: RELEASE_REFERENCE }, protocol);
  assert.equal(result.schema, 'marty.application-image-check/v1');
  assert.equal(result.image_mode, 'published-digest');
  assert.equal(result.image_reference, RELEASE_REFERENCE);
  assert.equal(result.status, 'fixture-passed');
  assert.equal(result.qualification.container_image_built, false);
  assert.equal(result.qualification.immutable_image_verified, false);
  assert.equal(result.qualification.container_resources_checked, false);
  assert.deepEqual(result.cleanup, { container_removed: true, image_removed: false, image_cache_retained: true });
  assert.deepEqual(protocol.states(), { imageExists: true, containerExists: false });
  assert.ok(!protocol.calls.some((args) => args[0] === 'build' || (args[0] === 'image' && args[1] === 'rm')));
});

for (const imageReference of ['application:latest', `${APPLICATION_RELEASE_IMAGE}:latest`,
  `${APPLICATION_RELEASE_IMAGE}@sha256:${'A'.repeat(64)}`, `ghcr.io/elsewhere/application@sha256:${'3'.repeat(64)}`,
  `${RELEASE_REFERENCE}:latest`, '', null]) {
  test(`mutable or unapproved application image reference is rejected: ${JSON.stringify(imageReference)}`, async (t) => {
    const input = fixture(t);
    createApplicationRuntimeContext(input);
    let called = false;
    await assert.rejects(checkApplicationRuntimeContainer({ context: input.destination,
      reportPath: path.join(input.temporary, 'image-check.json'), imageReference },
    { docker: async () => { called = true; throw new Error('Docker must not run'); } }), /canonical digest/);
    assert.equal(called, false);
  });
}

test('the adopted repository requires and records its own OCI source label', async (t) => {
  const input = fixture(t);
  const repository = 'ElevenID/application';
  const options = { context: input.destination, imageReference: RELEASE_REFERENCE, repository,
    reportPath: path.join(input.temporary, 'renamed-image.json') };
  let imageRepository = 'ElevenID/marty-ui';
  const protocol = await dockerFixture(t, input, { releaseImage: true, imageReference: RELEASE_REFERENCE, preexistingImage: true,
    imageChange: (metadata) => { metadata.Config.Labels['org.opencontainers.image.source'] = `https://github.com/${imageRepository}`; } });
  await assert.rejects(checkApplicationRuntimeContainer(options, protocol), /identity|labels/);
  assert.ok(!protocol.calls.some((args) => args[0] === 'run'));

  imageRepository = repository;
  const result = await checkApplicationRuntimeContainer(options, protocol);
  assert.equal(result.source_repository, repository);
  assert.equal(result.image_reference, RELEASE_REFERENCE);
  assert.equal(result.status, 'fixture-passed');
  await assert.rejects(checkApplicationRuntimeContainer({ ...options, repository: 'Elsewhere/application' }, protocol), /not authorized/);
});

test('release image modes are exclusive and require an exact source marker', async (t) => {
  const input = fixture(t, 'development');
  createApplicationRuntimeContext(input);
  let called = false;
  const protocol = { docker: async () => { called = true; throw new Error('Docker must not run'); } };
  const options = { context: input.destination, reportPath: path.join(input.temporary, 'image-check.json') };
  await assert.rejects(checkApplicationRuntimeContainer({ ...options, buildReleaseImage: true, imageReference: RELEASE_REFERENCE }, protocol),
    /Select one application image mode/);
  for (const mode of [{ buildReleaseImage: true }, { imageReference: RELEASE_REFERENCE }]) {
    await assert.rejects(checkApplicationRuntimeContainer({ ...options, ...mode }, protocol), /exact committed source/);
  }
  assert.equal(called, false);
});

for (const [label, imageChange] of [
  ['source repository', (image) => { image.Config.Labels['org.opencontainers.image.source'] = 'https://github.com/elsewhere/application'; }],
  ['source commit', (image) => { image.Config.Labels['org.opencontainers.image.revision'] = 'b'.repeat(40); }],
  ['surface', (image) => { image.Config.Labels['io.elevenid.ui.surface'] = 'combined'; }],
  ['audience', (image) => { image.Config.Labels['io.elevenid.ui.audience'] = 'customer'; }],
  ['context', (image) => { image.Config.Labels['io.elevenid.application.context-sha256'] = `sha256:${'0'.repeat(64)}`; }],
  ['platform', (image) => { image.Architecture = 'arm64'; }],
  ['operating system', (image) => { image.Os = 'windows'; }],
  ['digest', (image) => { image.RepoDigests = [`${APPLICATION_RELEASE_IMAGE}@sha256:${'4'.repeat(64)}`]; }],
]) {
  test(`published application image rejects a mismatched ${label} before startup`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input, { releaseImage: true, imageReference: RELEASE_REFERENCE, imageChange });
    await assert.rejects(checkApplicationRuntimeContainer({ context: input.destination,
      reportPath: path.join(input.temporary, 'image-check.json'), imageReference: RELEASE_REFERENCE }, protocol), /differs|differ/);
    assert.ok(!protocol.calls.some((args) => args[0] === 'run' || (args[0] === 'image' && args[1] === 'rm')));
    assert.deepEqual(protocol.states(), { imageExists: true, containerExists: false });
  });
}

for (const [label, alteration] of [
  ['unexpected output', { extraOutput: true }], ['unobserved output bytes', { corruptFileDigest: true }],
  ['failed pull', { pullFails: true }], ['failed container cleanup', { cleanupFails: true }],
]) {
  test(`published image ${label} cannot yield acceptance or delete external image state`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input, { releaseImage: true, imageReference: RELEASE_REFERENCE,
      preexistingImage: true, ...alteration });
    const reportPath = path.join(input.temporary, 'image-check.json');
    await assert.rejects(checkApplicationRuntimeContainer({ context: input.destination, reportPath, imageReference: RELEASE_REFERENCE }, protocol));
    assert.equal(existsSync(reportPath), false);
    assert.equal(protocol.states().imageExists, true);
    if (!alteration.cleanupFails) assert.equal(protocol.states().containerExists, false);
    assert.ok(!protocol.calls.some((args) => args[0] === 'image' && args[1] === 'rm'));
  });
}

function browserFixtureEvidence(input, options, { realLooking = false } = {}) {
  const verified = validateApplicationRuntimeContext(input.destination);
  const expected = new Map(input.outputInventory.files.map((item) => [item.path,
    expectedDefaultRuntimeBytes(item.path, readFileSync(path.join(input.outputRoot, item.path)))]));
  const csp = readFileSync(path.join(ROOT, 'ui/nginx.prod.conf'), 'utf8').match(/add_header Content-Security-Policy "([^"]+)" always;/)[1];
  const asset = (name) => ({ path: name, url: `${options.origin}/${name}`, bytes: expected.get(name).length,
    sha256: digest(expected.get(name)), status: 200, content_type: APPLICATION_RESOURCE_MIME_TYPES[path.extname(name)][0],
    from_cache: false, from_service_worker: false });
  const observation = (route, negative = false) => ({
    route, final_url: `${options.origin}${route}`, context_isolated: true, cookies_initially_empty: true,
    cache_disabled: true, context_closed: true,
    navigation: { ...asset(route.startsWith('/console') ? 'console/index.html' : 'index.html'),
      url: `${options.origin}${route}`, content_security_policy: csp },
    assets: [...expected.keys()].filter((name) => !negative || name !== SDK).map(asset),
    wasm: negative ? null : asset(SDK), violations: [], external_requests: [], console_errors: [], failed_requests: [],
    session_checks: negative ? [] : [0, 1].map(() => ({ method: 'GET', path: '/v1/auth/me', outcome: 'http-502', status: 502 })),
    page_errors: negative ? ['Failed to fetch SDK WASM'] : [], aborted_wasm_requests: negative ? 1 : 0,
    ready: !negative, root_populated: !negative, heading: negative ? null : 'Sign-in is temporarily unavailable',
    retry: negative ? undefined : { label: 'Retry sign-in check', enabled: true, clicked: true, session_rechecked: true },
    recovery: { visible: negative, title: 'ElevenID could not start',
      message: 'Part of the application could not be loaded. Reload this page to try again.',
      retry_label: 'Reload page', retry_enabled: true },
  });
  return {
    report: { schema: 'marty.application-browser-startup/v1', status: realLooking ? 'passed' : 'fixture-passed', fixture: !realLooking,
      context_sha256: verified.manifest_sha256, source_commit: COMMIT, effective_source_sha: COMMIT,
      exact_committed_source: true, origin: options.origin,
      browser: { channel: 'chrome', sandboxed: realLooking, version: 'Synthetic protocol fixture' },
      qualification: { browser_startup_observed: realLooking, sdk_wasm_initialized_in_browser: realLooking,
        host_deployment_tested: false, oidc_journey_tested: false, published: false, activated: false },
      cleanup: { browser_closed: true, chromium_exited: true, contexts_closed: true, profile_removed: true },
      routes: APPLICATION_BROWSER_ROUTES.map((route) => observation(route)),
      negative_control: observation(APPLICATION_BROWSER_ROUTES[0], true) },
    process_evidence: { schema: 'marty.application-browser-process/v1', status: 'passed', descendants_reaped: true,
      guardian: { path: 'scripts/installer_startup_process.py', sha256: record(ROOT, 'scripts/installer_startup_process.py').sha256 } },
    driver_inputs: ['ui/scripts/application-runtime-context.mjs', 'ui/scripts/application-browser-startup.mjs',
      'ui/scripts/application-browser-process.py', 'scripts/installer_startup_process.py'].map((name) => record(ROOT, name)),
  };
}

function browserOptions(input) {
  return { context: input.destination, reportPath: path.join(input.temporary, 'browser-runtime.json'), browserStartup: true,
    browserReportPath: path.join(input.temporary, 'browser-startup.json'), browserChannel: 'chrome' };
}

test('record-time browser evidence replay preserves Retry, CSP and WASM recovery validation without a browser process', async (t) => {
  const input = fixture(t);
  createApplicationRuntimeContext(input);
  const verified = validateApplicationRuntimeContext(input.destination);
  const origin = 'http://127.0.0.1:12345';
  const binding = { origin, root: verified.root, manifest: verified.manifest,
    contextSha: verified.manifest_sha256, channel: 'chrome' };
  const original = browserFixtureEvidence(input, { origin }).report;
  await verifyApplicationBrowserResult(original, binding);
  for (const alter of [
    (browser) => { browser.routes[0].retry.session_rechecked = false; },
    (browser) => { browser.routes[0].navigation.content_security_policy = "default-src *"; },
    (browser) => { browser.negative_control.aborted_wasm_requests = 0; },
    (browser) => { browser.negative_control.recovery.retry_enabled = false; },
  ]) {
    const changed = structuredClone(original);
    alter(changed);
    await assert.rejects(verifyApplicationBrowserResult(changed, binding));
  }
});

function failedBrowserReports(options) {
  const runtime = JSON.parse(readFileSync(options.reportPath));
  const bytes = readFileSync(options.browserReportPath);
  const browser = JSON.parse(bytes);
  for (const report of [runtime, browser]) {
    assert.equal(report.status, 'failed');
    assert.equal(report.fixture, true);
    assert.ok(Object.values(report.qualification).every((value) => value === false));
    assert.ok(report.failure.messages.length > 0);
  }
  assert.equal(runtime.browser_startup.status, 'failed');
  assert.equal(runtime.browser_startup.bytes, bytes.length);
  assert.equal(runtime.browser_startup.sha256, digest(bytes));
  assert.equal(runtime.browser_startup.sdk_wasm_initialized_in_browser, false);
  assert.deepEqual(browser.runtime.cleanup, runtime.cleanup);
  for (const filename of [options.reportPath, options.browserReportPath]) assert.equal(lstatSync(filename).mode & 0o777, 0o600);
  return { runtime, browser };
}

async function runtimeCliFixture(t, input, protocol, { browserFailure = false, networkChangeFailures = 0, networkChangeRequests, abortControl = false, otherConsoleError = false, mode = {} } = {}) {
  const options = { ...browserOptions(input), ...mode };
  let browserCalls = 0;
  const control = createServer(async (request, response) => {
    try {
      let body = '';
      for await (const chunk of request) body += chunk;
      const { kind, args } = JSON.parse(body);
      let result;
      if (kind === 'docker') {
        assert.equal(args[0], '--host');
        result = await protocol.docker(args.slice(2));
      } else {
        assert.equal(kind, 'browser');
        browserCalls += 1;
        assert.deepEqual(protocol.states(), { imageExists: true, containerExists: true });
        assert.equal(existsSync(options.reportPath), false);
        assert.equal(existsSync(options.browserReportPath), false);
        const get = (flag) => args[args.indexOf(flag) + 1];
        const evidence = browserFixtureEvidence(input, { origin: get('--origin') });
        assert.equal(get('--context'), input.destination);
        assert.equal(get('--manifest-sha256'), evidence.report.context_sha256);
        const networkChanged = browserCalls <= networkChangeFailures;
        if (browserFailure || networkChanged) {
          evidence.report.status = 'failed';
          evidence.report.failure = { phase: 'positive:/login', message: 'Synthetic CLI browser failure' };
          evidence.report.failed_route = { route: APPLICATION_BROWSER_ROUTES[0], context_closed: true,
            violations: ['forbidden-resource', 'forbidden-resource', 'https://unreviewed.invalid/observed-url'],
            failed_requests: [
              { disposition: 'asset', resource_type: 'script', error: 'net::ERR_CONNECTION_RESET',
                url: 'https://unreviewed.invalid/private?token=untrusted' },
              { disposition: 'asset', resource_type: 'script', error: 'net::ERR_CONNECTION_RESET' },
              { disposition: 'forbidden-external-request', resource_type: 'untrusted-type', error: 'net::ERR_NAME_NOT_RESOLVED' },
              { disposition: 'untrusted-asset', resource_type: 'untrusted-type', error: 'untrusted-error' },
            ] };
          evidence.process_evidence.status = 'failed';
          if (networkChanged) {
            const route = APPLICATION_BROWSER_ROUTES[abortControl ? 0 : 1];
            evidence.report.failure = abortControl
              ? { phase: 'aborted-sdk-wasm-control', message: 'Browser observed an unexpected request or execution error' }
              : { phase: `positive:${route}`, message: 'Synthetic browser network change' };
            const violations = ['request-failed'];
            if (abortControl && !networkChangeRequests) violations.push('console-script-network-change');
            for (const { disposition, resource_type, error } of networkChangeRequests ?? []) {
              if (disposition === 'asset' && error === 'net::ERR_NETWORK_CHANGED') {
                violations.push('console-' + resource_type + '-network-change');
              }
            }
            if (otherConsoleError) violations.push('console-error-unexpected');
            evidence.report.failed_route = { route, context_closed: true, violations,
              failed_requests: networkChangeRequests ?? [{ disposition: 'asset', resource_type: 'script', error: 'net::ERR_NETWORK_CHANGED' }] };
          }
        }
        result = { ...evidence, report_path: get('--report'), code: browserFailure || networkChanged ? 1 : 0 };
      }
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify(result));
    } catch (error) {
      response.writeHead(500, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ error: error.message }));
    }
  });
  await new Promise((resolve) => control.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { control.closeAllConnections(); control.close(resolve); }));
  const bin = path.join(input.temporary, 'bin');
  const endpoint = `http://127.0.0.1:${control.address().port}`;
  for (const [name, kind] of [['docker', 'docker'], ['python3', 'browser']]) {
    // Executable protocol fixtures let an independent Node process exercise
    // the real CLI's ESM graph. Browser evidence remains explicitly synthetic.
    const script = `#!${process.execPath}\n(async()=>{const response=await fetch(${JSON.stringify(endpoint)},{method:'POST',body:JSON.stringify({kind:${JSON.stringify(kind)},args:process.argv.slice(2)})});const result=await response.json();if(!response.ok)throw new Error(result.error);`
      + (kind === 'browser'
        ? "require('node:fs').writeFileSync(result.report_path,JSON.stringify(result.report),{flag:'wx',mode:0o600});process.stdout.write(JSON.stringify(result.process_evidence),()=>process.exit(result.code));"
        : "process.stdout.write(result.stdout,()=>process.stderr.write(result.stderr,()=>process.exit(result.code)));")
      + "})().catch(error=>{console.error(error.message);process.exitCode=1});\n";
    write(bin, name, script, 0o755);
  }
  const run = () => execFileAsync(process.execPath, [path.join(ROOT, 'ui/scripts/application-runtime-context.mjs'),
    '--context', options.context, '--report', options.reportPath, '--check-container', '--browser-startup',
    '--browser-report', options.browserReportPath, '--browser-channel', 'chrome',
    ...(options.buildReleaseImage ? ['--build-release-image'] : []),
    ...(options.imageReference ? ['--image-reference', options.imageReference] : [])],
  { cwd: ROOT, env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH || ''}` }, timeout: 20_000, maxBuffer: 64 * 1024 });
  return { options, run, browserCalled: () => browserCalls > 0, browserCalls: () => browserCalls };
}

for (const mode of [{ buildReleaseImage: true }, { imageReference: RELEASE_REFERENCE }]) {
  test(`the production-image CLI binds sandbox-browser evidence to ${mode.buildReleaseImage ? 'its local build' : 'the exact published digest'}`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input, { releaseImage: true, imageReference: mode.imageReference });
    const cli = await runtimeCliFixture(t, input, protocol, { mode });
    await cli.run();
    assert.equal(cli.browserCalled(), true);
    const runtime = JSON.parse(readFileSync(cli.options.reportPath));
    const browser = JSON.parse(readFileSync(cli.options.browserReportPath));
    assert.equal(runtime.schema, 'marty.application-image-check/v1');
    assert.equal(browser.runtime.schema, runtime.schema);
    assert.equal(runtime.image_reference, mode.imageReference || null);
    assert.equal(browser.runtime.image_reference, runtime.image_reference);
    assert.equal(browser.runtime.image_mode, runtime.image_mode);
    assert.deepEqual(browser.runtime.recipe_input, runtime.recipe_input);
    assert.deepEqual(browser.runtime.cleanup, runtime.cleanup);
    assert.equal(runtime.browser_startup.sha256, digest(readFileSync(cli.options.browserReportPath)));
    for (const report of [runtime, browser]) {
      assert.equal(report.status, 'fixture-passed');
      assert.equal(report.fixture, true);
      assert.equal(report.qualification.browser_startup_observed, false);
    }
    assert.equal(runtime.qualification.container_image_built, false);
    assert.equal(runtime.qualification.immutable_image_verified, false);
    assert.equal(runtime.qualification.container_resources_checked, false);
    assert.deepEqual(protocol.states(), { imageExists: Boolean(mode.imageReference), containerExists: false });
  });
}

test('a published-image browser failure retains bound failure evidence and removes only its owned container', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input, { releaseImage: true, imageReference: RELEASE_REFERENCE });
  const options = { ...browserOptions(input), imageReference: RELEASE_REFERENCE };
  await assert.rejects(checkApplicationRuntimeContainer(options, { ...protocol, browserWorker: async (request) => {
    const evidence = browserFixtureEvidence(input, request);
    evidence.report.routes.pop();
    return evidence;
  } }), /required entrypoint/);
  const { runtime, browser } = failedBrowserReports(options);
  for (const report of [runtime, browser.runtime]) {
    assert.equal(report.schema, 'marty.application-image-check/v1');
    assert.equal(report.image_mode, 'published-digest');
    assert.equal(report.image_reference, RELEASE_REFERENCE);
  }
  assert.deepEqual(runtime.cleanup, { container_removed: true, image_removed: false, image_cache_retained: true });
  assert.deepEqual(protocol.states(), { imageExists: true, containerExists: false });
  assert.ok(!protocol.calls.some((args) => args[0] === 'image' && args[1] === 'rm'));
});

test('the independent runtime CLI completes its browser validator import and publishes fixture evidence', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input);
  const cli = await runtimeCliFixture(t, input, protocol);
  const result = await cli.run();
  assert.equal(cli.browserCalled(), true);
  assert.doesNotMatch(result.stderr, /unsettled top-level await/);
  assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  for (const filename of [cli.options.reportPath, cli.options.browserReportPath]) {
    const report = JSON.parse(readFileSync(filename));
    assert.equal(report.status, 'fixture-passed');
    assert.equal(report.fixture, true);
    assert.equal(report.qualification.browser_startup_observed, false);
  }
});

test('the independent runtime CLI preserves failed browser diagnostics after both runtime cleanup attempts', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input);
  const cli = await runtimeCliFixture(t, input, protocol, { browserFailure: true });
  await assert.rejects(cli.run(), (error) => {
    assert.equal(error.code, 1);
    assert.match(error.stderr, /Synthetic CLI browser failure/);
    assert.doesNotMatch(error.stderr, /unsettled top-level await/);
    return true;
  });
  assert.equal(cli.browserCalled(), true);
  assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  const { runtime, browser } = failedBrowserReports(cli.options);
  assert.deepEqual(runtime.cleanup, { container_removed: true, image_removed: true });
  assert.equal(browser.context_unchanged, true);
  assert.equal(browser.failure.phase, 'browser-worker');
  assert.match(browser.failure.messages.join(' '), /Synthetic CLI browser failure/);
  assert.equal(cli.browserCalls(), 1);
  assert.deepEqual(browser.failure.route, { route: APPLICATION_BROWSER_ROUTES[0], context_closed: true,
    violations: ['forbidden-resource'],
    failed_requests: [
      { disposition: 'asset', resource_type: 'script', error: 'net::ERR_CONNECTION_RESET' },
      { disposition: 'forbidden-external-request', resource_type: 'other', error: 'net::ERR_NAME_NOT_RESOLVED' },
    ] });
  assert.deepEqual(runtime.failure.route, browser.failure.route);
  assert.equal(browser.process_evidence.status, 'failed');
  assert.equal(browser.cleanup.worker_descendants_reaped, true);
  assert.equal(browser.retained_diagnostic_directory, null);
});

for (const networkChangeFailures of [1, 2]) {
  test(`the browser retries a script network change once (${networkChangeFailures} failed attempts)`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input);
    const cli = await runtimeCliFixture(t, input, protocol, { networkChangeFailures });
    if (networkChangeFailures === 1) {
      const result = await cli.run();
      assert.match(result.stderr, /Retrying full Application browser qualification once/);
      const browser = JSON.parse(readFileSync(cli.options.browserReportPath));
      assert.equal(browser.status, 'fixture-passed');
      assert.equal(browser.qualification.browser_startup_observed, false);
      assert.equal(browser.routes.length, 2);
      assert.equal(browser.negative_control.aborted_wasm_requests, 1);
      assert.equal(browser.startup_retry.reason, 'startup-asset-network-change');
      assert.deepEqual(browser.startup_retry.asset_resource_types, ['script']);
    } else {
      await assert.rejects(cli.run(), /Synthetic browser network change/);
      const { browser } = failedBrowserReports(cli.options);
      assert.equal(browser.failure.route.failed_requests[0].error, 'net::ERR_NETWORK_CHANGED');
      assert.deepEqual(browser.startup_retry.asset_resource_types, ['script']);
      assert.equal(browser.startup_retry.worker_descendants_reaped, true);
    }
    assert.equal(cli.browserCalls(), 2);
    assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  });
}

for (const { name, failureCount, alter = () => {}, recovered = false, attempts } of [
  { name: 'recovers with a fresh successful qualification', failureCount: 1, recovered: true, attempts: 2 },
  { name: 'fails after the second timeout', failureCount: 2, attempts: 2 },
  { name: 'refuses unproven descendant cleanup', failureCount: 1, attempts: 1,
    alter: (diagnostic) => { diagnostic.process_evidence.descendants_reaped = false; } },
  { name: 'refuses mismatched runtime identity', failureCount: 1, attempts: 1,
    alter: (diagnostic) => { diagnostic.report.context_sha256 = 'unrelated'; } },
  { name: 'refuses another Chrome launch error', failureCount: 1, attempts: 1,
    alter: (diagnostic) => { diagnostic.report.failure.message = 'Chrome binary not found'; } },
]) {
  test('Chrome launch timeout recovery ' + name, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input);
    const options = browserOptions(input);
    let calls = 0;
    const browserWorker = async (request) => {
      calls++;
      const { report, process_evidence, driver_inputs } = browserFixtureEvidence(input, request);
      if (calls > failureCount) return { report, process_evidence, driver_inputs };
      const message = 'Timed out after 20000 ms while waiting for the WS endpoint URL to appear in stdout!';
      const diagnostic = { report: { ...report, status: 'failed', browser: null, routes: [], negative_control: null,
        failure: { phase: 'launch', message } },
      process_evidence: { ...process_evidence, status: 'failed' }, driver_inputs, retained_directory: null };
      alter(diagnostic);
      const error = new Error(diagnostic.report.failure.message);
      error.cleanupComplete = true;
      error.browserDiagnostics = diagnostic;
      throw error;
    };
    const run = () => checkApplicationRuntimeContainer(options, { ...protocol, browserWorker });
    if (recovered) {
      const runtime = await run();
      assert.equal(runtime.status, 'fixture-passed');
      const browser = JSON.parse(readFileSync(options.browserReportPath));
      assert.equal(browser.routes.length, 2);
      assert.equal(browser.negative_control.aborted_wasm_requests, 1);
      assert.deepEqual(browser.startup_retry,
        { reason: 'chrome-launch-timeout', phase: 'launch', worker_descendants_reaped: true });
    } else {
      await assert.rejects(run(), /Timed out after 20000 ms|Chrome binary not found/);
      const { browser } = failedBrowserReports(options);
      assert.equal(browser.startup_retry?.reason, attempts === 2 ? 'chrome-launch-timeout' : undefined);
    }
    assert.equal(calls, attempts);
    assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  });
}

const scriptNetworkChange = { disposition: 'asset', resource_type: 'script', error: 'net::ERR_NETWORK_CHANGED' };
const stylesheetNetworkChange = { ...scriptNetworkChange, resource_type: 'stylesheet' };
const fetchNetworkChange = { ...scriptNetworkChange, resource_type: 'fetch' };
const abortedSessionCheck = { disposition: 'session-check', resource_type: 'fetch', error: 'net::ERR_ABORTED' };
for (const { name, requests, retry, abortControl, otherConsoleError } of [
  { name: 'a reviewed asset fetch and the correlated session abort', requests: [fetchNetworkChange, abortedSessionCheck], retry: true },
  { name: 'the fetch failure during the deliberate WASM abort control',
    requests: [fetchNetworkChange, abortedSessionCheck], abortControl: true, retry: false },
  { name: 'the reviewed asset fetch with an unrelated console error',
    requests: [fetchNetworkChange, abortedSessionCheck], otherConsoleError: true, retry: false },
  { name: 'the actual SDK WASM fetch failure',
    requests: [{ ...fetchNetworkChange, disposition: 'sdk-wasm' }, abortedSessionCheck], retry: false },
  { name: 'the correlated session abort', requests: [scriptNetworkChange, abortedSessionCheck], retry: true },
  { name: 'the signed runtime script, stylesheet and session failure pattern',
    requests: [scriptNetworkChange, stylesheetNetworkChange, abortedSessionCheck], retry: true },
  { name: 'a stylesheet change without a script change', requests: [stylesheetNetworkChange, abortedSessionCheck], retry: false },
  { name: 'an unrelated stylesheet failure', requests: [scriptNetworkChange,
    { ...stylesheetNetworkChange, error: 'net::ERR_CONNECTION_RESET' }], retry: false },
  { name: 'an abort without an independent script change', requests: [abortedSessionCheck], retry: false },
  { name: 'multiple session aborts', requests: [scriptNetworkChange, abortedSessionCheck, abortedSessionCheck], retry: false },
]) {
  test(`browser qualification handles ${name}`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input);
    const cli = await runtimeCliFixture(t, input, protocol, {
      networkChangeFailures: 1, networkChangeRequests: requests, abortControl, otherConsoleError,
    });
    if (retry) {
      const result = await cli.run();
      assert.match(result.stderr, /Retrying full Application browser qualification once/);
      const proof = JSON.parse(readFileSync(cli.options.browserReportPath));
      assert.equal(proof.status, 'fixture-passed');
      assert.equal(proof.routes.length, 2);
      assert.equal(proof.negative_control.aborted_wasm_requests, 1);
      const assets = requests.filter((request) => request.disposition === 'asset');
      assert.equal(proof.startup_retry.reason, 'startup-asset-network-change');
      assert.ok(APPLICATION_BROWSER_ROUTES.includes(proof.startup_retry.route));
      assert.equal(proof.startup_retry.phase, 'positive:' + proof.startup_retry.route);
      assert.deepEqual(proof.startup_retry.asset_resource_types,
        [...new Set(assets.map((request) => request.resource_type))].sort());
      assert.equal(proof.startup_retry.asset_request_count, assets.length);
      assert.equal(proof.startup_retry.correlated_session_abort_count, requests.length - assets.length);
      assert.equal(proof.startup_retry.worker_descendants_reaped, true);
      assert.doesNotMatch(JSON.stringify(proof.startup_retry), /https?:/);
    } else {
      await assert.rejects(cli.run(), /Synthetic browser network change|Browser observed an unexpected request or execution error/);
      assert.equal(failedBrowserReports(cli.options).browser.startup_retry, undefined);
    }
    assert.equal(cli.browserCalls(), retry ? 2 : 1);
    assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  });
}

for (const otherConsoleError of [false, true]) {
  test(`the browser only retries the correlated script error during the WASM abort control (${otherConsoleError})`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input);
    const cli = await runtimeCliFixture(t, input, protocol, {
      networkChangeFailures: 1, abortControl: true, otherConsoleError,
    });
    if (otherConsoleError) {
      await assert.rejects(cli.run(), /Browser observed an unexpected request or execution error/);
      assert.equal(cli.browserCalls(), 1);
    } else {
      const result = await cli.run();
      assert.match(result.stderr, /Retrying full Application browser qualification once/);
      const proof = JSON.parse(readFileSync(cli.options.browserReportPath));
      assert.equal(proof.status, 'fixture-passed');
      assert.equal(proof.routes.length, 2);
      assert.equal(proof.negative_control.aborted_wasm_requests, 1);
      assert.equal(cli.browserCalls(), 2);
    }
    assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  });
}

test('browser integration observes the live owned endpoint and publishes both bound reports only after cleanup', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input);
  const options = browserOptions(input);
  let called = false;
  const browserWorker = async (request) => {
    called = true;
    assert.deepEqual(protocol.states(), { imageExists: true, containerExists: true });
    assert.equal(existsSync(options.reportPath), false);
    assert.equal(existsSync(options.browserReportPath), false);
    assert.equal(request.runtimeContext, input.destination);
    assert.equal(request.contextManifestSha256, validateApplicationRuntimeContext(input.destination).manifest_sha256);
    assert.equal(request.channel, 'chrome');
    assert.ok(request.timeoutMs > 0 && request.timeoutMs <= 120_000);
    assert.equal((await fetch(`${request.origin}/runtime-config.js`)).status, 200);
    return browserFixtureEvidence(input, request, { realLooking: true });
  };
  const result = await checkApplicationRuntimeContainer(options, { ...protocol, browserWorker });
  assert.equal(called, true);
  assert.equal(result.status, 'fixture-passed');
  assert.equal(result.qualification.browser_startup_observed, false);
  assert.equal(result.browser_startup.sdk_wasm_initialized_in_browser, false);
  assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  const bytes = readFileSync(options.browserReportPath);
  const browser = JSON.parse(bytes);
  assert.equal(result.browser_startup.sha256, digest(bytes));
  assert.equal(result.browser_startup.bytes, bytes.length);
  assert.equal(browser.status, 'fixture-passed');
  assert.equal(browser.fixture, true);
  assert.equal(browser.browser.sandboxed, false);
  assert.equal(browser.qualification.browser_startup_observed, false);
  assert.equal(browser.qualification.sdk_wasm_initialized_in_browser, false);
  assert.deepEqual(browser.runtime.cleanup, { container_removed: true, image_removed: true });
  assert.equal(browser.runtime.image_id, result.image_id);
  assert.equal(browser.runtime.context_sha256, result.context_sha256);
});

for (const [label, alter] of [
  ['context', (item) => { item.report.context_sha256 = `sha256:${'0'.repeat(64)}`; }],
  ['source', (item) => { item.report.source_commit = '0'.repeat(40); }],
  ['origin', (item) => { item.report.origin = 'http://127.0.0.1:1'; }],
  ['WASM', (item) => { item.report.routes[0].wasm.sha256 = `sha256:${'0'.repeat(64)}`; }],
  ['document bytes', (item) => { item.report.routes[0].navigation.sha256 = `sha256:${'0'.repeat(64)}`; }],
  ['asset bytes', (item) => { item.report.routes[0].assets[0].sha256 = `sha256:${'0'.repeat(64)}`; }],
  ['missing entrypoint', (item) => { item.report.routes.pop(); }],
  ['missing negative control', (item) => { item.report.negative_control = null; }],
  ['Chromium cleanup', (item) => { item.report.cleanup.chromium_exited = false; }],
  ['descendant cleanup', (item) => { item.process_evidence.descendants_reaped = false; }],
  ['guardian', (item) => { item.process_evidence.guardian.sha256 = `sha256:${'0'.repeat(64)}`; }],
  ['driver source', (item) => { item.driver_inputs.pop(); }],
  ['broadened OIDC claim', (item) => { item.report.qualification.oidc_journey_tested = true; }],
]) {
  test(`browser integration refuses mismatched ${label} and still removes its runtime`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input);
    const options = browserOptions(input);
    await assert.rejects(checkApplicationRuntimeContainer(options, { ...protocol, browserWorker: async (request) => {
      const evidence = browserFixtureEvidence(input, request);
      alter(evidence);
      return evidence;
    } }));
    assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
    const { browser } = failedBrowserReports(options);
    assert.equal(browser.context_unchanged, true);
    assert.equal(browser.failure.phase, 'browser-evidence');
    if (['descendant cleanup', 'guardian'].includes(label)) assert.equal(browser.cleanup.worker_descendants_reaped, false);
  });
}

test('a throwing browser worker cannot hide a changed context or prevent container/image cleanup', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input);
  const options = browserOptions(input);
  await assert.rejects(checkApplicationRuntimeContainer(options, { ...protocol, browserWorker: async () => {
    write(input.destination, 'html/config.json', '{}');
    throw new Error('Synthetic browser failure');
  } }), (error) => {
    assert.ok(error instanceof AggregateError);
    assert.ok(error.errors.some((item) => /Synthetic browser failure/.test(item.message)));
    assert.ok(error.errors.some((item) => /changed, missing, or extra files/.test(item.message)));
    return true;
  });
  assert.deepEqual(protocol.states(), { imageExists: false, containerExists: false });
  const { browser } = failedBrowserReports(options);
  assert.equal(browser.context_unchanged, false);
  assert.equal(browser.cleanup.worker_descendants_reaped, false);
  assert.match(browser.failure.messages.join(' '), /Synthetic browser failure/);
  assert.match(browser.failure.messages.join(' '), /changed, missing, or extra files/);
});

test('a browser result cannot pass when its dedicated bridge cannot be removed', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input, { networkCleanupFails: true });
  const options = browserOptions(input);
  await assert.rejects(checkApplicationRuntimeContainer(options, { ...protocol,
    browserWorker: async (request) => browserFixtureEvidence(input, request) }), /Runtime check or cleanup failed/);
  const report = JSON.parse(readFileSync(options.reportPath));
  assert.equal(report.status, 'failed');
  assert.equal(report.failure.phase, 'runtime-cleanup');
  assert.ok(report.failure.messages.some((message) => message.includes('fixture network cleanup failed')));
  assert.deepEqual(report.cleanup, { container_removed: true, image_removed: true });
});

test('a successful browser fixture produces only failed diagnostics when runtime cleanup fails', async (t) => {
  const input = fixture(t);
  const protocol = await dockerFixture(t, input, { cleanupFails: true });
  const options = browserOptions(input);
  await assert.rejects(checkApplicationRuntimeContainer(options,
    { ...protocol, browserWorker: async (request) => browserFixtureEvidence(input, request) }));
  assert.equal(protocol.states().imageExists, false);
  const { runtime, browser } = failedBrowserReports(options);
  assert.deepEqual(runtime.cleanup, { container_removed: false, image_removed: true });
  assert.equal(browser.failure.phase, 'runtime-cleanup');
  assert.equal(browser.cleanup.worker_descendants_reaped, true);
});

test('browser startup rejects incomplete or unsafe option combinations before Docker', async (t) => {
  const input = fixture(t);
  createApplicationRuntimeContext(input);
  for (const change of [{ browserReportPath: undefined }, { browserChannel: 'chromium' },
    { browserStartup: false }, { browserReportPath: path.join(input.destination, 'browser.json') },
    { browserReportPath: path.join(input.temporary, 'browser-runtime.json') }]) {
    let called = false;
    await assert.rejects(checkApplicationRuntimeContainer({ ...browserOptions(input), ...change },
      { docker: async () => { called = true; throw new Error('Docker must not run'); }, browserWorker: async () => {} }));
    assert.equal(called, false);
  }
});

test('the browser bridge uses the existing guardian and excludes inherited Node/Python injection', async () => {
  const saved = { NODE_OPTIONS: process.env.NODE_OPTIONS, PYTHONPATH: process.env.PYTHONPATH };
  try {
    process.env.NODE_OPTIONS = '--require /unreviewed/browser-injection.js';
    process.env.PYTHONPATH = '/unreviewed/python';
    const script = "require('node:assert/strict').equal(process.env.NODE_OPTIONS, undefined);"
      + "require('node:assert/strict').equal(process.env.PYTHONPATH, undefined);process.stdout.write('owned-browser-fixture');";
    const result = await runApplicationBrowserProcess({ argv: [process.execPath, '-e', script], timeoutMs: 3000 });
    assert.equal(result.status, 'passed');
    assert.equal(result.descendants_reaped, true);
    assert.equal(result.guardian.sha256, record(ROOT, 'scripts/installer_startup_process.py').sha256);
    assert.equal(result.stdout_sha256, digest('owned-browser-fixture'));
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
});

test('a nonresponsive browser controller cannot extend the outer deadline or claim cleanup', { timeout: 25_000 }, async (t) => {
  const directory = mkdtempSync(path.join(os.tmpdir(), 'marty-browser-controller-fixture-'));
  const pidPath = path.join(directory, 'controller.pid');
  // Substitute only this test process's interpreter lookup. No guardian or
  // browser is launched; the owned controller fixture deliberately ignores
  // cancellation so the parent must abandon its wait without cleanup proof.
  write(directory, 'python3', `#!${process.execPath}\nconst fs=require('node:fs');process.on('SIGTERM',()=>{});fs.writeFileSync(${JSON.stringify(pidPath)},String(process.pid));setInterval(()=>{},1000);\n`, 0o755);
  const savedPath = process.env.PATH;
  let pid;
  t.after(async () => {
    if (pid) {
      try { process.kill(pid, 'SIGKILL'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
      for (let attempt = 0; attempt < 100; attempt++) {
        try { process.kill(pid, 0); } catch (error) { if (error.code === 'ESRCH') break; throw error; }
        await delay(10);
      }
      assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });
    }
    rmSync(directory, { recursive: true, force: true });
  });
  const started = Date.now();
  try {
    process.env.PATH = directory;
    await assert.rejects(runApplicationBrowserProcess({ argv: [process.execPath, '-e', 'process.exit(0)'], timeoutMs: 1 }),
      (error) => { assert.equal(error.cleanupComplete, false); assert.equal(error.processEvidence, undefined); return true; });
  } finally {
    if (savedPath === undefined) delete process.env.PATH;
    else process.env.PATH = savedPath;
    if (existsSync(pidPath)) pid = Number(readFileSync(pidPath, 'utf8'));
  }
  assert.ok(Number.isSafeInteger(pid) && pid > 1);
  assert.doesNotThrow(() => process.kill(pid, 0), 'The outer wait must not kill an unknown isolated owner');
  assert.ok(Date.now() - started < 20_000, 'The controller cancellation wait must remain bounded');
});

for (const outcome of ['immediate-success', 'immediate-failure', 'deadline']) {
  test(`the kernel browser owner reaps detached children after ${outcome} without a launch journal`, async (t) => {
    const directory = mkdtempSync(path.join(os.tmpdir(), 'marty-browser-owner-fixture-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const pidPath = path.join(directory, 'detached.pid');
    const heartbeat = path.join(directory, 'heartbeat');
    const descendant = `const fs=require('node:fs');process.on('SIGTERM',()=>{});setInterval(()=>fs.appendFileSync(${JSON.stringify(heartbeat)},'x'),10);`;
    const worker = `const fs=require('node:fs');const child=require('node:child_process').spawn(process.execPath,['-e',${JSON.stringify(descendant)}],{detached:true,stdio:'ignore'});fs.writeFileSync(${JSON.stringify(pidPath)},String(child.pid));`
      + (outcome === 'deadline' ? "process.on('SIGTERM',()=>{});setInterval(()=>{},1000);" : `process.exit(${outcome === 'immediate-success' ? 0 : 7});`);
    if (outcome === 'immediate-success') {
      const result = await runApplicationBrowserProcess({ argv: [process.execPath, '-e', worker], timeoutMs: 3000 });
      assert.equal(result.descendants_reaped, true);
    } else {
      await assert.rejects(runApplicationBrowserProcess({ argv: [process.execPath, '-e', worker], timeoutMs: outcome === 'deadline' ? 600 : 3000 }),
        (error) => { assert.equal(error.cleanupComplete, true); return true; });
    }
    const pid = Number(readFileSync(pidPath, 'utf8'));
    assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' }, 'The adopted detached process must be reaped, not merely signalled');
    if (outcome === 'deadline') {
      const stopped = readFileSync(heartbeat);
      assert.ok(stopped.length > 0);
      await delay(80);
      assert.deepEqual(readFileSync(heartbeat), stopped);
    }
  });
}

for (const [label, options] of [
  ['corrupt immutable resource', { corrupt: 'assets/application.js' }],
  ['unreadable Nginx resource', { unreadable: true }],
  ['non-loopback published port', { badPort: true }],
  ['failed image build', { buildFails: true }],
  ['failed container cleanup', { cleanupFails: true }],
]) {
  test(`Docker fixture rejects ${label} and attempts owned cleanup without a report`, async (t) => {
    const input = fixture(t);
    const protocol = await dockerFixture(t, input, options);
    const reportPath = path.join(input.temporary, 'runtime.json');
    await assert.rejects(checkApplicationRuntimeContainer({ context: input.destination, reportPath }, protocol));
    assert.equal(existsSync(reportPath), false);
    assert.equal(protocol.states().imageExists, false);
    if (!options.cleanupFails) assert.equal(protocol.states().containerExists, false);
  });
}
