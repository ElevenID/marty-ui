// Exercise the actual packaged worker as the image's default user. Only
// the public JWK and one signature cross the process boundary.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { once } from 'node:events';

const image = process.argv[2];
assert.ok(image && !image.startsWith('-'));
const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const now = Math.floor(Date.now() / 1000);
const operation = {
  format: 'dc+sd-jwt', algorithm: 'EdDSA',
  issuer_id: 'did:example:container', verification_method_id: 'did:example:container#issuer',
  issuer_jwk: publicKey.export({ format: 'jwk' }),
  credential_id: 'urn:uuid:0d1c3dbf-69eb-4bd1-a737-1cbc390d87df',
  vct: 'urn:example:container', issued_at: now, expires_at: now + 600,
  claims: { example: 'synthetic' }, selective_disclosure: ['example'],
};

function frame(value) {
  const bytes = Buffer.from(JSON.stringify(value));
  const size = Buffer.alloc(4);
  size.writeUInt32BE(bytes.length);
  return Buffer.concat([size, bytes]);
}

const worker = spawn('docker', [
  'run', '--rm', '--pull=never', '--network=none', '--read-only', '--cap-drop=ALL',
  '--security-opt=no-new-privileges', '-i', '--entrypoint', '/usr/local/bin/marty-oid4vcgo-issuer', image,
], { stdio: ['pipe', 'pipe', 'inherit'], timeout: 30000 });
const closed = once(worker, 'close');
let pending = Buffer.alloc(0);
let expected;
let complete = false;
worker.stdin.write(frame(operation));
try {
  for await (const chunk of worker.stdout) {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 4) {
      const size = pending.readUInt32BE();
      assert.ok(!complete && size > 0 && size <= 4 * 1024 * 1024);
      if (pending.length < 4 + size) break;
      const msg = JSON.parse(pending.subarray(4, 4 + size));
      pending = pending.subarray(4 + size);
      if (!expected) {
        assert.equal(msg.kind, 'sign');
        const input = Buffer.from(msg.payload, 'base64url');
        const parts = input.toString('ascii').split('.');
        assert.equal(parts.length, 2);
        const [header, claims] = parts.map(part => JSON.parse(Buffer.from(part, 'base64url')));
        assert.equal(header.alg, operation.algorithm);
        assert.equal(header.kid, operation.verification_method_id);
        assert.equal(header.typ, operation.format);
        assert.equal(claims.iss, operation.issuer_id);
        assert.equal(claims.jti, operation.credential_id);
        assert.equal(claims.vct, operation.vct);
        assert.ok(!Object.hasOwn(claims, 'example'));
        const signature = sign(null, input, privateKey).toString('base64url');
        expected = input.toString('ascii') + '.' + signature;
        worker.stdin.end(frame({ kind: 'signature', signature }));
      } else {
        assert.equal(msg.kind, 'credential');
        const segments = msg.credential.split('~');
        assert.equal(segments.length, 3);
        const [jwt, disclosure, end] = segments;
        assert.equal(jwt, expected);
        assert.equal(end, '');
        const [h, p, s] = jwt.split('.');
        assert.ok(verify(null, Buffer.from(h + '.' + p), publicKey, Buffer.from(s, 'base64url')));
        const signed = JSON.parse(Buffer.from(p, 'base64url'));
        assert.equal(signed._sd_alg, 'sha-256');
        assert.ok(signed._sd.includes(createHash('sha256').update(disclosure).digest('base64url')));
        assert.deepEqual(JSON.parse(Buffer.from(disclosure, 'base64url')).slice(1), ['example', 'synthetic']);
        complete = true;
      }
    }
  }
  assert.deepEqual(await closed, [0, null]);
  assert.ok(complete && pending.length === 0);
  console.log('Packaged issuer completed one offline SD-JWT exchange');
} finally {
  worker.stdin.destroy();
  if (worker.exitCode === null) worker.kill();
}
