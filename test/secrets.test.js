import { test } from 'node:test';
import assert from 'node:assert/strict';

import { detectSecrets, RULES } from '../src/secrets.js';
import { redact, redactConnectionString } from '../src/redact.js';
import { decodeJwt } from '../src/jwt.js';
import { entropy, locate } from '../src/util.js';
import { anonJwt, fakes, hex, jwt, rand } from './helpers.js';

const minified = (value) => `(()=>{const a=1,k="${value}";fetch("/x",{headers:{k}})})();`;

test('every rule has a fake to test against', () => {
  for (const { id } of RULES) assert.ok(fakes[id], `missing fake for rule ${id}`);
});

for (const [ruleId, make] of Object.entries(fakes)) {
  test(`detects ${ruleId}`, () => {
    const value = make();
    const hits = detectSecrets(minified(value));
    const hit = hits.find((found) => found.ruleId === ruleId);
    assert.ok(hit, `expected a ${ruleId} hit, got: ${hits.map((h) => h.ruleId).join(', ') || 'nothing'}`);
    assert.equal(hits.length, 1, `one secret must give one hit, got: ${hits.map((h) => h.ruleId).join(', ')}`);
  });
}

test('the redacted form never contains the secret', () => {
  for (const [ruleId, make] of Object.entries(fakes)) {
    const value = make();
    const [hit] = detectSecrets(minified(value));
    assert.ok(!hit.redacted.includes(value), `${ruleId} was printed in full`);
    const middle = value.slice(Math.floor(value.length / 2) - 4, Math.floor(value.length / 2) + 4);
    if (ruleId !== 'private-key') assert.ok(!hit.redacted.includes(middle), `${ruleId} leaks its middle`);
  }
});

test('ignores keys that are public by design', () => {
  const text = [
    `stripe("pk_${'live'}_${rand(40)}")`,
    `supabaseKey:"${anonJwt()}"`,
    `key:"sb_publishable_${rand(31)}"`,
    `posthog.init("phc_${rand(43)}")`,
    `mapboxgl.accessToken="pk.${rand(60)}.${rand(22)}"`,
  ].join(';');
  assert.deepEqual(detectSecrets(text), []);
});

test('ignores placeholders, examples and documentation', () => {
  const text = [
    'OPENAI_API_KEY="sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
    'aws="AKIAIOSFODNN7EXAMPLE"',
    'url="postgresql://user:password@localhost:5432/mydb"',
    'url2="postgres://postgres:${DB_PASSWORD}@db:5432/app"',
    'stripe="sk_live_your_api_key_here_0000000000"',
  ].join('\n');
  assert.deepEqual(detectSecrets(text), []);
});

test('ignores ordinary app code that mentions secrets', () => {
  const text = [
    'password:"Enter your password to continue"',
    'authTokenExpired:"auth.errors.token-expired-message"',
    `sha:"${hex(64)}"`,
    'id:"3f2b8c1e-7a4d-4e9b-9c1a-5d6e7f8a9b0c"',
    'const accessTokenKey="app_access_token_storage_key"',
    'Array.from("abc")',
  ].join(';');
  assert.deepEqual(detectSecrets(text), []);
});

test('flags a random value stored under a secret-sounding name', () => {
  const [hit] = detectSecrets(`const cfg={clientSecret:"${rand(40)}"}`);
  assert.equal(hit.ruleId, 'generic-secret');
  assert.equal(hit.severity, 'medium');
  assert.match(hit.name, /clientSecret/);
});

test('reads the role inside Supabase JWTs', () => {
  assert.equal(detectSecrets(`k="${anonJwt()}"`).length, 0);
  assert.equal(detectSecrets(`k="${jwt({ role: 'authenticated', sub: 'abc' })}"`).length, 0);
  const [hit] = detectSecrets(`k="${fakes['supabase-service-role']()}"`);
  assert.equal(hit.severity, 'critical');
});

test('reports where each hit starts', () => {
  const value = fakes['github-token']();
  const text = `line one\nline two\n  token = "${value}"`;
  const [hit] = detectSecrets(text);
  assert.equal(text.slice(hit.index, hit.index + value.length), value);
  assert.deepEqual(locate(text, hit.index), { line: 3, column: 12 });
});

test('finds several different secrets in one file', () => {
  const text = `${minified(fakes['openai-key']())}\n${minified(fakes['live-secret-key']())}`;
  assert.deepEqual(
    detectSecrets(text).map((hit) => hit.ruleId),
    ['openai-key', 'live-secret-key'],
  );
});

test('redact helpers', () => {
  assert.equal(redact('short'), 'sho...');
  assert.match(redact('abcdefghijklmnopqrstuvwxyz0123456789'), /^abcdefgh\.\.\.6789 \(36 chars\)$/);
  assert.equal(redactConnectionString(`postgres${'://'}bob:hunter2@db.host:5432`), `postgres${'://'}bob:****@db.host:5432`);
});

test('decodeJwt returns null for junk', () => {
  assert.equal(decodeJwt('not.a.jwt'), null);
  assert.equal(decodeJwt('one-part'), null);
  assert.equal(decodeJwt(anonJwt('abc')).payload.ref, 'abc');
});

test('entropy separates words from random keys', () => {
  assert.ok(entropy('aaaaaaaaaaaaaaaa') < 1);
  assert.ok(entropy(rand(40)) > 4);
});
