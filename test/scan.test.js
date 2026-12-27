import { test } from 'node:test';
import assert from 'node:assert/strict';

import { scan } from '../src/scan.js';
import { formatJson, formatMarkdown, formatPrompt, formatSarif, formatText } from '../src/report.js';
import { cleanSite, leakySite, PRIVATE_VALUES, RTDB, secrets, SUPABASE } from './sites.js';

const ids = (result) => result.findings.map((finding) => finding.id).sort();

test('finds every planted problem on the leaky site', async () => {
  const result = await scan('https://leaky.test', { fetchImpl: leakySite() });

  assert.deepEqual(ids(result), [
    'exposed-file:/.env',
    'exposed-file:/.git/HEAD',
    'firebase-rtdb-open',
    'github-token',
    'live-secret-key',
    'missing-security-headers',
    'openai-key',
    'source-maps-public',
    'supabase-email-unconfirmed',
    'supabase-schema-visible',
    'supabase-table-exposed',
    'supabase-table-public',
    'weak-session-cookie',
  ]);
  assert.equal(result.grade, 'F');
  assert.deepEqual(result.counts, { critical: 6, high: 1, medium: 2, low: 4 });
  assert.equal(result.stats.pages, 2);
  assert.equal(result.stats.scripts, 4);
});

test('findings are ordered most severe first and carry what a person needs to act', async () => {
  const result = await scan('https://leaky.test', { fetchImpl: leakySite() });
  const order = result.findings.map((finding) => finding.severity);
  assert.deepEqual(order, [...order].sort((a, b) => ['critical', 'high', 'medium', 'low'].indexOf(a) - ['critical', 'high', 'medium', 'low'].indexOf(b)));
  for (const finding of result.findings) {
    for (const field of ['id', 'check', 'severity', 'title', 'where', 'evidence', 'why', 'fix']) {
      assert.ok(finding[field], `${finding.id} has no ${field}`);
    }
  }

  const table = result.findings.find((finding) => finding.id === 'supabase-table-exposed');
  assert.match(table.title, /"profiles"/);
  assert.match(table.evidence, /1,204 rows/);
  assert.match(table.evidence, /email, phone/);
  assert.match(table.snippet, /enable row level security/);

  const lazy = result.findings.find((finding) => finding.id === 'live-secret-key');
  assert.match(lazy.where, /chunk-lazy\.js:1:\d+$/, 'secret in a lazy chunk is located');
  const fromMap = result.findings.find((finding) => finding.id === 'github-token');
  assert.match(fromMap.where, /index-abc\.js\.map/, 'secret inside a source map is located');
});

test('no report format ever shows a secret or a row value', async () => {
  const result = await scan('https://leaky.test', { fetchImpl: leakySite() });
  const forbidden = [...Object.values(secrets), ...Object.values(PRIVATE_VALUES)];
  for (const format of [formatText, formatJson, formatMarkdown, formatPrompt, formatSarif]) {
    const output = format(result, { version: 'test' });
    for (const value of forbidden) assert.ok(!output.includes(value), `${format.name} printed a private value`);
  }
});

test('only sends GET requests and stays inside the request budget', async () => {
  const fetchImpl = leakySite();
  const result = await scan('https://leaky.test', { fetchImpl });
  assert.ok(fetchImpl.calls.length > 20);
  assert.ok(fetchImpl.calls.every((call) => call.method === 'GET'));
  assert.equal(result.stats.requests, fetchImpl.calls.length);
  assert.ok(result.stats.requests <= 160);
  // Third-party scripts are not the site owner's code and are not fetched.
  assert.ok(!fetchImpl.calls.some((call) => call.url.includes('googletagmanager')));
  // The public key is sent only to the project it belongs to.
  for (const call of fetchImpl.calls) {
    if (call.headers.apikey) assert.ok(call.url.startsWith(SUPABASE), `key sent to ${call.url}`);
  }
  assert.ok(fetchImpl.calls.some((call) => call.url === `${RTDB}/.json?shallow=true`));
});

test('a correctly set up site gets a clean report', async () => {
  const result = await scan('https://clean.test', { fetchImpl: cleanSite() });
  assert.deepEqual(result.findings, []);
  assert.equal(result.grade, 'A');
  assert.equal(result.score, 100);
});

test('--only and --skip choose the checks', async () => {
  const only = await scan('https://leaky.test', { fetchImpl: leakySite(), only: ['headers'] });
  assert.deepEqual(ids(only), ['missing-security-headers', 'weak-session-cookie']);
  const skipped = await scan('https://leaky.test', { fetchImpl: leakySite(), skip: ['supabase', 'firebase', 'files'] });
  assert.ok(!skipped.findings.some((finding) => ['supabase', 'firebase', 'files'].includes(finding.check)));
  await assert.rejects(scan('https://leaky.test', { fetchImpl: leakySite(), only: ['nope'] }), /Unknown check/);
});

test('--ignore leaves out accepted findings, says so, and regrades', async () => {
  const result = await scan('https://leaky.test', {
    fetchImpl: leakySite(),
    only: ['headers', 'files'],
    ignore: ['missing-security-headers', 'exposed-file:*', 'no-such-id'],
  });
  assert.deepEqual(ids(result), ['weak-session-cookie']);
  assert.equal(result.ignored, 3);
  assert.equal(result.grade, 'A');
  assert.deepEqual(result.counts, { critical: 0, high: 0, medium: 1, low: 0 });
  assert.ok(result.notes.some((note) => /3 findings left out by --ignore: .*exposed-file:\/\.env/.test(note)));

  const untouched = await scan('https://leaky.test', { fetchImpl: leakySite(), only: ['headers'], ignore: ['missing'] });
  assert.equal(untouched.ignored, 0, 'an id must match in full unless the pattern ends with *');
});

test('a small request budget degrades with a note instead of failing', async () => {
  const result = await scan('https://leaky.test', { fetchImpl: leakySite(), maxRequests: 6 });
  assert.equal(result.stats.requests, 6);
  assert.ok(result.notes.some((note) => /request budget/.test(note)));
});

test('an unreachable site is a clear error', async () => {
  const fetchImpl = async () => {
    throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } });
  };
  await assert.rejects(scan('https://nowhere.test', { fetchImpl }), /Could not reach https:\/\/nowhere\.test \(domain not found\)/);
});

test('rejects targets that are neither a site nor a folder', async () => {
  await assert.rejects(scan('not a thing'), /not a website address or an existing folder/);
  await assert.rejects(scan(''), /Give a website address/);
});
