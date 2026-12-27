import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import { checkFiles, checkLocalFiles } from '../src/checks/files.js';
import { checkFirebase } from '../src/checks/firebase.js';
import { checkHeaders } from '../src/checks/headers.js';
import { checkSecrets } from '../src/checks/secrets.js';
import { checkSupabase } from '../src/checks/supabase.js';
import { extractConfig } from '../src/config.js';
import { discoverChunks, extractAssets, inScope, pickPages, siteKey } from '../src/crawl.js';
import { createFetcher } from '../src/fetcher.js';
import { grade } from '../src/grade.js';
import { anonJwt, fakeFetch, fakes, rand } from './helpers.js';

// --- crawl ---------------------------------------------------------------

test('siteKey groups hosts by owner', () => {
  assert.equal(siteKey('www.example.com'), 'example.com');
  assert.equal(siteKey('cdn.shop.example.co.uk'), 'example.co.uk');
  assert.equal(siteKey('myapp.vercel.app'), 'myapp.vercel.app');
  assert.equal(siteKey('localhost'), 'localhost');
  assert.equal(siteKey('127.0.0.1'), '127.0.0.1');
});

test('inScope keeps the owner\'s hosts and drops strangers', () => {
  assert.ok(inScope('https://cdn.example.com/a.js', 'https://www.example.com/'));
  assert.ok(!inScope('https://evil.com/a.js', 'https://www.example.com/'));
  assert.ok(inScope('https://b.stripecdn.com/a.js', 'https://stripe.com/'), 'asset host carrying the site name');
  assert.ok(!inScope('https://cdn.jsdelivr.net/a.js', 'https://app.io/'), 'short names do not match by accident');
  assert.ok(!inScope('https://other.vercel.app/a.js', 'https://myapp.vercel.app/'));
  assert.ok(!inScope('mailto:me@example.com', 'https://example.com/'));
});

test('extractAssets reads scripts, preloads and links', () => {
  const html = `<script src="/a.js"></script><script type=module src=b.js></script><script>inline()</script>
    <link rel="modulepreload" href="/c.js"><link rel="preload" as="script" href="/d.js?v=1&amp;x=2">
    <link rel="preload" as="font" href="/f.woff2"><link rel="stylesheet" href="/s.css">
    <a href='/about#team'>About</a>`;
  const { scripts, links } = extractAssets(html, 'https://x.test/app/');
  assert.deepEqual(scripts, ['https://x.test/a.js', 'https://x.test/app/b.js', 'https://x.test/c.js', 'https://x.test/d.js?v=1&x=2']);
  assert.deepEqual(links, ['https://x.test/about']);
});

test('pickPages prefers login-style pages and skips assets and other sites', () => {
  const links = ['https://x.test/blog', 'https://x.test/logo.png', 'https://y.test/login', 'https://x.test/dashboard', 'https://x.test/', 'https://x.test/blog?page=2'];
  assert.deepEqual(pickPages(links, 'https://x.test/', 5), ['https://x.test/dashboard', 'https://x.test/blog']);
  assert.deepEqual(pickPages(links, 'https://x.test/', 1), ['https://x.test/dashboard']);
});

test('discoverChunks resolves chunk names the way bundlers write them', () => {
  const vite = discoverChunks('import("./lazy-1.js");x("assets/other-2.js")', 'https://x.test/assets/index.js', 'https://x.test/');
  assert.deepEqual(vite, [['https://x.test/assets/lazy-1.js'], ['https://x.test/assets/other-2.js', 'https://x.test/assets/assets/other-2.js']]);
  const next = discoverChunks('a=["static/chunks/pages/login-9.js"]', 'https://x.test/_next/static/b/_buildManifest.js', 'https://x.test/');
  assert.deepEqual(next[0], ['https://x.test/_next/static/chunks/pages/login-9.js', 'https://x.test/static/chunks/pages/login-9.js']);
});

// --- fetcher -------------------------------------------------------------

test('the fetcher refuses anything but GET and HEAD', async () => {
  const fetcher = createFetcher({ fetchImpl: fakeFetch(() => ({ body: 'ok' })) });
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    await assert.rejects(fetcher.request('https://x.test/', { method }), /read-only/);
  }
  assert.equal((await fetcher.get('https://x.test/')).text, 'ok');
  assert.equal((await fetcher.head('https://x.test/')).status, 200);
});

test('the fetcher stops at its request budget', async () => {
  const fetchImpl = fakeFetch(() => ({ body: 'ok' }));
  const fetcher = createFetcher({ fetchImpl, maxRequests: 3 });
  const answers = await Promise.all(Array.from({ length: 5 }, () => fetcher.get('https://x.test/')));
  assert.equal(fetchImpl.calls.length, 3);
  assert.equal(answers.filter((answer) => answer.error === 'request budget reached').length, 2);
  assert.equal(fetcher.stats.skipped, 2);
});

test('the fetcher limits parallel requests', async () => {
  let active = 0;
  let peak = 0;
  const fetchImpl = async () => {
    active += 1;
    peak = Math.max(peak, active);
    await new Promise((resolve) => setTimeout(resolve, 5));
    active -= 1;
    return new Response('ok');
  };
  const fetcher = createFetcher({ fetchImpl, concurrency: 2 });
  await Promise.all(Array.from({ length: 9 }, () => fetcher.get('https://x.test/')));
  assert.equal(peak, 2);
});

test('the fetcher works against a real server: size cap, redirect, timeout', async () => {
  const server = createServer((request, response) => {
    if (request.url === '/big') return response.end('x'.repeat(500_000));
    if (request.url === '/moved') return response.writeHead(302, { location: '/big' }).end();
    if (request.url === '/slow') return undefined; // never answers
    return response.end(request.headers['user-agent']);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  try {
    const fetcher = createFetcher({ timeoutMs: 300 });
    const big = await fetcher.get(`${origin}/big`, { limit: 10_000 });
    assert.equal(big.text.length, 10_000);
    assert.equal(big.truncated, true);
    const moved = await fetcher.get(`${origin}/moved`, { limit: 100 });
    assert.equal(moved.url, `${origin}/big`);
    assert.match((await fetcher.get(`${origin}/`)).text, /^unlatched /);
    const slow = await fetcher.get(`${origin}/slow`);
    assert.equal(slow.status, 0);
    assert.equal(slow.error, 'timed out');
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

// --- config --------------------------------------------------------------

test('extractConfig pairs each Supabase project with its own key', () => {
  const a = 'aaaaaaaaaaaaaaaaaaaa';
  const b = 'bbbbbbbbbbbbbbbbbbbb';
  const text = `x("https://${a}.supabase.co","${anonJwt(a)}");y("https://${b}.supabase.co","${anonJwt(b)}");
    c.from("orders");c.storage.from("uploads");Array.from("nope");Buffer.from("nope")`;
  const { supabase } = extractConfig([{ text }]);
  assert.equal(supabase.projects.get(a).key, anonJwt(a));
  assert.equal(supabase.projects.get(b).key, anonJwt(b));
  assert.deepEqual([...supabase.tables], ['orders']);
  assert.deepEqual([...supabase.buckets], ['uploads']);
});

test('extractConfig accepts the new publishable key format and never a service key', () => {
  const ref = 'cccccccccccccccccccc';
  const publishable = `sb_publishable_${rand(31)}`;
  const { supabase } = extractConfig([{ text: `u="https://${ref}.supabase.co";k="${publishable}";s="${fakes['supabase-service-role']()}"` }]);
  assert.equal(supabase.projects.get(ref).key, publishable);
});

test('extractConfig finds Firebase settings', () => {
  const text = 'cfg={projectId:"my-app-1234",databaseURL:"https://my-app-1234-default-rtdb.europe-west1.firebasedatabase.app"};db.collection("users");collection(db,"orders")';
  const { firebase } = extractConfig([{ text }]);
  assert.deepEqual([...firebase.projects], ['my-app-1234']);
  assert.deepEqual([...firebase.databases], ['https://my-app-1234-default-rtdb.europe-west1.firebasedatabase.app']);
  assert.deepEqual([...firebase.collections].sort(), ['orders', 'users']);
});

// --- checks --------------------------------------------------------------

test('checkSecrets reports a repeated key once and counts the other files', async () => {
  const key = fakes['anthropic-key']();
  const { findings } = await checkSecrets([
    { url: 'a.js', text: `k="${key}"` },
    { url: 'b.js', text: `\n\nk="${key}"` },
  ]);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].where, 'a.js:1:4');
  assert.match(findings[0].evidence, /Also in 1 other file\./);
});

test('Google keys: Firebase config keys are skipped, others flagged, --verify decides', async () => {
  const key = fakes['google-api-key']();
  const firebaseConfig = [{ url: 'a.js', text: `{apiKey:"${key}",authDomain:"x.firebaseapp.com"}` }];
  const bare = [{ url: 'a.js', text: `const GEMINI="${key}"` }];
  assert.equal((await checkSecrets(firebaseConfig)).findings.length, 0);
  assert.equal((await checkSecrets(bare)).findings[0].severity, 'medium');

  const accepts = fakeFetch(() => ({ body: { models: [] } }));
  const { findings: [live] } = await checkSecrets(firebaseConfig, { verify: true, fetcher: createFetcher({ fetchImpl: accepts }) });
  assert.equal(live.severity, 'critical');
  assert.equal(accepts.calls[0].headers['x-goog-api-key'], key, 'key travels in a header, not the URL');
  assert.ok(!accepts.calls[0].url.includes(key));

  // Verification only raises severity. A refusal or a failed test never hides the finding.
  const refuses = createFetcher({ fetchImpl: fakeFetch(() => ({ status: 403, body: {} })) });
  const refused = await checkSecrets(bare, { verify: true, fetcher: refuses });
  assert.equal(refused.findings[0].severity, 'medium');
  assert.deepEqual(refused.notes, []);
  assert.equal((await checkSecrets(firebaseConfig, { verify: true, fetcher: refuses })).findings.length, 0);

  for (const answer of [{ status: 429, body: {} }, { status: 503, body: {} }]) {
    const flaky = await checkSecrets(bare, { verify: true, fetcher: createFetcher({ fetchImpl: fakeFetch(() => answer) }) });
    assert.equal(flaky.findings[0].severity, 'medium');
    assert.match(flaky.notes[0], new RegExp(`Could not test Google API key .+ \\(HTTP ${answer.status}\\)`));
    assert.ok(!flaky.notes[0].includes(key));
  }
  const offline = async () => {
    throw new TypeError('fetch failed');
  };
  const unreachable = await checkSecrets(bare, { verify: true, fetcher: createFetcher({ fetchImpl: offline }) });
  assert.equal(unreachable.findings.length, 1);
  assert.match(unreachable.notes[0], /fetch failed/);
});

test('checkSupabase: locked tables, empty tables and rejected keys give no finding', async () => {
  const ref = 'dddddddddddddddddddd';
  const supabase = { projects: new Map([[ref, { ref, url: `https://${ref}.supabase.co`, key: anonJwt(ref) }]]), tables: new Set(['locked', 'empty', 'gone']) };
  const fetchImpl = fakeFetch((url) => {
    if (url.pathname === '/rest/v1/locked') return { status: 401, body: { code: '42501' } };
    if (url.pathname === '/rest/v1/empty') return { body: [] };
    return { status: 404, body: {} };
  });
  const { findings } = await checkSupabase(supabase, createFetcher({ fetchImpl }));
  assert.deepEqual(findings, []);

  const rejected = fakeFetch(() => ({ status: 401, body: { message: 'Invalid API key' } }));
  assert.deepEqual((await checkSupabase(supabase, createFetcher({ fetchImpl: rejected }))).findings, []);
  assert.equal(rejected.calls.length, 11, 'stops after the first batch once the key is rejected');
});

test('checkSupabase: finds tables the code never names, using common names and API hints', async () => {
  const ref = 'ffffffffffffffffffff';
  const supabase = { projects: new Map([[ref, { ref, url: `https://${ref}.supabase.co`, key: anonJwt(ref) }]]), tables: new Set() };
  const fetchImpl = fakeFetch((url) => {
    // A current Supabase project: the table listing is closed to the public key.
    if (url.pathname === '/rest/v1/') return { status: 401, body: { message: 'Invalid API key', hint: 'Only the `service_role` API key can be used for this endpoint.' } };
    if (url.pathname === '/rest/v1/users') return { status: 404, body: { code: 'PGRST205', hint: "Perhaps you meant the table 'public.member_records'" } };
    if (url.pathname === '/rest/v1/member_records') return { body: [{ id: 1, email: 'private@x.test' }], headers: { 'content-range': '0-0/57' } };
    if (url.pathname === '/rest/v1/products') return { body: [{ id: 1, title: 'Mug' }], headers: { 'content-range': '0-0/3' } };
    if (url.pathname.startsWith('/rest/v1/')) return { status: 404, body: { code: 'PGRST205', hint: null } };
    return { status: 404, body: {} };
  });
  const { findings, notes } = await checkSupabase(supabase, createFetcher({ fetchImpl }));
  assert.deepEqual(findings.map((finding) => [finding.id, finding.title]), [
    ['supabase-table-exposed', 'Supabase table "member_records" is readable by anyone'],
    ['supabase-table-public', 'Supabase table "products" is readable without signing in'],
  ]);
  assert.match(findings[0].evidence, /^57 rows readable/);
  assert.ok(!JSON.stringify(findings).includes('private@x.test'));
  assert.match(notes[0], /tested 43 table names/);
  const probes = fetchImpl.calls.filter((call) => call.url.includes('/rest/v1/') && !call.url.endsWith('/rest/v1/'));
  assert.equal(new Set(probes.map((call) => call.url)).size, probes.length, 'no table is asked twice');
  assert.ok(probes.length <= 60);
});

test('checkSupabase: a project without a key is noted, not probed', async () => {
  const fetchImpl = fakeFetch(() => ({ body: [] }));
  const supabase = { projects: new Map([['x', { ref: 'x', url: 'https://x.supabase.co', key: null }]]), tables: new Set(['t']) };
  const { findings, notes } = await checkSupabase(supabase, createFetcher({ fetchImpl }));
  assert.deepEqual(findings, []);
  assert.equal(fetchImpl.calls.length, 0);
  assert.match(notes[0], /no public key/);
});

test('checkSupabase reports listed storage buckets', async () => {
  const ref = 'eeeeeeeeeeeeeeeeeeee';
  const supabase = { projects: new Map([[ref, { ref, url: `https://${ref}.supabase.co`, key: 'k' }]]), tables: new Set() };
  const fetchImpl = fakeFetch((url) => (url.pathname === '/storage/v1/bucket' ? { body: [{ name: 'avatars', public: true }, { name: 'invoices', public: false }] } : { status: 404, body: {} }));
  const { findings } = await checkSupabase(supabase, createFetcher({ fetchImpl }));
  assert.equal(findings[0].id, 'supabase-buckets-listed');
  assert.match(findings[0].evidence, /2 buckets: avatars, invoices\. Public: avatars\./);
});

test('checkFirebase: open Firestore collection with personal data is critical, locked is silent', async () => {
  const firebase = { databases: new Set(['https://app.firebaseio.com']), projects: new Set(['app']), collections: new Set(['users', 'posts', 'locked']) };
  const fetchImpl = fakeFetch((url) => {
    if (url.hostname === 'app.firebaseio.com') return { status: 401, body: { error: 'Permission denied' } };
    if (url.pathname.endsWith('/documents/users')) return { body: { documents: [{ fields: { email: { stringValue: 'private@x.test' }, name: {} } }] } };
    if (url.pathname.endsWith('/documents/posts')) return { body: { documents: [{ fields: { title: {} } }] } };
    return { status: 403, body: {} };
  });
  const findings = await checkFirebase(firebase, createFetcher({ fetchImpl }));
  assert.deepEqual(findings.map((finding) => [finding.id, finding.severity]), [
    ['firestore-collection-exposed', 'critical'],
    ['firestore-collection-public', 'medium'],
  ]);
  assert.ok(!JSON.stringify(findings).includes('private@x.test'));
});

test('checkFiles ignores sites that answer every path with HTML or junk', async () => {
  const spa = fakeFetch(() => ({ body: '<!DOCTYPE html><html><body>app</body></html>', headers: { 'content-type': 'text/html' } }));
  assert.deepEqual(await checkFiles('https://x.test/', createFetcher({ fetchImpl: spa })), []);
  for (const body of ['OK', 'ok=true', 'window.app=1;var a=2', '<html>\nAPI_KEY=abc\n</html>']) {
    const junk = fakeFetch(() => ({ body }));
    assert.deepEqual(await checkFiles('https://x.test/', createFetcher({ fetchImpl: junk })), [], body);
  }
});

test('checkFiles reports real leaks and hides the values', async () => {
  const fetchImpl = fakeFetch((url) => {
    if (url.pathname === '/.env.production') return { body: 'export STRIPE_SECRET=sk_whatever\nDB_PASS="p4ss"\n' };
    if (url.pathname === '/backup.sql') return { body: '-- dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);' };
    if (url.pathname === '/serviceAccountKey.json') return { body: `{"type":"service_account","private_key":"-----BEGIN ${'PRIVATE'} KEY-----\\nabc"}` };
    return undefined;
  });
  const findings = await checkFiles('https://x.test/deep/page', createFetcher({ fetchImpl }));
  assert.deepEqual(findings.map((finding) => finding.where).sort(), [
    'https://x.test/.env.production',
    'https://x.test/backup.sql',
    'https://x.test/serviceAccountKey.json',
  ]);
  const env = findings.find((finding) => finding.where.endsWith('.env.production'));
  assert.match(env.evidence, /STRIPE_SECRET, DB_PASS/);
  assert.ok(!JSON.stringify(findings).includes('p4ss'));
});

test('checkLocalFiles flags files that would be published with the folder', () => {
  const findings = checkLocalFiles({ names: ['index.html', '.env', '.env.example', 'assets/app.js.map', 'old/dump.sql'], hasGitFolder: true });
  assert.deepEqual(findings.map((finding) => [finding.where, finding.severity]), [
    ['.env', 'critical'],
    ['old/dump.sql', 'high'],
    ['assets/app.js.map', 'low'],
    ['.git', 'high'],
  ]);
});

test('checkHeaders: a hardened response is clean', () => {
  const headers = new Headers({
    'strict-transport-security': 'max-age=1',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  });
  assert.deepEqual(checkHeaders({ url: 'https://x.test/', headers }), []);
});

test('checkHeaders: plain HTTP, wildcard CORS with credentials, weak cookies', () => {
  const headers = new Headers({ 'access-control-allow-origin': '*', 'access-control-allow-credentials': 'true' });
  headers.append('set-cookie', 'auth_token=abc; Path=/; Secure');
  headers.append('set-cookie', 'theme=dark; Path=/');
  const found = checkHeaders({ url: 'http://x.test/', headers }).map((finding) => finding.id);
  assert.deepEqual(found, ['no-https', 'missing-security-headers', 'cors-wildcard-credentials', 'weak-session-cookie']);
  const local = checkHeaders({ url: 'http://localhost:3000/', headers: new Headers() }).map((finding) => finding.id);
  assert.deepEqual(local, ['missing-security-headers'], 'localhost is not blamed for plain HTTP');
});

// --- grade ---------------------------------------------------------------

test('grade is strict about critical and high findings', () => {
  const counts = (critical, high, medium, low) => ({ critical, high, medium, low });
  assert.deepEqual(grade(counts(0, 0, 0, 0)), { score: 100, grade: 'A' });
  assert.equal(grade(counts(0, 0, 0, 4)).grade, 'A');
  assert.equal(grade(counts(0, 0, 2, 2)).grade, 'B');
  assert.equal(grade(counts(0, 1, 0, 0)).grade, 'C');
  assert.equal(grade(counts(0, 3, 0, 0)).grade, 'D');
  assert.equal(grade(counts(1, 0, 0, 0)).grade, 'F');
  assert.equal(grade(counts(9, 9, 9, 9)).score, 0);
});
