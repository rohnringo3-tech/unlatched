import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { run, VERSION } from '../src/cli.js';
import { fakes } from './helpers.js';
import { cleanSite, leakySite } from './sites.js';

const BIN = fileURLToPath(new URL('../bin/unlatched.js', import.meta.url));

function capture() {
  const chunks = [];
  return { write: (chunk) => chunks.push(String(chunk)), isTTY: false, text: () => chunks.join('') };
}

async function cli(args, fetchImpl) {
  const stdout = capture();
  const stderr = capture();
  const code = await run(args, { stdout, stderr, env: {}, fetchImpl });
  return { code, out: stdout.text(), err: stderr.text() };
}

let folder;
const key = fakes['openai-key']();

before(async () => {
  folder = await mkdtemp(join(tmpdir(), 'unlatched-'));
  await mkdir(join(folder, 'assets'));
  await mkdir(join(folder, 'node_modules', 'pkg'), { recursive: true });
  await writeFile(join(folder, 'index.html'), '<script src="/assets/app.js"></script>');
  await writeFile(join(folder, 'assets', 'app.js'), `const client=new OpenAI({apiKey:"${key}"});`);
  await writeFile(join(folder, 'assets', 'app.js.map'), '{"version":3,"sources":[],"mappings":""}');
  await writeFile(join(folder, '.env'), 'SECRET=1');
  await writeFile(join(folder, 'node_modules', 'pkg', 'index.js'), `x="${fakes['github-token']()}"`);
});
after(() => rm(folder, { recursive: true, force: true }));

test('text report for a leaky site: exit code 1, findings, grade and next step', async () => {
  const { code, out, err } = await cli(['https://leaky.test'], leakySite());
  assert.equal(code, 1);
  assert.match(out, /^unlatched \d+\.\d+\.\d+ {2}read-only scan/);
  assert.match(out, /CRITICAL {2}Supabase table "profiles" is readable by anyone/);
  assert.match(out, /Result {3}Grade F {3}6 critical, 1 high, 2 medium, 4 low/);
  assert.match(out, /--format prompt/);
  assert.ok(!out.includes('\x1b['), 'no colour codes when output is not a terminal');
  assert.match(err, /Reading the page and its scripts\.\.\./);
  for (const line of out.split('\n')) assert.ok(line.length <= 100 || /https?:|\.js/.test(line), `line too long: ${line}`);
});

test('clean site: exit code 0 and an honest closing line', async () => {
  const { code, out } = await cli(['https://clean.test'], cleanSite());
  assert.equal(code, 0);
  assert.match(out, /Grade A {3}0 critical, 0 high, 0 medium, 0 low/);
  assert.match(out, /good sign, not a guarantee/);
});

test('--json prints one JSON document and no progress noise', async () => {
  const { code, out, err } = await cli(['https://leaky.test', '--json'], leakySite());
  assert.equal(code, 1);
  assert.equal(err, '');
  const report = JSON.parse(out);
  assert.equal(report.tool, 'unlatched');
  assert.equal(report.version, VERSION);
  assert.equal(report.grade, 'F');
  assert.equal(report.findings.length, 13);
});

test('--format prompt gives numbered, ordered instructions for an AI tool', async () => {
  const { out } = await cli(['https://leaky.test', '--format', 'prompt'], leakySite());
  assert.match(out, /found 13 problems in this project/);
  assert.match(out, /^1\. \[CRITICAL\]/m);
  assert.match(out, /^13\. \[LOW\]/m);
  assert.match(out, /enable row level security/);
  assert.match(out, /I must do that step myself/);
});

test('--format markdown gives a report that can be pasted into an issue', async () => {
  const { out } = await cli(['https://leaky.test', '--format', 'markdown'], leakySite());
  assert.match(out, /^# unlatched report: grade F/);
  assert.match(out, /^## 1\. \[critical\]/m);
});

test('--fail-on moves the line for exit code 1', async () => {
  assert.equal((await cli(['https://leaky.test', '--fail-on', 'none', '--quiet'], leakySite())).code, 0);
  assert.equal((await cli(['https://leaky.test', '--only', 'headers', '--quiet'], leakySite())).code, 0);
  assert.equal((await cli(['https://leaky.test', '--only', 'headers', '--fail-on', 'low', '--quiet'], leakySite())).code, 1);
});

test('usage mistakes exit with code 2 and a plain message', async () => {
  for (const args of [[], ['a.test', 'b.test'], ['x.test', '--format', 'pdf'], ['x.test', '--fail-on', 'huge'], ['x.test', '--bogus'], ['x.test', '--timeout', 'soon']]) {
    const { code, err } = await cli(args, cleanSite());
    assert.equal(code, 2, args.join(' '));
    assert.match(err, /^unlatched: /);
    assert.ok(!/\n\s+at /.test(err), 'no stack trace');
  }
});

test('--help and --version', async () => {
  const help = await cli(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.out, /Usage\n {2}npx unlatched <website or folder>/);
  assert.equal((await cli(['-v'])).out.trim(), VERSION);
});

test('the real binary scans a build folder from disk', () => {
  const result = spawnSync(process.execPath, [BIN, folder, '--json'], { encoding: 'utf8' });
  assert.equal(result.status, 1, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.mode, 'local');
  assert.deepEqual(report.findings.map((finding) => [finding.id, finding.where]), [
    ['stray-file:.env', '.env'],
    ['openai-key', 'assets/app.js:1:34'],
    ['stray-file:assets/app.js.map', 'assets/app.js.map'],
  ]);
  assert.ok(!result.stdout.includes(key));
  assert.equal(report.stats.requests, 0);
});

test('this repository contains nothing that looks like a secret', () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const result = spawnSync(process.execPath, [BIN, root, '--only', 'secrets', '--json'], { encoding: 'utf8' });
  assert.deepEqual(JSON.parse(result.stdout).findings, []);
  assert.equal(result.status, 0);
});

test('the real binary reports an unreachable target without a stack trace', () => {
  const result = spawnSync(process.execPath, [BIN, 'http://127.0.0.1:9', '--quiet'], { encoding: 'utf8' });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /^unlatched: Could not reach http:\/\/127\.0\.0\.1:9 /);
});
