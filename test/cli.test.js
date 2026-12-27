import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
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

test('the text report shows each finding id, so it can be passed to --ignore', async () => {
  const { out } = await cli(['https://leaky.test', '--quiet'], leakySite());
  assert.match(out, /^ {2}Id {7}supabase-table-exposed$/m);
  const ignored = await cli(['https://leaky.test', '--only', 'headers', '--ignore', 'weak-session-cookie,missing-security-headers', '--fail-on', 'low', '--quiet'], leakySite());
  assert.equal(ignored.code, 0);
  assert.match(ignored.out, /2 findings left out by --ignore/);
});

test('--format sarif gives a SARIF 2.1.0 log', async () => {
  const { code, out, err } = await cli(['https://leaky.test', '--format', 'sarif'], leakySite());
  assert.equal(code, 1);
  assert.equal(err, '');
  const log = JSON.parse(out);
  assert.equal(log.version, '2.1.0');
  const [run] = log.runs;
  assert.equal(run.tool.driver.name, 'unlatched');
  assert.equal(run.results.length, 13);
  const ruleIds = run.tool.driver.rules.map((rule) => rule.id);
  assert.equal(new Set(ruleIds).size, ruleIds.length, 'each rule is listed once');
  assert.ok(ruleIds.includes('exposed-file'), 'file paths are not part of the rule id');
  for (const result of run.results) {
    assert.ok(ruleIds.includes(result.ruleId));
    assert.ok(['error', 'warning', 'note'].includes(result.level));
    assert.ok(result.locations[0].physicalLocation.artifactLocation.uri);
  }
  const key = run.results.find((result) => result.ruleId === 'openai-key');
  assert.equal(key.level, 'error');
  assert.match(key.locations[0].physicalLocation.artifactLocation.uri, /index-abc\.js$/);
  assert.ok(key.locations[0].physicalLocation.region.startLine >= 1);
});

test('--save writes extra report files next to the normal output', async () => {
  const sarif = join(folder, 'out.sarif');
  const markdown = join(folder, 'report with space.md');
  const { code, out } = await cli(['https://leaky.test', '--quiet', '--save', `sarif=${sarif}`, '--save', `markdown=${markdown}`], leakySite());
  assert.equal(code, 1);
  assert.match(out, /^unlatched /, 'the normal report is still printed');
  assert.equal(JSON.parse(await readFile(sarif, 'utf8')).version, '2.1.0');
  assert.match(await readFile(markdown, 'utf8'), /^# unlatched report: grade F/);
  await rm(sarif);
  await rm(markdown);

  assert.equal((await cli(['x.test', '--save', 'pdf=out.pdf'], cleanSite())).code, 2);
  assert.equal((await cli(['x.test', '--save', 'sarif'], cleanSite())).code, 2);
  const unwritable = await cli(['https://clean.test', '--quiet', '--save', `json=${join(folder, 'no-such-dir', 'x.json')}`], cleanSite());
  assert.equal(unwritable.code, 2);
  assert.match(unwritable.err, /^unlatched: Could not write /);
});

test('the GitHub Action script scans, writes SARIF and a job summary, and fails the job', (t) => {
  if (spawnSync('bash', ['--version']).status !== 0) return t.skip('bash is not available');
  const root = fileURLToPath(new URL('..', import.meta.url));
  const yaml = readFileSync(join(root, 'action.yml'), 'utf8');
  const script = yaml.slice(yaml.indexOf('run: |') + 6).split('\n').map((line) => line.replace(/^ {8}/, '')).join('\n');
  assert.ok(!script.includes('${{'), 'no workflow expression is pasted into the script');
  const env = {
    ...process.env,
    GITHUB_ACTION_PATH: root.replaceAll('\\', '/'),
    GITHUB_STEP_SUMMARY: join(folder, 'summary.md').replaceAll('\\', '/'),
    UNLATCHED_TARGET: folder.replaceAll('\\', '/'),
    UNLATCHED_FAIL_ON: 'high',
    UNLATCHED_IGNORE: 'stray-file:assets/*',
    UNLATCHED_SARIF: join(folder, 'action.sarif').replaceAll('\\', '/'),
  };
  // The script calls `node` from PATH. Put a small launcher for the Node that runs this test first,
  // so both are the same version.
  const shim = join(folder, 'shim');
  mkdirSync(shim, { recursive: true });
  writeFileSync(join(shim, 'node'), `#!/bin/sh\nexec "${process.execPath.replaceAll('\\', '/')}" "$@"\n`, { mode: 0o755 });
  const pathKey = Object.keys(env).find((key) => key.toLowerCase() === 'path') ?? 'PATH';
  env[pathKey] = `${shim}${delimiter}${env[pathKey] ?? ''}`;
  const result = spawnSync('bash', ['-c', script], { env, encoding: 'utf8' });
  assert.equal(result.status, 1, result.stderr);
  assert.match(readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8'), /^# unlatched report: grade F/);
  const lines = result.stdout.trim().split('\n');
  const [, token] = /^::stop-commands::(unlatched-[a-f0-9]{32})$/.exec(lines[0]) ?? [];
  assert.ok(token, 'runner commands are switched off before any report text is printed');
  assert.equal(lines.at(-1), `::${token}::`, 'and switched back on only after the last line');
  assert.ok(lines.slice(1, -1).every((line) => !line.trimStart().startsWith('::')));
  const sarifLog = JSON.parse(readFileSync(env.UNLATCHED_SARIF, 'utf8'));
  assert.deepEqual(sarifLog.runs[0].results.map((entry) => entry.ruleId).sort(), ['openai-key', 'stray-file']);
});

test('--save will not write through a link', async (t) => {
  const real = join(folder, 'real-target.txt');
  const link = join(folder, 'report-link.sarif');
  writeFileSync(real, 'keep me');
  try {
    symlinkSync(real, link);
  } catch {
    // Windows without developer mode cannot link to a file. A folder junction needs no rights
    // and is refused by the same rule.
    try {
      symlinkSync(folder, link, 'junction');
    } catch (error) {
      return t.skip(`cannot create a link here (${error.code})`);
    }
  }
  const { code, err } = await cli(['https://clean.test', '--quiet', '--save', `sarif=${link}`], cleanSite());
  assert.equal(code, 2);
  assert.match(err, /Will not write .* it is a link to another file/);
  assert.equal(readFileSync(real, 'utf8'), 'keep me');
  await rm(link);
  await rm(real);
});

test('--save will not follow a folder link out of the current folder', async (t) => {
  const outside = await mkdtemp(join(tmpdir(), 'unlatched-outside-'));
  const link = join(folder, 'reports');
  try {
    symlinkSync(outside, link, 'junction');
  } catch (error) {
    await rm(outside, { recursive: true, force: true });
    return t.skip(`cannot create a link here (${error.code})`);
  }
  const home = process.cwd();
  process.chdir(folder);
  try {
    const refused = await cli(['https://clean.test', '--quiet', '--save', 'json=reports/out.json'], cleanSite());
    assert.equal(refused.code, 2);
    assert.match(refused.err, /its folder is a link that leads outside the current folder/);
    assert.deepEqual(readdirSync(outside), [], 'nothing was written through the link');

    // The same path typed in full is refused too.
    const typed = await cli(['https://clean.test', '--quiet', '--save', `json=${join(link, 'out.json')}`], cleanSite());
    assert.equal(typed.code, 2);
    assert.deepEqual(readdirSync(outside), []);

    // A folder outside the current one, named directly, is the user's own choice.
    const direct = await cli(['https://clean.test', '--quiet', '--save', `json=${join(outside, 'out.json')}`], cleanSite());
    assert.equal(direct.code, 0, direct.err);
    assert.deepEqual(readdirSync(outside), ['out.json']);

    // A plain folder below the current one still works.
    mkdirSync('plain');
    const plain = await cli(['https://clean.test', '--quiet', '--save', 'json=plain/out.json'], cleanSite());
    assert.equal(plain.code, 0, plain.err);
    assert.equal(JSON.parse(readFileSync('plain/out.json', 'utf8')).grade, 'A');
  } finally {
    process.chdir(home);
    await rm(link, { recursive: true, force: true });
    await rm(join(folder, 'plain'), { recursive: true, force: true });
    await rm(outside, { recursive: true, force: true });
  }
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
  assert.match(help.out, /Usage\n {2}npx github:rohnringo3-tech\/unlatched <website or folder>/);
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
