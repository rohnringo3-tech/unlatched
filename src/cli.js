// Command line entry: reads the arguments, runs the scan, prints the report, sets the exit code.

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';

import { FORMATS } from './report.js';
import { CHECKS, scan } from './scan.js';
import { ScanError, SEVERITIES, severityRank } from './util.js';

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

const HELP = `unlatched ${VERSION}
Find what your AI-built app left unlatched: leaked keys, open databases, exposed files.
Read-only. It sends GET and HEAD requests and nothing else.

Usage
  npx unlatched <website or folder> [options]

Examples
  npx unlatched https://myapp.com          scan a live site
  npx unlatched ./dist                     scan a build folder before deploying
  npx unlatched myapp.com --format prompt  get a fix prompt for your AI coding tool
  npx unlatched myapp.com --json           machine-readable output

Options
  --format <text|json|markdown|prompt>   output format (default: text)
  --json                                 same as --format json
  --fail-on <critical|high|medium|low|none>
                                         exit with code 1 at this severity or worse (default: high)
  --deep                                 read more pages and scripts (slower, more requests)
  --verify                               test found Google API keys against the Gemini API
  --only <checks>                        run only these checks, comma separated
  --skip <checks>                        leave these checks out, comma separated
  --max-requests <n>                     request budget (default: 160, or 500 with --deep)
  --timeout <ms>                         per-request time limit (default: 12000)
  --quiet                                no progress messages
  --no-color                             plain text output
  -v, --version
  -h, --help

Checks: ${CHECKS.join(', ')}

Exit codes: 0 clean, 1 problems found, 2 could not scan.
Only scan sites you own or have permission to test.`;

const OPTIONS = {
  format: { type: 'string' },
  json: { type: 'boolean' },
  'fail-on': { type: 'string' },
  deep: { type: 'boolean' },
  verify: { type: 'boolean' },
  only: { type: 'string' },
  skip: { type: 'string' },
  'max-requests': { type: 'string' },
  timeout: { type: 'string' },
  quiet: { type: 'boolean' },
  'no-color': { type: 'boolean' },
  version: { type: 'boolean', short: 'v' },
  help: { type: 'boolean', short: 'h' },
};

const list = (value) => (value ? value.split(',').map((item) => item.trim()).filter(Boolean) : undefined);

function positiveInteger(value, name) {
  if (value === undefined) return undefined;
  const number = Number(value);
  if (!Number.isInteger(number) || number <= 0) throw new ScanError(`--${name} needs a whole number above zero.`);
  return number;
}

/**
 * @param {string[]} argv arguments after the program name
 * @param {{stdout?: NodeJS.WritableStream, stderr?: NodeJS.WritableStream, env?: object, fetchImpl?: typeof fetch}} [io]
 * @returns {Promise<number>} exit code
 */
export async function run(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;

  try {
    let parsed;
    try {
      parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true });
    } catch (error) {
      throw new ScanError(`${error.message}\nRun "unlatched --help" to see the options.`);
    }
    const { values, positionals } = parsed;

    if (values.help) {
      stdout.write(`${HELP}\n`);
      return 0;
    }
    if (values.version) {
      stdout.write(`${VERSION}\n`);
      return 0;
    }
    if (positionals.length !== 1) {
      throw new ScanError(positionals.length ? 'Scan one target at a time.' : `Nothing to scan.\n\n${HELP}`);
    }

    const format = values.json ? 'json' : (values.format ?? 'text');
    if (!FORMATS[format]) throw new ScanError(`Unknown format "${format}". Choose from: ${Object.keys(FORMATS).join(', ')}.`);
    const failOn = values['fail-on'] ?? 'high';
    if (failOn !== 'none' && !SEVERITIES.includes(failOn)) {
      throw new ScanError(`Unknown severity "${failOn}". Choose from: ${SEVERITIES.join(', ')}, none.`);
    }

    const showProgress = format === 'text' && !values.quiet;
    const result = await scan(positionals[0], {
      deep: values.deep,
      verify: values.verify,
      only: list(values.only),
      skip: list(values.skip),
      maxRequests: positiveInteger(values['max-requests'], 'max-requests'),
      timeoutMs: positiveInteger(values.timeout, 'timeout'),
      fetchImpl: io.fetchImpl,
      onProgress: showProgress ? (message) => stderr.write(`  ${message}...\n`) : undefined,
    });
    if (showProgress) stderr.write('\n');

    const color = !values['no-color'] && !env.NO_COLOR && Boolean(stdout.isTTY);
    stdout.write(`${FORMATS[format](result, { color, version: VERSION })}\n`);

    if (failOn === 'none') return 0;
    return result.findings.some((finding) => severityRank(finding.severity) <= severityRank(failOn)) ? 1 : 0;
  } catch (error) {
    if (error instanceof ScanError) {
      stderr.write(`unlatched: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
}
