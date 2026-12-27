// Command line entry: reads the arguments, runs the scan, prints the report, sets the exit code.

import { closeSync, constants, lstatSync, openSync, readFileSync, realpathSync, writeSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';

import { FORMATS } from './report.js';
import { CHECKS, scan } from './scan.js';
import { ScanError, SEVERITIES, severityRank } from './util.js';

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

const HELP = `unlatched ${VERSION}
Find what your AI-built app left unlatched: leaked keys, open databases, exposed files.
Read-only. It sends GET and HEAD requests and nothing else.

Usage
  npx github:rohnringo3-tech/unlatched <website or folder> [options]

Examples
  npx github:rohnringo3-tech/unlatched https://myapp.com          scan a live site
  npx github:rohnringo3-tech/unlatched ./dist                     scan a build folder before deploying
  npx github:rohnringo3-tech/unlatched myapp.com --format prompt  get a fix prompt for your AI coding tool
  npx github:rohnringo3-tech/unlatched myapp.com --json           machine-readable output

Options
  --format <text|json|markdown|prompt|sarif>
                                         output format (default: text)
  --json                                 same as --format json
  --save <format>=<file>                 also write the report to a file; can be repeated
  --fail-on <critical|high|medium|low|none>
                                         exit with code 1 at this severity or worse (default: high)
  --deep                                 read more pages and scripts (slower, more requests)
  --verify                               test found Google API keys against the Gemini API
  --only <checks>                        run only these checks, comma separated
  --skip <checks>                        leave these checks out, comma separated
  --ignore <ids>                         leave out findings you have accepted, by Id, comma
                                         separated; a trailing * matches a prefix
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
  ignore: { type: 'string' },
  save: { type: 'string', multiple: true },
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
/**
 * Writes a report file, but never through a link. In CI the scanned folder comes from the
 * repository, and a planted link at the report path must not redirect the write elsewhere.
 */
function writeReport(file, text) {
  const inside = (base, path) => {
    const hop = relative(base, path);
    return !hop.startsWith('..') && !isAbsolute(hop);
  };
  const wanted = resolve(file);
  const home = realpathSync('.');
  // Walk down to the report's folder. Once the path is inside the current folder it must stay
  // there: a folder link that leads back out is refused, however the path was typed.
  let folder = parse(wanted).root;
  let wasInside = inside(home, folder);
  for (const part of dirname(wanted).slice(folder.length).split(sep).filter(Boolean)) {
    folder = realpathSync(join(folder, part));
    const isInside = inside(home, folder);
    if (wasInside && !isInside) {
      throw new ScanError(`Will not write ${file}: its folder is a link that leads outside the current folder.`);
    }
    wasInside = isInside;
  }
  const target = join(folder, basename(wanted));
  let isLink = false;
  try {
    isLink = lstatSync(target).isSymbolicLink();
  } catch {
    // Not there yet: nothing to follow.
  }
  if (isLink) throw new ScanError(`Will not write ${file}: it is a link to another file.`);
  const handle = openSync(target, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o644);
  try {
    writeSync(handle, text);
  } finally {
    closeSync(handle);
  }
}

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

    const saves = (values.save ?? []).map((entry) => {
      const [, saveFormat, file] = /^([a-z]+)=(.+)$/.exec(entry) ?? [];
      if (!FORMATS[saveFormat]) throw new ScanError(`--save needs <format>=<file>, with a format from: ${Object.keys(FORMATS).join(', ')}.`);
      return { format: saveFormat, file };
    });

    const showProgress = format === 'text' && !values.quiet;
    const result = await scan(positionals[0], {
      deep: values.deep,
      verify: values.verify,
      only: list(values.only),
      skip: list(values.skip),
      ignore: list(values.ignore),
      maxRequests: positiveInteger(values['max-requests'], 'max-requests'),
      timeoutMs: positiveInteger(values.timeout, 'timeout'),
      fetchImpl: io.fetchImpl,
      onProgress: showProgress ? (message) => stderr.write(`  ${message}...\n`) : undefined,
    });
    if (showProgress) stderr.write('\n');

    const color = !values['no-color'] && !env.NO_COLOR && Boolean(stdout.isTTY);
    stdout.write(`${FORMATS[format](result, { color, version: VERSION })}\n`);
    for (const save of saves) {
      try {
        writeReport(save.file, `${FORMATS[save.format](result, { color: false, version: VERSION })}\n`);
      } catch (error) {
        if (error instanceof ScanError) throw error;
        throw new ScanError(`Could not write ${save.file} (${error.code ?? error.message}).`);
      }
    }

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
