// Runs every check against one target and returns a plain result object.

import { existsSync } from 'node:fs';

import { checkFiles, checkLocalFiles } from './checks/files.js';
import { checkFirebase } from './checks/firebase.js';
import { checkHeaders } from './checks/headers.js';
import { checkSecrets } from './checks/secrets.js';
import { checkSourceMaps } from './checks/sourcemaps.js';
import { checkSupabase } from './checks/supabase.js';
import { extractConfig } from './config.js';
import { crawlRemote, loadLocal } from './crawl.js';
import { createFetcher } from './fetcher.js';
import { grade } from './grade.js';
import { listNames, plural, ScanError, severityRank, stripControl } from './util.js';

export const CHECKS = ['secrets', 'supabase', 'firebase', 'files', 'sourcemaps', 'headers'];

/** Last line of defence: no control characters reach a terminal or a prompt. */
function clean(finding) {
  const out = { ...finding };
  for (const field of ['id', 'title', 'where', 'evidence', 'why', 'fix']) out[field] = stripControl(finding[field]);
  if (finding.snippet) out.snippet = stripControl(finding.snippet, true);
  return out;
}

/** Decides whether the target is a folder on disk or a website. */
export function resolveTarget(target) {
  const value = String(target ?? '').trim();
  if (!value) throw new ScanError('Give a website address or a folder to scan.');
  if (/^https?:\/\//i.test(value)) return { mode: 'remote', url: value };
  if (existsSync(value)) return { mode: 'local', path: value };
  if (/^[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:\/\S*)?$/i.test(value)) return { mode: 'remote', url: `https://${value}` };
  if (/^(?:localhost|127\.0\.0\.1)(?::\d+)?(?:\/\S*)?$/i.test(value)) return { mode: 'remote', url: `http://${value}` };
  throw new ScanError(`"${value}" is not a website address or an existing folder.`);
}

function enabledChecks({ only, skip } = {}) {
  const unknown = [...(only ?? []), ...(skip ?? [])].filter((name) => !CHECKS.includes(name));
  if (unknown.length) throw new ScanError(`Unknown check: ${unknown.join(', ')}. Choose from: ${CHECKS.join(', ')}.`);
  const chosen = only?.length ? only : CHECKS;
  return new Set(chosen.filter((name) => !skip?.includes(name)));
}

/**
 * @param {string} target website address or folder
 * @param {object} [options]
 * @param {boolean} [options.deep] read more pages and scripts
 * @param {boolean} [options.verify] test found Google API keys against the Gemini API
 * @param {string[]} [options.only] run only these checks
 * @param {string[]} [options.skip] leave these checks out
 * @param {string[]} [options.ignore] finding ids to leave out of the result; a trailing * matches a prefix
 * @param {number} [options.maxRequests]
 * @param {number} [options.timeoutMs]
 * @param {typeof fetch} [options.fetchImpl]
 * @param {(message: string) => void} [options.onProgress]
 */
export async function scan(target, options = {}) {
  const started = Date.now();
  const resolved = resolveTarget(target);
  const enabled = enabledChecks(options);
  const progress = options.onProgress ?? (() => {});
  const findings = [];
  const notes = [];
  let stats;

  if (resolved.mode === 'local') {
    progress('Reading files');
    const local = await loadLocal(resolved.path);
    if (enabled.has('secrets')) findings.push(...(await checkSecrets(local.corpus)).findings);
    if (enabled.has('files')) findings.push(...checkLocalFiles(local));
    notes.push('Folder scan: database, exposed-file and header checks need the live address.');
    stats = { files: local.corpus.length, bytes: local.bytes, requests: 0 };
  } else {
    const deep = Boolean(options.deep);
    const fetcher = createFetcher({
      maxRequests: options.maxRequests ?? (deep ? 500 : 160),
      timeoutMs: options.timeoutMs,
      fetchImpl: options.fetchImpl,
    });

    progress('Reading the page and its scripts');
    const crawl = await crawlRemote(resolved.url, fetcher, {
      maxScripts: deep ? 150 : 40,
      maxPages: deep ? 20 : 5,
    });
    notes.push(...crawl.notes);

    if (enabled.has('sourcemaps')) {
      progress('Looking for source maps');
      findings.push(...(await checkSourceMaps(crawl.corpus, fetcher)));
    }
    if (enabled.has('secrets')) {
      progress('Searching the code for secret keys');
      const result = await checkSecrets(crawl.corpus, { fetcher, verify: options.verify });
      findings.push(...result.findings);
      notes.push(...result.notes);
    }
    const config = extractConfig(crawl.corpus);
    if (enabled.has('supabase') && config.supabase.projects.size) {
      progress('Testing what the public database key can read');
      const result = await checkSupabase(config.supabase, fetcher);
      findings.push(...result.findings);
      notes.push(...result.notes);
    }
    if (enabled.has('firebase') && (config.firebase.databases.size || config.firebase.projects.size)) {
      progress('Testing Firebase access rules');
      findings.push(...(await checkFirebase(config.firebase, fetcher)));
    }
    if (enabled.has('files')) {
      progress('Checking for files that should not be public');
      findings.push(...(await checkFiles(crawl.base, fetcher)));
    }
    if (enabled.has('headers')) findings.push(...checkHeaders(crawl.main));

    if (fetcher.stats.skipped) {
      notes.push(`${fetcher.stats.skipped} requests were skipped to stay inside the request budget. Run with --deep for a fuller scan.`);
    }
    stats = { pages: crawl.pages, scripts: crawl.scripts, bytes: fetcher.stats.bytes, requests: fetcher.stats.requests };
    resolved.url = crawl.base;
  }

  // Findings the owner has looked at and accepted. They are counted, never silently dropped.
  const patterns = options.ignore ?? [];
  const isIgnored = ({ id }) =>
    patterns.some((pattern) => (pattern.endsWith('*') ? id.startsWith(pattern.slice(0, -1)) : id === pattern));
  // Clean first, so --ignore matches the id exactly as a report shows it.
  const cleaned = findings.map(clean);
  const hidden = cleaned.filter(isIgnored);
  const kept = cleaned.filter((finding) => !isIgnored(finding));
  if (hidden.length) {
    notes.push(`${plural(hidden.length, 'finding')} left out by --ignore: ${listNames(new Set(hidden.map((finding) => finding.id)), 8)}.`);
  }

  kept.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.check.localeCompare(b.check));
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of kept) counts[finding.severity] += 1;

  return {
    target: resolved.mode === 'local' ? resolved.path : resolved.url,
    mode: resolved.mode,
    checks: [...enabled],
    ...grade(counts),
    counts,
    findings: kept,
    ignored: hidden.length,
    notes: notes.map((note) => stripControl(note)),
    stats: { ...stats, durationMs: Date.now() - started },
  };
}
