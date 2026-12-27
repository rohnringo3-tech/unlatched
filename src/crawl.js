// Collects the text a visitor's browser can download: the page, a few linked pages,
// and the JavaScript files they load (including lazy chunks named inside other chunks).

import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';

import { ScanError } from './util.js';

// Hosts where every customer gets a subdomain. "a.vercel.app" and "b.vercel.app" are strangers.
const SHARED_HOSTS = [
  'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'github.io', 'web.app', 'firebaseapp.com',
  'onrender.com', 'fly.dev', 'herokuapp.com', 'lovable.app', 'replit.app', 'repl.co', 'bolt.host',
  'surge.sh', 'glitch.me', 'railway.app', 'azurewebsites.net', 'amplifyapp.com', 'cloudfront.net',
  'framer.app', 'webflow.io', 'base44.app',
];
const GENERIC_SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'ac', 'gov', 'edu', 'or', 'ne', 'go']);

const ASSET_EXTENSION = /\.(?:png|jpe?g|gif|webp|avif|svg|ico|css|js|mjs|json|xml|txt|pdf|zip|mp4|webm|mp3|woff2?|ttf|map)$/i;
const INTERESTING_PAGE = /login|sign|auth|account|dashboard|admin|app|profile|checkout|settings/i;

/** The part of a hostname one owner controls, e.g. "shop.example.co.uk" -> "example.co.uk". */
export function siteKey(hostname) {
  const host = hostname.toLowerCase();
  if (host === 'localhost' || /^[\d.]+$/.test(host) || host.includes(':')) return host;
  if (SHARED_HOSTS.some((shared) => host === shared || host.endsWith(`.${shared}`))) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const keep = parts.at(-1).length === 2 && GENERIC_SECOND_LEVEL.has(parts.at(-2)) ? 3 : 2;
  return parts.slice(-keep).join('.');
}

/**
 * True when a URL belongs to the site being scanned: the same owner's hosts, or an asset
 * host that carries the site's name (stripe.com loads its code from stripecdn.com).
 */
export function inScope(url, base) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const home = siteKey(new URL(base).hostname);
    if (siteKey(parsed.hostname) === home) return true;
    const brand = home.split('.')[0];
    return brand.length >= 4 && !/^\d+$/.test(brand) && parsed.hostname.toLowerCase().includes(brand);
  } catch {
    return false;
  }
}

function resolve(raw, base) {
  if (!raw) return null;
  try {
    const url = new URL(raw.trim().replaceAll('&amp;', '&'), base);
    url.hash = '';
    return url.href;
  } catch {
    return null;
  }
}

const attribute = (name) => new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
const SRC = attribute('src');
const HREF = attribute('href');
const pick = (match) => match?.[1] ?? match?.[2] ?? match?.[3];

/** Script files and page links found in an HTML document, as absolute URLs. */
export function extractAssets(html, base) {
  const scripts = new Set();
  const links = new Set();
  for (const [tag] of html.matchAll(/<script\b[^<>]{0,2000}>/gi)) {
    const url = resolve(pick(tag.match(SRC)), base);
    if (url) scripts.add(url);
  }
  for (const [tag] of html.matchAll(/<link\b[^<>]{0,2000}>/gi)) {
    const isModule = /\brel\s*=\s*["']?modulepreload/i.test(tag);
    const isScriptPreload = /\brel\s*=\s*["']?preload/i.test(tag) && /\bas\s*=\s*["']?script/i.test(tag);
    if (!isModule && !isScriptPreload) continue;
    const url = resolve(pick(tag.match(HREF)), base);
    if (url) scripts.add(url);
  }
  for (const [tag] of html.matchAll(/<a\b[^<>]{0,2000}>/gi)) {
    const url = resolve(pick(tag.match(HREF)), base);
    if (url) links.add(url);
  }
  return { scripts: [...scripts], links: [...links] };
}

/** A few same-origin pages worth reading, login and dashboard style pages first. */
export function pickPages(links, base, max) {
  const home = new URL(base);
  const byPath = new Map();
  for (const link of links) {
    let url;
    try {
      url = new URL(link);
    } catch {
      continue;
    }
    if (url.origin !== home.origin || url.pathname === home.pathname) continue;
    if (ASSET_EXTENSION.test(url.pathname)) continue;
    if (!byPath.has(url.pathname)) byPath.set(url.pathname, url.origin + url.pathname);
  }
  const pages = [...byPath.values()];
  pages.sort((a, b) => Number(INTERESTING_PAGE.test(b)) - Number(INTERESTING_PAGE.test(a)));
  return pages.slice(0, max);
}

const CHUNK_NAME = /["'`]((?:\.{0,2}\/)?[A-Za-z0-9_@\-.\/]{2,160}\.m?js)["'`]/g;

/**
 * Lazy-loaded chunks are named as strings inside other scripts. Bundlers write those
 * names relative to different roots, so each chunk gets up to two URLs to try.
 * @returns {string[][]} groups of candidate URLs, most likely first
 */
export function discoverChunks(script, scriptUrl, base) {
  const origin = new URL(base).origin;
  const groups = [];
  const seen = new Set();
  for (const [, name] of script.matchAll(CHUNK_NAME)) {
    if (seen.has(name) || seen.size >= 80) continue;
    seen.add(name);
    let candidates;
    if (name.startsWith('/')) candidates = [origin + name];
    else if (name.startsWith('.')) candidates = [resolve(name, scriptUrl)];
    else if (scriptUrl.includes('/_next/')) candidates = [`${origin}/_next/${name}`, `${origin}/${name}`];
    else candidates = [`${origin}/${name}`, resolve(name, scriptUrl)];
    const usable = [...new Set(candidates.filter((url) => url && inScope(url, base)))];
    if (usable.length) groups.push(usable);
  }
  return groups;
}

const contentType = (response) => response.headers.get('content-type') ?? '';

function looksLikeScript(response) {
  const type = contentType(response);
  if (/javascript|ecmascript/i.test(type)) return true;
  if (/html/i.test(type)) return false;
  return !response.text.trimStart().startsWith('<');
}

const looksLikeHtml = (response) => /html/i.test(contentType(response)) || /^\s*<(?:!doctype|html)/i.test(response.text);

async function firstScript(candidates, fetcher) {
  for (const url of candidates) {
    const response = await fetcher.get(url);
    if (response.ok && looksLikeScript(response)) return response;
  }
  return null;
}

/**
 * @returns {Promise<{main: object, base: string, corpus: Array<{url: string, text: string, kind: string}>,
 *   notes: string[], pages: number, scripts: number}>}
 */
export async function crawlRemote(target, fetcher, { maxScripts = 40, maxPages = 5 } = {}) {
  const main = await fetcher.get(target);
  if (main.status === 0) throw new ScanError(`Could not reach ${target} (${main.error}).`);

  const base = main.url || target;
  const notes = [];
  if (main.status >= 400) notes.push(`The page answered HTTP ${main.status}, so this scan may be incomplete.`);

  const corpus = [{ url: base, text: main.text, kind: 'html' }];
  const seen = new Set([base]);
  const queue = [];
  const enqueue = (candidates) => {
    const fresh = candidates.filter((url) => !seen.has(url));
    if (!fresh.length) return;
    for (const url of fresh) seen.add(url);
    queue.push(fresh);
  };
  const otherHosts = new Set();
  const readPage = (html, url) => {
    const assets = extractAssets(html, url);
    for (const script of assets.scripts) {
      if (inScope(script, base)) enqueue([script]);
      else otherHosts.add(new URL(script).hostname);
    }
    return assets;
  };

  const { links } = readPage(main.text, base);
  const pageUrls = pickPages(links, base, maxPages).filter((url) => !seen.has(url));
  for (const url of pageUrls) seen.add(url);
  let pages = 1;
  for (const page of await Promise.all(pageUrls.map((url) => fetcher.get(url)))) {
    if (!page.ok || !looksLikeHtml(page)) continue;
    pages += 1;
    corpus.push({ url: page.url, text: page.text, kind: 'html' });
    readPage(page.text, page.url);
  }

  let scripts = 0;
  while (queue.length && scripts < maxScripts) {
    const batch = queue.splice(0, Math.min(8, maxScripts - scripts));
    for (const script of await Promise.all(batch.map((candidates) => firstScript(candidates, fetcher)))) {
      if (!script) continue;
      scripts += 1;
      corpus.push({ url: script.url, text: script.text, kind: 'js' });
      for (const group of discoverChunks(script.text, script.url, base)) enqueue(group);
    }
  }
  if (!scripts && otherHosts.size) {
    notes.push(`No script files on this site's own hosts. Scripts from other hosts were not read: ${[...otherHosts].slice(0, 4).join(', ')}.`);
  }
  if (queue.length) notes.push(`${queue.length} more script files were found but not read. Run with --deep to read them.`);

  return { main, base, corpus, notes, pages, scripts };
}

const TEXT_FILE = /\.(?:m?js|cjs|html?|json|map|txt|ya?ml|toml|sql|pem|key|env)$|(?:^|[\\/])\.env[^\\/]*$|(?:^|[\\/])\.npmrc$/i;
const SKIP_DIRECTORIES = new Set(['node_modules', '.git']);
const MAX_LOCAL_FILE = 8_000_000;

/** Reads a build output folder (or one file) from disk. */
export async function loadLocal(path) {
  const root = await stat(path).catch(() => null);
  if (!root) throw new ScanError(`Nothing found at ${path}.`);

  const corpus = [];
  const names = [];
  let bytes = 0;
  let hasGitFolder = false;

  const readOne = async (file, label) => {
    names.push(label);
    if (!TEXT_FILE.test(label)) return;
    const info = await stat(file);
    if (info.size > MAX_LOCAL_FILE) return;
    const text = await readFile(file, 'utf8');
    bytes += info.size;
    corpus.push({ url: label, text, kind: label.endsWith('.map') ? 'map' : 'file' });
  };

  if (root.isFile()) {
    await readOne(path, path);
  } else {
    const walk = async (directory) => {
      for (const entry of await readdir(directory, { withFileTypes: true })) {
        const full = join(directory, entry.name);
        if (entry.isDirectory()) {
          if (entry.name === '.git') hasGitFolder = true;
          if (!SKIP_DIRECTORIES.has(entry.name)) await walk(full);
        } else if (entry.isFile()) {
          await readOne(full, relative(path, full).split(sep).join('/'));
        }
      }
    };
    await walk(path);
  }
  return { corpus, names, bytes, hasGitFolder };
}
