// Check: source maps left on the live site. They hand out the original source code,
// and they often still contain comments and constants the minifier removed.

import { listNames } from '../util.js';

const MAX_MAPS = 4;
const DECLARED = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/;

function declaredMap(script) {
  const raw = DECLARED.exec(script.text.slice(-500))?.[1];
  if (!raw || raw.startsWith('data:')) return null;
  try {
    return new URL(raw, script.url).href;
  } catch {
    return null;
  }
}

function originalFiles(mapText) {
  const list = /"sources"\s*:\s*\[([^\]]{0,4000})/.exec(mapText)?.[1] ?? '';
  return [...list.matchAll(/"([^"]+)"/g)]
    .map(([, name]) => name.replace(/^(?:webpack:\/\/[^/]*\/|\.\.?\/)+/, ''))
    .filter((name) => !name.includes('node_modules'));
}

/**
 * Looks for map files next to the scripts that were read. Maps that exist are added to
 * the corpus, so the secret check also reads the original source inside them.
 */
export async function checkSourceMaps(corpus, fetcher) {
  const scripts = corpus.filter((entry) => entry.kind === 'js');
  const candidates = new Set(scripts.map(declaredMap).filter(Boolean));
  // Maps are often deployed even when the script does not point at them. Try the biggest bundles.
  for (const script of [...scripts].sort((a, b) => b.text.length - a.text.length).slice(0, 2)) {
    candidates.add(`${script.url.split('?')[0]}.map`);
  }

  const found = [];
  const responses = await Promise.all(
    [...candidates].slice(0, MAX_MAPS).map((url) => fetcher.get(url, { limit: 3_000_000 })),
  );
  for (const response of responses) {
    const start = response.text.slice(0, 2000);
    if (response.status !== 200 || !start.trimStart().startsWith('{') || !/"(?:sources|mappings|version)"/.test(start)) continue;
    found.push(response);
    corpus.push({ url: response.url, text: response.text, kind: 'map' });
  }
  if (!found.length) return [];

  const files = new Set(found.flatMap((response) => originalFiles(response.text)));
  return [
    {
      id: 'source-maps-public',
      check: 'sourcemaps',
      severity: 'low',
      title: 'Source maps are public',
      where: found[0].url,
      evidence: `${found.length} map ${found.length === 1 ? 'file' : 'files'} found.${files.size ? ` Original files include: ${listNames(files, 5)}.` : ''}`,
      why: 'Anyone can read your original source code, comments included. That makes every other weakness easier to find.',
      fix: 'Turn off production source maps (Vite: build.sourcemap = false, Next.js: productionBrowserSourceMaps = false), or upload them to your error tracker and delete them before deploying.',
    },
  ];
}
