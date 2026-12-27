// Draws docs/demo.svg, the picture at the top of the README.
//
//   node scripts/render-demo.js
//
// The text in the picture is real output: this script runs an actual scan against a small
// simulated site (made-up keys, generated here) and turns the coloured report into an SVG.

import { writeFileSync } from 'node:fs';

import { formatText } from '../src/report.js';
import { scan } from '../src/scan.js';
import { anonJwt, fakeFetch, fakes } from '../test/helpers.js';

const TARGET = 'https://your-app.com';
const REF = 'xkqpdmvhztrbnwlycgsa';

function simulatedSite() {
  const page = '<!doctype html><html><head><script type="module" src="/assets/index-4f2a.js"></script></head><body></body></html>';
  const bundle = `const db=createClient("https://${REF}.supabase.co","${anonJwt(REF)}");
export const loadProfile=()=>db.from("profiles").select("*");
export const ai=new OpenAI({apiKey:"${fakes['openai-key']()}",dangerouslyAllowBrowser:true});`;
  const headers = {
    'content-type': 'text/html',
    'strict-transport-security': 'max-age=63072000',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
  };
  const handler = fakeFetch((url) => {
    if (url.hostname === 'your-app.com') {
      if (url.pathname === '/assets/index-4f2a.js') return { body: bundle, headers: { 'content-type': 'application/javascript' } };
      return { body: page, headers };
    }
    if (url.pathname === '/rest/v1/profiles') {
      return { body: [{ id: 1, email: '', full_name: '', phone: '', plan: '' }], headers: { 'content-range': '0-0/1204' } };
    }
    if (url.pathname === '/storage/v1/bucket') return { body: [] };
    if (url.pathname === '/auth/v1/settings') return { body: { mailer_autoconfirm: false } };
    return { status: 404, body: { code: 'PGRST205', hint: null } };
  });
  // A little latency, so the timing in the report is a real measurement.
  return async (...args) => {
    await new Promise((resolve) => setTimeout(resolve, 20));
    return handler(...args);
  };
}

const COLORS = { 31: '#ff7b72', 32: '#3fb950', 33: '#d29922', 36: '#39c5cf', 90: '#8b949e' };
const FOREGROUND = '#e6edf3';
const escapeXml = (text) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

/** Turns one line with ANSI colour codes into SVG tspans. */
function spans(line) {
  let bold = false;
  let dim = false;
  let color = FOREGROUND;
  let out = '';
  for (const part of line.split(/(\u001b\[[\d;]*m)/)) {
    const codes = /^\u001b\[([\d;]*)m$/.exec(part)?.[1];
    if (codes === undefined) {
      if (!part) continue;
      const fill = dim ? '#8b949e' : color;
      out += `<tspan fill="${fill}"${bold ? ' font-weight="700"' : ''}>${escapeXml(part)}</tspan>`;
      continue;
    }
    for (const code of codes.split(';').map(Number)) {
      if (code === 0) [bold, dim, color] = [false, false, FOREGROUND];
      else if (code === 1) bold = true;
      else if (code === 2) dim = true;
      else if (COLORS[code]) color = COLORS[code];
    }
  }
  return out;
}

const result = await scan(TARGET, { fetchImpl: simulatedSite() });
const report = formatText(result, { color: true, version: '0.1.0' });
const lines = [`\u001b[90m$\u001b[0m npx github:rohnringo3-tech/unlatched ${TARGET}`, '', ...report.split('\n')];

const CHAR = 7.83;
const LINE = 19;
const PAD = 22;
const BAR = 38;
const columns = Math.max(...lines.map((line) => line.replace(/\u001b\[[\d;]*m/g, '').length));
const width = Math.ceil(columns * CHAR + PAD * 2);
const height = BAR + PAD + lines.length * LINE + PAD - 6;

const text = lines
  .map((line, index) => `<text x="${PAD}" y="${BAR + PAD + index * LINE + 4}" xml:space="preserve">${spans(line)}</text>`)
  .join('\n');

const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Terminal output of unlatched finding an open Supabase table and a leaked OpenAI key">
<rect width="${width}" height="${height}" rx="10" fill="#0d1117"/>
<rect width="${width}" height="${BAR}" rx="10" fill="#161b22"/>
<rect y="${BAR - 10}" width="${width}" height="10" fill="#161b22"/>
<circle cx="22" cy="19" r="5.5" fill="#30363d"/><circle cx="41" cy="19" r="5.5" fill="#30363d"/><circle cx="60" cy="19" r="5.5" fill="#30363d"/>
<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace" font-size="13" fill="${FOREGROUND}">
${text}
</g>
</svg>
`;

writeFileSync(new URL('../docs/demo.svg', import.meta.url), svg);
console.log(`docs/demo.svg written: ${lines.length} lines, ${width} x ${height}`);
console.log(report.replace(/\u001b\[[\d;]*m/g, ''));
