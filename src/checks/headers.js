// Check: the response headers of the main page. Cheap protections that are easy to forget.

import { listSome, safeName } from '../util.js';

const SESSION_COOKIE = /sess|token|auth|jwt|sid|login/i;

/**
 * @param {{url: string, headers: Headers}} main the response for the page that was scanned
 */
export function checkHeaders(main) {
  const findings = [];
  const { headers } = main;
  const url = new URL(main.url);
  const isLocal = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  const csp = headers.get('content-security-policy') ?? '';

  if (url.protocol === 'http:' && !isLocal) {
    findings.push({
      id: 'no-https',
      check: 'headers',
      severity: 'medium',
      title: 'The site is served over plain HTTP',
      where: main.url,
      evidence: 'The page loaded without HTTPS and did not redirect.',
      why: 'Anyone on the same network can read and change what your visitors send and see, logins included.',
      fix: 'Turn on HTTPS at your host and redirect all HTTP traffic to it.',
    });
  }

  const missing = [];
  if (url.protocol === 'https:' && !headers.has('strict-transport-security')) missing.push('Strict-Transport-Security');
  if (!csp) missing.push('Content-Security-Policy');
  if (!headers.has('x-frame-options') && !/frame-ancestors/i.test(csp)) missing.push('X-Frame-Options');
  if (!/nosniff/i.test(headers.get('x-content-type-options') ?? '')) missing.push('X-Content-Type-Options');
  if (!headers.has('referrer-policy')) missing.push('Referrer-Policy');
  if (missing.length) {
    findings.push({
      id: 'missing-security-headers',
      check: 'headers',
      severity: 'low',
      title: 'Security headers are missing',
      where: main.url,
      evidence: `Not set: ${listSome(missing, 8)}.`,
      why: 'These headers make the browser block common attacks: clickjacking, script injection and downgrade to HTTP.',
      fix: 'Add the headers in your host config (vercel.json, netlify.toml, _headers file, or server middleware). Start from the values below, then loosen Content-Security-Policy only as far as your site needs.',
      snippet: [
        'Strict-Transport-Security: max-age=63072000; includeSubDomains',
        "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'",
        'X-Frame-Options: DENY',
        'X-Content-Type-Options: nosniff',
        'Referrer-Policy: strict-origin-when-cross-origin',
      ].join('\n'),
    });
  }

  if (headers.get('access-control-allow-origin') === '*' && /true/i.test(headers.get('access-control-allow-credentials') ?? '')) {
    findings.push({
      id: 'cors-wildcard-credentials',
      check: 'headers',
      severity: 'medium',
      title: 'CORS allows every website and credentials at once',
      where: main.url,
      evidence: 'Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.',
      why: 'This setup is meant to let any other website call yours as the logged-in visitor.',
      fix: 'List the exact origins that may call your API instead of "*".',
    });
  }

  const cookies = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : [];
  const weak = [];
  for (const cookie of cookies) {
    const name = cookie.split('=')[0].trim();
    if (!SESSION_COOKIE.test(name)) continue;
    const flags = [];
    if (!/;\s*httponly/i.test(cookie)) flags.push('HttpOnly');
    if (!/;\s*secure/i.test(cookie) && !isLocal) flags.push('Secure');
    if (flags.length) weak.push(`${safeName(name)} (no ${flags.join(', ')})`);
  }
  if (weak.length) {
    findings.push({
      id: 'weak-session-cookie',
      check: 'headers',
      severity: 'medium',
      title: 'Login cookies are missing protection flags',
      where: main.url,
      evidence: listSome(weak, 5),
      why: 'Without HttpOnly any injected script can steal the session. Without Secure the cookie can travel over plain HTTP.',
      fix: 'Set login cookies with HttpOnly; Secure; SameSite=Lax.',
    });
  }

  return findings;
}
