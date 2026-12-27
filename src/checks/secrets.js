// Check: secret keys inside code that anyone can download.

import { detectSecrets } from '../secrets.js';
import { locate, plural } from '../util.js';

const FIREBASE_CONTEXT = /authDomain|firebaseapp\.com|messagingSenderId|storageBucket|firebasestorage/;
const GEMINI_MODELS = 'https://generativelanguage.googleapis.com/v1beta/models?pageSize=1';

/**
 * @param {Array<{url: string, text: string}>} corpus
 * @param {{fetcher?: object, verify?: boolean}} [options]
 */
export async function checkSecrets(corpus, { fetcher, verify = false } = {}) {
  // The same key usually sits in several files. Report it once, at its first location.
  const byValue = new Map();
  for (const { url, text } of corpus) {
    for (const hit of detectSecrets(text)) {
      const known = byValue.get(hit.value);
      if (known) {
        known.files.add(url);
        continue;
      }
      const { line, column } = locate(text, hit.index);
      const nearby = text.slice(Math.max(0, hit.index - 600), hit.index + 600);
      byValue.set(hit.value, { hit, where: `${url}:${line}:${column}`, files: new Set([url]), nearby });
    }
  }

  const findings = [];
  for (const { hit, where, files, nearby } of byValue.values()) {
    let { severity, why } = hit;
    let title = `${hit.name} is in public code`;

    if (hit.ruleId === 'google-api-key') {
      if (verify && fetcher) {
        const response = await fetcher.get(GEMINI_MODELS, { headers: { 'x-goog-api-key': hit.value }, limit: 20_000 });
        if (response.status !== 200) continue; // restricted or not a Gemini key: working as intended
        severity = 'critical';
        title = 'Google API key in public code works for Gemini from anywhere';
        why = 'This key was accepted by the Gemini API from outside your site. Anyone can copy it and run AI requests on your bill.';
      } else if (FIREBASE_CONTEXT.test(nearby)) {
        continue; // a Firebase web config key, public by design
      }
    }

    const extra = files.size > 1 ? ` Also in ${plural(files.size - 1, 'other file')}.` : '';
    findings.push({
      id: hit.ruleId,
      check: 'secrets',
      severity,
      title,
      where,
      evidence: `${hit.redacted}${extra}`,
      why,
      fix: hit.fix,
    });
  }
  return findings;
}
