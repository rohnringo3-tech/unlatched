// Test helpers. Every "secret" here is built at run time from a seeded generator,
// so the repository never contains a string that looks like a real key.

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';

function generator(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function rand(length, alphabet = ALNUM, seed = 7) {
  const next = generator(seed + length);
  let out = '';
  for (let i = 0; i < length; i += 1) out += alphabet[Math.floor(next() * alphabet.length)];
  return out;
}

export const hex = (length, seed) => rand(length, HEX, seed);
export const upper = (length, seed) => rand(length, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', seed);
export const digits = (length, seed) => rand(length, '0123456789', seed);

export function jwt(payload) {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'HS256', typ: 'JWT' })}.${part(payload)}.${rand(43)}`;
}

/** One fake per rule id. Prefixes are split so secret scanners do not flag this file. */
export const fakes = {
  'private-key': () => `-----BEGIN ${'PRIVATE'} KEY-----\n${rand(64)}\n-----END ${'PRIVATE'} KEY-----`,
  'database-url': () => `postgres${'ql'}://app_user:${rand(18)}@db.${rand(8).toLowerCase()}.internal:5432`,
  'anthropic-key': () => `sk-${'ant'}-api03-${rand(60)}`,
  'openai-key': () => `sk-${'proj'}-${rand(48)}`,
  'openrouter-key': () => `sk-${'or'}-v1-${hex(64)}`,
  'groq-key': () => `gsk${'_'}${rand(52)}`,
  'xai-key': () => `xai${'-'}${rand(80)}`,
  'huggingface-token': () => `hf${'_'}${rand(34)}`,
  'replicate-token': () => `r8${'_'}${rand(37)}`,
  'elevenlabs-key': () => `sk${'_'}${hex(48)}`,
  'live-secret-key': () => `sk_${'live'}_${rand(32)}`,
  'test-secret-key': () => `sk_${'test'}_${rand(32)}`,
  'webhook-secret': () => `whsec${'_'}${rand(32)}`,
  'flutterwave-key': () => `FLWSECK${'-'}${rand(32)}-X`,
  'shopify-token': () => `shpat${'_'}${hex(32)}`,
  'aws-access-key': () => `AKIA${upper(16)}`,
  'github-token': () => `ghp${'_'}${rand(36)}`,
  'gitlab-token': () => `glpat${'-'}${rand(20)}`,
  'npm-token': () => `npm${'_'}${rand(36)}`,
  'slack-token': () => `xoxb${'-'}${digits(12)}-${digits(13)}-${rand(24)}`,
  'slack-webhook': () => `https://hooks.slack.com/${'services'}/T${upper(9)}/B${upper(9)}/${rand(24)}`,
  'discord-webhook': () => `https://discord.com/api/${'webhooks'}/${digits(18)}/${rand(68)}`,
  'telegram-bot-token': () => `${digits(10)}:AA${rand(33)}`,
  'sendgrid-key': () => `SG${'.'}${rand(22)}.${rand(43)}`,
  'resend-key': () => `re${'_'}${rand(8)}_${rand(24)}`,
  'mailgun-key': () => `key${'-'}${hex(32)}`,
  'notion-token': () => `ntn${'_'}${rand(46)}`,
  'mapbox-secret': () => `sk.${Buffer.from(JSON.stringify({ u: 'someone', a: rand(20) })).toString('base64url')}.${rand(22)}`,
  'supabase-secret-key': () => `sb_${'secret'}_${rand(31)}`,
  'google-api-key': () => `AIza${rand(35)}`,
  'supabase-service-role': () => jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role' }),
};

export const anonJwt = (ref = 'abcdefghijklmnopqrst') => jwt({ iss: 'supabase', ref, role: 'anon' });

/**
 * A stand-in for fetch. `handler(url, init)` returns { status, body, headers } or nothing (404).
 * Records every call so tests can assert what was sent.
 */
export function fakeFetch(handler) {
  const calls = [];
  const fetchImpl = async (input, init = {}) => {
    const url = new URL(String(input));
    calls.push({ url: url.href, method: init.method ?? 'GET', headers: init.headers ?? {} });
    const answer = (await handler(url, init)) ?? { status: 404, body: 'not found' };
    const body = typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body ?? '');
    const headers = new Headers(answer.headers ?? {});
    if (!headers.has('content-type')) {
      headers.set('content-type', typeof answer.body === 'string' ? 'text/plain' : 'application/json');
    }
    return new Response(init.method === 'HEAD' ? null : body, { status: answer.status ?? 200, headers });
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}
