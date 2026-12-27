// Finds secret keys in text that the public can download (HTML, JavaScript, source maps).
//
// Rules are prefix based: each provider gives its keys a recognisable shape. That keeps
// false alarms low. One cautious generic rule catches unknown secrets by name plus randomness.

import { decodeJwt, JWT_PATTERN } from './jwt.js';
import { redact, redactConnectionString } from './redact.js';
import { entropy, safeName } from './util.js';

const ROTATE = 'Treat this key as stolen: revoke it and create a new one in the provider dashboard.';
const MOVE =
  'Then call the provider from server code only (an API route, server action or edge function) and read the key from a server environment variable. Remove any NEXT_PUBLIC_, VITE_, PUBLIC_ or EXPO_PUBLIC_ prefix from its name.';
const FIX = `${ROTATE} ${MOVE}`;
const FIX_INFRA = `${ROTATE} A credential like this belongs in your CI or server settings. It should never be in code that ships to the browser.`;

const WHY_AI = 'Anyone can copy this key from your site and spend your credits with it.';
const WHY_PAY = 'This key can charge cards, send refunds and read customer payment data.';
const WHY_INFRA = 'This key gives direct access to your infrastructure or source code.';
const WHY_MSG = 'Anyone can send messages as you with this key. You get the bill and the blame.';
const WHY_DB = 'This is a full login to your database. Anyone can read, change or delete all of it.';

function rule(id, name, severity, pattern, why, extra = {}) {
  return { id, name, severity, pattern, why, fix: FIX, ...extra };
}

export const RULES = [
  rule(
    'private-key',
    'Private key',
    'critical',
    /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    WHY_INFRA,
    { skipPlaceholderCheck: true, redact: () => 'Private key block. Contents hidden.', fix: FIX_INFRA },
  ),
  rule(
    'database-url',
    'Database connection string with password',
    'critical',
    /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@\/"'`<>]{1,64}:[^\s\/"'`<>]{3,128}@[A-Za-z0-9.\-]+(?::\d+)?/g,
    WHY_DB,
    {
      skipPlaceholderCheck: true,
      redact: redactConnectionString,
      accept: (value) =>
        !/:(?:password|passwd|pass|secret|changeme|example|<[^>]*>|\$\{[^}]*\}|x{3,}|\*{3,}|your[-_a-z]*)@/i.test(value) &&
        !/@(?:localhost|127\.0\.0\.1|host|hostname|example\.com|db)(?::\d+)?$/i.test(value),
    },
  ),
  rule('anthropic-key', 'Anthropic API key', 'critical', /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{24,}/g, WHY_AI),
  rule(
    'openai-key',
    'OpenAI API key',
    'critical',
    /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{24,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
    WHY_AI,
  ),
  rule('openrouter-key', 'OpenRouter API key', 'critical', /\bsk-or-v1-[a-f0-9]{64}\b/g, WHY_AI),
  rule('groq-key', 'Groq API key', 'critical', /\bgsk_[A-Za-z0-9]{40,64}\b/g, WHY_AI),
  rule('xai-key', 'xAI API key', 'critical', /\bxai-[A-Za-z0-9]{60,100}\b/g, WHY_AI),
  rule('huggingface-token', 'Hugging Face token', 'high', /\bhf_[A-Za-z0-9]{34}\b/g, WHY_AI),
  rule('replicate-token', 'Replicate API token', 'high', /\br8_[A-Za-z0-9]{30,45}\b/g, WHY_AI),
  rule('elevenlabs-key', 'ElevenLabs API key', 'high', /\bsk_[a-f0-9]{48}\b/g, WHY_AI),
  rule(
    'live-secret-key',
    'Live secret key (Stripe, Clerk or Paystack format)',
    'critical',
    /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g,
    WHY_PAY,
  ),
  rule(
    'test-secret-key',
    'Test-mode secret key (Stripe or Clerk format)',
    'medium',
    /\bsk_test_[A-Za-z0-9]{20,}\b/g,
    'Test keys cannot move real money, but a secret key in public code means the live key will leak the same way.',
  ),
  rule('webhook-secret', 'Webhook signing secret', 'high', /\bwhsec_[A-Za-z0-9+\/=]{24,}/g,
    'With this secret anyone can forge "payment succeeded" events and send them to your server.'),
  rule('flutterwave-key', 'Flutterwave secret key', 'critical', /\bFLWSECK-[A-Za-z0-9]{32}-X\b/g, WHY_PAY),
  rule('shopify-token', 'Shopify access token', 'critical', /\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b/g,
    'This token can read orders and customers, and change your store.'),
  rule('aws-access-key', 'AWS access key ID', 'high', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, WHY_INFRA, { fix: FIX_INFRA }),
  rule(
    'github-token',
    'GitHub token',
    'critical',
    /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/g,
    WHY_INFRA,
    { fix: FIX_INFRA },
  ),
  rule('gitlab-token', 'GitLab token', 'critical', /\bglpat-[A-Za-z0-9_-]{20,}/g, WHY_INFRA, { fix: FIX_INFRA }),
  rule('npm-token', 'npm access token', 'critical', /\bnpm_[A-Za-z0-9]{36}\b/g,
    'This token can publish packages under your name.', { fix: FIX_INFRA }),
  rule('slack-token', 'Slack token', 'high', /\bxox[abeprs]-[A-Za-z0-9-]{20,}/g, WHY_MSG),
  rule(
    'slack-webhook',
    'Slack webhook URL',
    'medium',
    /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,}/g,
    WHY_MSG,
  ),
  rule(
    'discord-webhook',
    'Discord webhook URL',
    'medium',
    /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{15,}\/[A-Za-z0-9_-]{40,}/g,
    WHY_MSG,
  ),
  rule('telegram-bot-token', 'Telegram bot token', 'high', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, WHY_MSG),
  rule('sendgrid-key', 'SendGrid API key', 'high', /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, WHY_MSG),
  rule('resend-key', 'Resend API key', 'high', /\bre_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{20,32}\b/g, WHY_MSG),
  rule('mailgun-key', 'Mailgun API key', 'high', /\bkey-[a-f0-9]{32}\b/g, WHY_MSG),
  rule('notion-token', 'Notion integration token', 'high', /\bntn_[A-Za-z0-9]{40,}\b|\bsecret_[A-Za-z0-9]{43}\b/g,
    'This token can read and edit the Notion pages shared with the integration.'),
  rule('mapbox-secret', 'Mapbox secret token', 'high', /\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}/g,
    'Secret Mapbox tokens can manage your account. Use a public (pk.) token in the browser.'),
  rule('supabase-secret-key', 'Supabase secret key', 'critical', /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
    'This key skips every Row Level Security rule. Anyone can read, change or delete your whole database.'),
  rule(
    'google-api-key',
    'Google API key',
    'medium',
    /\bAIza[0-9A-Za-z_-]{35}\b/g,
    'If this key is not restricted, anyone can use your Gemini, Maps or other Google quota and you pay for it.',
    {
      fix: 'Open Google Cloud Console, Credentials. Restrict the key to your own website (HTTP referrers) and to only the APIs the browser needs. Keys for Gemini or other paid APIs belong on the server.',
    },
  ),
];

// name: "value" pairs where the name says "secret" and the value looks random.
// Every repeat is bounded and a match can only begin at the start of a name, so a hostile
// file cannot make this pattern slow.
const GENERIC_PATTERN =
  /(?<![A-Za-z0-9_$])([A-Za-z0-9_$]{0,64}(?:secret|private[_-]?key|passw(?:or)?d|access[_-]?token|auth[_-]?token)[A-Za-z0-9_$]{0,64})["']?\s{0,8}[:=]\s{0,8}["'`]([A-Za-z0-9_\-+\/=.]{20,200})["'`]/gi;
const PUBLIC_BY_DESIGN = /^(?:eyJ|pk_|pk\.|phc_|sb_publishable_|AIza|G-|GTM-|UA-)/;

function looksLikePlaceholder(value) {
  if (/example|placeholder|your[_-]?(?:api[_-]?)?key|changeme|x{6,}|0{12,}|1234567890/i.test(value)) return true;
  // Real keys are random. "sk-aaaaaaaaaaaaaaaa" is documentation.
  const body = value.replace(/^[A-Za-z]{1,12}[_\-.]/, '');
  return new Set(body).size < 6;
}

function looksRandom(value) {
  const digits = (value.match(/\d/g) ?? []).length;
  const hasUpper = /[A-Z]/.test(value);
  const hasLower = /[a-z]/.test(value);
  if (digits < 4 && !(digits > 0 && hasUpper && hasLower)) return false;
  return entropy(value) >= 3.6;
}

function overlaps(ranges, start, end) {
  return ranges.some(([from, to]) => start < to && end > from);
}

/**
 * @param {string} text
 * @returns {Array<{ruleId: string, name: string, severity: string, value: string, index: number,
 *   redacted: string, why: string, fix: string}>} hits in the order they appear
 */
export function detectSecrets(text) {
  const hits = [];
  const taken = [];
  const add = (found, value, index) => {
    taken.push([index, index + value.length]);
    hits.push({
      ruleId: found.id,
      name: found.name,
      severity: found.severity,
      value,
      index,
      redacted: (found.redact ?? redact)(value),
      why: found.why,
      fix: found.fix,
    });
  };

  for (const candidate of RULES) {
    for (const match of text.matchAll(candidate.pattern)) {
      const value = match[0];
      if (overlaps(taken, match.index, match.index + value.length)) continue;
      if (!candidate.skipPlaceholderCheck && looksLikePlaceholder(value)) continue;
      if (candidate.accept && !candidate.accept(value)) continue;
      add(candidate, value, match.index);
    }
  }

  // Supabase service_role keys are JWTs. The role is written inside the token.
  for (const match of text.matchAll(JWT_PATTERN)) {
    const role = decodeJwt(match[0])?.payload?.role;
    if (role !== 'service_role' && role !== 'supabase_admin') continue;
    if (overlaps(taken, match.index, match.index + match[0].length)) continue;
    add(
      {
        id: 'supabase-service-role',
        name: 'Supabase service_role key',
        severity: 'critical',
        why: 'This key skips every Row Level Security rule. Anyone can read, change or delete your whole database.',
        fix: `Rotate the key now: Supabase dashboard, Project Settings, API keys. ${MOVE} The browser should only ever get the anon / publishable key.`,
      },
      match[0],
      match.index,
    );
  }

  for (const match of text.matchAll(GENERIC_PATTERN)) {
    const [whole, name, value] = match;
    const index = match.index + whole.lastIndexOf(value);
    if (overlaps(taken, index, index + value.length)) continue;
    if (PUBLIC_BY_DESIGN.test(value) || looksLikePlaceholder(value) || !looksRandom(value)) continue;
    add(
      {
        id: 'generic-secret',
        // The name comes from the scanned code and ends up in a report title: keep it short.
        name: `Possible hardcoded secret (${safeName(name.length > 40 ? `${name.slice(0, 37)}...` : name)})`,
        severity: 'medium',
        why: 'The name says this is a secret and the value looks like a real key. Everything in browser code is public.',
        fix: `Check what this value unlocks. If it is a real secret: ${ROTATE.toLowerCase()} ${MOVE}`,
      },
      value,
      index,
    );
  }

  return hits.sort((a, b) => a.index - b.index);
}
