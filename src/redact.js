// Reports must never print a whole secret. Everything shown to the user goes through here.

/** Keep a short prefix and the last 4 characters, so the owner can recognise the key. */
export function redact(secret) {
  const value = String(secret);
  if (value.length <= 12) return `${value.slice(0, 3)}...`;
  const head = value.slice(0, Math.min(8, Math.floor(value.length / 4)));
  return `${head}...${value.slice(-4)} (${value.length} chars)`;
}

/**
 * scheme://user:hunter2@host -> scheme://user:****@host
 * A password may itself contain "@", so everything up to the last one is hidden.
 */
export function redactConnectionString(url) {
  return String(url).replace(/^([a-z+]+:\/\/[^:\/@]+):.*@/i, '$1:****@');
}
