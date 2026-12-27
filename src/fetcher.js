// The only place unlatched touches the network.
//
// Three promises are enforced here, so no check can break them by accident:
//   1. Read-only: GET and HEAD are the only methods that can be sent.
//   2. Polite: a fixed request budget and a small number of parallel requests.
//   3. Bounded: every response is cut off at a size limit and a time limit.

export const USER_AGENT = 'unlatched (read-only security check; https://www.npmjs.com/package/unlatched)';

const ALLOWED_METHODS = new Set(['GET', 'HEAD']);

async function readCapped(response, limit) {
  if (!response.body) return { text: '', truncated: false, bytes: 0 };
  const reader = response.body.getReader();
  const chunks = [];
  let bytes = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    bytes += value.byteLength;
    if (bytes >= limit) {
      truncated = true;
      await reader.cancel().catch(() => {});
      break;
    }
  }
  const text = new TextDecoder('utf-8').decode(Buffer.concat(chunks).subarray(0, limit));
  return { text, truncated, bytes: Math.min(bytes, limit) };
}

function explain(error) {
  if (error?.name === 'AbortError') return 'timed out';
  const cause = error?.cause;
  if (cause?.code === 'ENOTFOUND') return 'domain not found';
  if (cause?.code === 'ECONNREFUSED') return 'connection refused';
  if (cause?.code) return String(cause.code);
  return error?.message ?? 'request failed';
}

/**
 * @param {object} [options]
 * @param {number} [options.maxRequests] total requests allowed for the whole scan
 * @param {number} [options.concurrency] requests in flight at once
 * @param {number} [options.timeoutMs] per request
 * @param {number} [options.maxBytes] default response size limit
 * @param {typeof fetch} [options.fetchImpl] replaced in tests
 */
export function createFetcher(options = {}) {
  const {
    maxRequests = 120,
    concurrency = 6,
    timeoutMs = 12_000,
    maxBytes = 4_000_000,
    userAgent = USER_AGENT,
    fetchImpl = globalThis.fetch,
  } = options;

  const stats = { requests: 0, bytes: 0, skipped: 0 };
  const waiting = [];
  let active = 0;

  const acquire = () => {
    if (active < concurrency) {
      active += 1;
      return Promise.resolve();
    }
    return new Promise((resolve) => waiting.push(resolve));
  };
  const release = () => {
    const next = waiting.shift();
    if (next) next();
    else active -= 1;
  };

  async function request(url, { method = 'GET', headers = {}, limit = maxBytes } = {}) {
    if (!ALLOWED_METHODS.has(method)) {
      throw new Error(`unlatched is read-only and will not send a ${method} request`);
    }
    const failed = (error) => ({ ok: false, status: 0, url, headers: new Headers(), text: '', truncated: false, error });
    if (stats.requests >= maxRequests) {
      stats.skipped += 1;
      return failed('request budget reached');
    }
    stats.requests += 1;
    await acquire();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(url, {
        method,
        redirect: 'follow',
        signal: controller.signal,
        headers: { 'user-agent': userAgent, accept: '*/*', ...headers },
      });
      const body = method === 'HEAD' ? { text: '', truncated: false, bytes: 0 } : await readCapped(response, limit);
      stats.bytes += body.bytes;
      return {
        ok: response.ok,
        status: response.status,
        url: response.url || url,
        headers: response.headers,
        text: body.text,
        truncated: body.truncated,
      };
    } catch (error) {
      return failed(explain(error));
    } finally {
      clearTimeout(timer);
      release();
    }
  }

  return {
    get: (url, init) => request(url, { ...init, method: 'GET' }),
    head: (url, init) => request(url, { ...init, method: 'HEAD' }),
    request,
    stats,
  };
}
