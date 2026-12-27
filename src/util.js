// Small helpers shared by the checks and the reports.

export const SEVERITIES = ['critical', 'high', 'medium', 'low'];

/** Lower number = more severe. Unknown values sort last. */
export function severityRank(severity) {
  const index = SEVERITIES.indexOf(severity);
  return index === -1 ? SEVERITIES.length : index;
}

/** Shannon entropy in bits per character. Random keys score high, words score low. */
export function entropy(text) {
  if (!text) return 0;
  const counts = new Map();
  for (const char of text) counts.set(char, (counts.get(char) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** 1-based line and column of a character index. */
export function locate(text, index) {
  let line = 1;
  let lineStart = 0;
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) {
    line += 1;
    lineStart = i + 1;
  }
  return { line, column: index - lineStart + 1 };
}

export function safeJson(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatCount(number) {
  return Number(number).toLocaleString('en-US');
}

/** "a, b, c and 4 more" */
export function listSome(items, max = 6) {
  const list = [...items];
  if (list.length <= max) return list.join(', ');
  return `${list.slice(0, max).join(', ')} and ${list.length - max} more`;
}

export function plural(count, word, many = `${word}s`) {
  return `${formatCount(count)} ${count === 1 ? word : many}`;
}

/** An error the CLI shows as a plain message, without a stack trace. */
export class ScanError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScanError';
  }
}
