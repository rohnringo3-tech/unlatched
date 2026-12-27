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

/**
 * Text from a scanned site is untrusted. It can carry terminal escape codes, so control
 * characters are replaced before anything is printed.
 */
export function stripControl(text, keepNewlines = false) {
  const pattern = keepNewlines ? /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/g : /[\u0000-\u001f\u007f-\u009f]/g;
  // CI systems read "::command::" in a log as an instruction to the runner. Break the pair.
  // Azure Pipelines and older runners use "##[command]" and "##vso[command]". Break those too.
  return String(text).replace(pattern, ' ').replace(/:(?=:)/g, ': ').replace(/#(?=#(?:\[|vso\[))/gi, '# ');
}

/**
 * A table, column, file or cookie name reported by the scanned site. Reports are also read
 * by AI coding tools, so a name must not be able to carry a sentence: anything outside a
 * small identifier alphabet becomes "?", and long names are cut.
 */
export function safeName(value) {
  const name = String(value).replace(/[^A-Za-z0-9_.\-\/@:]/g, '?').replace(/:(?=:)/g, ':?');
  return name.length > 64 ? `${name.slice(0, 61)}...` : name;
}

/** listSome for names that came from the scanned site. */
export function listNames(items, max) {
  return listSome([...items].map(safeName), max);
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
