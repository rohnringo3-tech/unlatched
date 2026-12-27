// Public API for using unlatched from other programs.

export { scan, CHECKS } from './scan.js';
export { detectSecrets, RULES } from './secrets.js';
export { formatText, formatJson, formatMarkdown, formatPrompt, formatSarif } from './report.js';
export { grade } from './grade.js';
