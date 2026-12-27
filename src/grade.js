// Turns finding counts into one letter. Deliberately strict: one critical finding is an F,
// because one open table is enough to lose every user's data.

const PENALTY = { critical: 40, high: 20, medium: 8, low: 2 };

/**
 * @param {{critical: number, high: number, medium: number, low: number}} counts
 * @returns {{score: number, grade: 'A'|'B'|'C'|'D'|'F'}}
 */
export function grade(counts) {
  let score = 100;
  for (const [severity, penalty] of Object.entries(PENALTY)) score -= (counts[severity] ?? 0) * penalty;
  score = Math.max(0, score);

  let letter = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
  if (counts.high > 0 && (letter === 'A' || letter === 'B')) letter = 'C';
  if (counts.critical > 0) letter = 'F';
  return { score, grade: letter };
}
