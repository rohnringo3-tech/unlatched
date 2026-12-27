// Check: Firebase databases that answer without a login.
// Only names (top-level keys, field names) are kept. Values are never stored or shown.

import { listNames, safeJson } from '../util.js';
import { SENSITIVE_COLUMN } from './supabase.js';

const MAX_COLLECTIONS = 15;

const RULES_FIX =
  'Open Firebase console, Rules. Replace "allow read, write: if true" (or ".read": true) with rules that require request.auth and check ownership. Publish, then run unlatched again.';

async function checkRealtimeDatabase(database, fetcher) {
  const response = await fetcher.get(`${database}/.json?shallow=true`, { limit: 200_000 });
  if (response.status !== 200) return null;
  const data = safeJson(response.text);
  const keys = data && typeof data === 'object' ? Object.keys(data) : [];
  return {
    id: 'firebase-rtdb-open',
    check: 'firebase',
    severity: keys.length ? 'critical' : 'medium',
    title: 'Firebase Realtime Database is readable by anyone',
    where: database,
    evidence: keys.length ? `Top-level keys: ${listNames(keys, 8)}.` : 'The database answered without a login. It is empty right now.',
    why: 'No login is needed to download this database. Anything your app saves there is public.',
    fix: RULES_FIX,
    snippet: '{\n  "rules": {\n    "users": {\n      "$uid": { ".read": "auth.uid === $uid", ".write": "auth.uid === $uid" }\n    }\n  }\n}',
  };
}

async function checkCollection(project, collection, fetcher) {
  const url = `https://firestore.googleapis.com/v1/projects/${project}/databases/(default)/documents/${encodeURIComponent(collection)}?pageSize=1`;
  const response = await fetcher.get(url, { limit: 200_000 });
  if (response.status !== 200) return null;
  const [document] = safeJson(response.text)?.documents ?? [];
  if (!document) return null;
  const fields = Object.keys(document.fields ?? {});
  const sensitive = fields.filter((field) => SENSITIVE_COLUMN.test(field));
  return {
    id: sensitive.length ? 'firestore-collection-exposed' : 'firestore-collection-public',
    check: 'firebase',
    severity: sensitive.length ? 'critical' : 'medium',
    title: `Firestore collection "${collection}" is readable ${sensitive.length ? 'by anyone' : 'without signing in'}`,
    where: `firestore: ${project}/${collection}`,
    evidence: `Fields: ${listNames(fields, 8)}.${sensitive.length ? ` Personal or secret data: ${listNames(sensitive, 8)}.` : ''}`,
    why: sensitive.length
      ? 'No login is needed to download every document in this collection.'
      : 'Fine if this is public content. A leak if it is not.',
    fix: RULES_FIX,
    snippet: `match /${collection}/{id} {\n  allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;\n}`,
  };
}

/**
 * @param {{databases: Set<string>, projects: Set<string>, collections: Set<string>}} firebase
 */
export async function checkFirebase(firebase, fetcher) {
  const jobs = [...firebase.databases].map((database) => checkRealtimeDatabase(database, fetcher));
  const collections = [...firebase.collections].slice(0, MAX_COLLECTIONS);
  for (const project of firebase.projects) {
    for (const collection of collections) jobs.push(checkCollection(project, collection, fetcher));
  }
  return (await Promise.all(jobs)).filter(Boolean);
}
