// Pulls the public backend settings out of a site's code: which Supabase project or
// Firebase database it talks to, and which tables it names. These values are meant to be
// public. The checks use them the same way the site's own JavaScript does.

import { decodeJwt, JWT_PATTERN } from './jwt.js';

const SUPABASE_URL = /https:\/\/([a-z0-9]{20})\.supabase\.co\b/g;
const SUPABASE_PUBLISHABLE = /\bsb_publishable_[A-Za-z0-9_-]{20,}/g;
// x.from("table")  or  x.storage.from("bucket")
// The owner name is bounded and can only begin at the start of a name, so long runs of
// letters (embedded data, hostile files) cannot make this pattern slow.
const FROM_CALL = /(?:(?<![\w$])([A-Za-z_$][\w$]{0,40}))?\.from\(\s{0,8}["'`]([A-Za-z_][A-Za-z0-9_]{0,62})["'`]\s{0,8}\)/g;
const NOT_A_TABLE = new Set(['Array', 'Buffer', 'Uint8Array', 'Uint16Array', 'Uint32Array', 'Int8Array', 'Float32Array', 'Observable', 'Set', 'Map']);

const FIREBASE_DATABASE = /https:\/\/[a-z0-9-]+\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)\b/g;
const FIREBASE_PROJECT = /["']?projectId["']?\s*:\s*["']([a-z0-9][a-z0-9-]{4,38})["']/g;
const FIRESTORE_COLLECTION =
  /\bcollection\(\s{0,8}[\w$.]{1,80}\s{0,8},\s{0,8}["'`]([A-Za-z0-9_-]{1,64})["'`]|\.collection\(\s{0,8}["'`]([A-Za-z0-9_-]{1,64})["'`]\s{0,8}\)/g;

/**
 * @param {Array<{text: string}>} corpus
 */
export function extractConfig(corpus) {
  const supabase = { projects: new Map(), publishableKeys: new Set(), tables: new Set(), buckets: new Set() };
  const firebase = { databases: new Set(), projects: new Set(), collections: new Set() };
  const anonKeys = [];

  for (const { text } of corpus) {
    for (const [url, ref] of text.matchAll(SUPABASE_URL)) {
      if (!supabase.projects.has(ref)) supabase.projects.set(ref, { ref, url, key: null });
    }
    for (const [key] of text.matchAll(SUPABASE_PUBLISHABLE)) supabase.publishableKeys.add(key);
    for (const [token] of text.matchAll(JWT_PATTERN)) {
      const payload = decodeJwt(token)?.payload;
      if (payload?.role === 'anon') anonKeys.push({ key: token, ref: payload.ref });
    }
    for (const [, owner, name] of text.matchAll(FROM_CALL)) {
      if (NOT_A_TABLE.has(owner)) continue;
      (owner === 'storage' ? supabase.buckets : supabase.tables).add(name);
    }
    for (const [url] of text.matchAll(FIREBASE_DATABASE)) firebase.databases.add(url);
    for (const [, project] of text.matchAll(FIREBASE_PROJECT)) firebase.projects.add(project);
    for (const [, modular, compat] of text.matchAll(FIRESTORE_COLLECTION)) firebase.collections.add(modular ?? compat);
  }

  // Give each project the key that belongs to it.
  const [firstPublishable] = supabase.publishableKeys;
  for (const project of supabase.projects.values()) {
    const own = anonKeys.find((candidate) => candidate.ref === project.ref);
    const unlabelled = anonKeys.find((candidate) => !candidate.ref);
    project.key = own?.key ?? firstPublishable ?? unlabelled?.key ?? null;
  }

  return { supabase, firebase };
}
