// Check: Supabase tables that anyone can read with the public key found in the page.
//
// This sends the same kind of request the site's own JavaScript sends. It asks for at most
// one row per table and keeps only the column names. Row values are never stored or shown.

import { listNames, plural, safeJson } from '../util.js';

export const SENSITIVE_COLUMN =
  /e?mail|phone|mobile|passw|token|secret|ssn|passport|card_?(?:number|no|last4)|iban|address|birth|(?:^|_)dob(?:_|$)|salary|api_?key|(?:^|_)otp|stripe_?customer|(?:full|first|last)_?name/i;

// Table names AI-built apps reach for. Tried when the site's code does not name its tables,
// which is common: names are often passed around as variables.
export const COMMON_TABLES = [
  'users', 'profiles', 'accounts', 'customers', 'orders', 'payments', 'subscriptions', 'messages',
  'posts', 'comments', 'todos', 'tasks', 'notes', 'documents', 'files', 'leads', 'contacts', 'waitlist',
  'feedback', 'settings', 'products', 'invoices', 'bookings', 'appointments', 'events', 'notifications',
  'teams', 'organizations', 'members', 'projects', 'chats', 'conversations', 'api_keys', 'admins', 'logs',
  'transactions', 'reviews', 'submissions', 'applications', 'students', 'courses', 'enquiries',
];

const MAX_TABLES = 60;
const BATCH = 10;
// PostgREST answers an unknown table with: Perhaps you meant the table 'public.real_name'
const HINT = /Perhaps you meant the table '(?:[A-Za-z0-9_]{1,63}\.)?([A-Za-z_][A-Za-z0-9_]{0,62})'/;
// Table names reach reports, SQL snippets and AI prompts. Anything unusual is skipped.
const VALID_TABLE = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

function policySql(table) {
  return [
    `alter table public."${table}" enable row level security;`,
    '',
    '-- Example: signed-in users can read only their own rows.',
    `create policy "read own rows" on public."${table}"`,
    '  for select to authenticated',
    '  using ((select auth.uid()) = user_id);',
  ].join('\n');
}

async function probeTable(project, headers, table, knownColumns, fetcher) {
  const url = `${project.url}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`;
  const response = await fetcher.get(url, { headers: { ...headers, prefer: 'count=exact' }, limit: 200_000 });
  const body = safeJson(response.text);
  const result = { table, open: null, hint: null, keyRejected: false };

  if (response.status === 401 && /api key/i.test(body?.message ?? '')) result.keyRejected = true;
  if (response.status === 404) result.hint = HINT.exec(body?.hint ?? '')?.[1] ?? null;
  if ((response.status === 200 || response.status === 206) && Array.isArray(body) && body.length > 0) {
    const total = Number(/\/(\d+)$/.exec(response.headers.get('content-range') ?? '')?.[1]);
    result.open = {
      columns: knownColumns?.length ? knownColumns : Object.keys(body[0] ?? {}),
      total: Number.isFinite(total) ? total : null,
    };
  }
  return result;
}

function tableFinding(project, table, { columns, total }) {
  const sensitive = columns.filter((column) => SENSITIVE_COLUMN.test(column));
  const rows = total === null ? 'At least 1 row' : plural(total, 'row');
  const listed = `Columns: ${listNames(columns, 8)}.`;
  const where = `${project.url}/rest/v1/${table}`;
  if (sensitive.length) {
    return {
      id: 'supabase-table-exposed',
      check: 'supabase',
      severity: 'critical',
      title: `Supabase table "${table}" is readable by anyone`,
      where,
      evidence: `${rows} readable without signing in. ${listed} Personal or secret data: ${listNames(sensitive, 8)}.`,
      why: 'The public key is in your page and no Row Level Security rule stops reads. Anyone can download every row.',
      fix: 'Turn on Row Level Security for this table and add a policy for who may read it. Then run unlatched again.',
      snippet: policySql(table),
    };
  }
  return {
    id: 'supabase-table-public',
    check: 'supabase',
    severity: 'medium',
    title: `Supabase table "${table}" is readable without signing in`,
    where,
    evidence: `${rows} readable. ${listed}`,
    why: 'Fine if this is public content such as products or posts. A leak if it is not.',
    fix: 'If this table should be private, turn on Row Level Security and add a read policy. If it is meant to be public, turn on Row Level Security anyway and add an explicit "anyone can read" policy, so writes stay blocked.',
    snippet: policySql(table),
  };
}

async function probeProject(project, names, fetcher) {
  const findings = [];
  const headers = { apikey: project.key, authorization: `Bearer ${project.key}`, accept: 'application/json' };
  const columnsByTable = new Map();
  const listedTables = [];

  // Older projects list every table at the API root. Newer ones keep it for the service key.
  const root = await fetcher.get(`${project.url}/rest/v1/`, { headers, limit: 3_000_000 });
  const definitions = root.status === 200 ? safeJson(root.text)?.definitions : null;
  if (definitions && typeof definitions === 'object') {
    for (const [table, definition] of Object.entries(definitions)) {
      if (!VALID_TABLE.test(table)) continue;
      listedTables.push(table);
      columnsByTable.set(table, Object.keys(definition?.properties ?? {}));
    }
    findings.push({
      id: 'supabase-schema-visible',
      check: 'supabase',
      severity: 'low',
      title: 'Supabase lists your whole database structure to anyone',
      where: `${project.url}/rest/v1/`,
      evidence: `${plural(listedTables.length, 'table')} listed: ${listNames(listedTables)}.`,
      why: 'Table and column names tell an attacker exactly where to look.',
      fix: 'In the Supabase dashboard open Project Settings, Data API, and turn off the OpenAPI spec for the anon role. Expose only the schemas the app needs.',
    });
  }

  // Names from the site's own code first, then the API listing, then common guesses.
  // A name the API suggests in an error jumps the queue: it is a real table.
  const queue = [...new Set([...names.tables, ...listedTables, ...COMMON_TABLES])].filter((table) => VALID_TABLE.test(table));
  const tried = new Set();
  let keyRejected = false;
  while (queue.length && tried.size < MAX_TABLES && !keyRejected) {
    const batch = queue.splice(0, Math.min(BATCH, MAX_TABLES - tried.size));
    for (const table of batch) tried.add(table);
    const results = await Promise.all(
      batch.map((table) => probeTable(project, headers, table, columnsByTable.get(table), fetcher)),
    );
    for (const result of results) {
      if (result.keyRejected) keyRejected = true;
      if (result.open) findings.push(tableFinding(project, result.table, result.open));
      if (result.hint && !tried.has(result.hint) && !queue.includes(result.hint)) queue.unshift(result.hint);
    }
    for (let i = queue.length - 1; i >= 0; i -= 1) if (tried.has(queue[i])) queue.splice(i, 1);
  }
  if (keyRejected) return { findings, probed: 0 };

  const buckets = await fetcher.get(`${project.url}/storage/v1/bucket`, { headers, limit: 200_000 });
  const bucketList = buckets.status === 200 ? safeJson(buckets.text) : null;
  if (Array.isArray(bucketList) && bucketList.length) {
    const open = bucketList.filter((bucket) => bucket?.public).map((bucket) => bucket.name);
    const all = bucketList.map((bucket) => bucket?.name);
    findings.push({
      id: 'supabase-buckets-listed',
      check: 'supabase',
      severity: 'medium',
      title: 'Supabase storage buckets are listed to anyone',
      where: `${project.url}/storage/v1/bucket`,
      evidence: `${plural(bucketList.length, 'bucket')}: ${listNames(all)}.${open.length ? ` Public: ${listNames(open)}.` : ''}`,
      why: 'Visitors should not be able to list your buckets. Files in a public bucket can be opened by anyone who has the link.',
      fix: 'Remove the policy on storage.buckets that lets the anon role read it. Keep uploads with private data in private buckets and hand out signed URLs.',
    });
  }

  const settings = await fetcher.get(`${project.url}/auth/v1/settings`, { headers, limit: 100_000 });
  if (settings.status === 200 && safeJson(settings.text)?.mailer_autoconfirm === true) {
    findings.push({
      id: 'supabase-email-unconfirmed',
      check: 'supabase',
      severity: 'low',
      title: 'Supabase sign-up does not confirm email addresses',
      where: `${project.url}/auth/v1/settings`,
      evidence: 'mailer_autoconfirm is on.',
      why: "Anyone can create accounts with email addresses they do not own, including other people's.",
      fix: 'In the Supabase dashboard open Authentication, Sign In / Providers, Email, and turn on "Confirm email".',
    });
  }

  return { findings, probed: tried.size };
}

/**
 * @param {{projects: Map<string, {ref: string, url: string, key: string|null}>, tables: Set<string>}} supabase
 */
export async function checkSupabase(supabase, fetcher) {
  const findings = [];
  const notes = [];
  for (const project of supabase.projects.values()) {
    if (!project.key) {
      notes.push(`Found Supabase project ${project.ref} but no public key, so its tables were not checked.`);
      continue;
    }
    const result = await probeProject(project, supabase, fetcher);
    findings.push(...result.findings);
    notes.push(
      result.probed
        ? `Supabase project ${project.ref}: tested ${plural(result.probed, 'table name')} with the site's public key.`
        : `Supabase project ${project.ref} rejected the key found in the page, so its tables were not checked.`,
    );
  }
  return { findings, notes };
}
