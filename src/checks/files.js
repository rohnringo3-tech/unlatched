// Check: private files left where the web server hands them out.
//
// Many sites answer every unknown path with their home page and a 200 status, so a
// status code proves nothing. Each probe has a validator that looks at the content.

import { detectSecrets } from '../secrets.js';
import { listNames, listSome } from '../util.js';

const isHtml = (text) => /^\s*<(?:!doctype|html|head|body)/i.test(text);

function envVariables(text) {
  if (isHtml(text)) return [];
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
  const names = lines.map((line) => /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(line)?.[1]).filter(Boolean);
  // Real .env files use UPPER_CASE names. That keeps stray text like "ok=true" from counting.
  const looksLikeEnv = names.some((name) => /^[A-Z][A-Z0-9_]+$/.test(name)) && names.length / lines.length >= 0.5;
  return looksLikeEnv ? names : [];
}

const ENV_FIX =
  'Delete this file from the deployed site and block dotfiles in your host or server config. Every key inside is now public: rotate all of them.';

const envProbe = (path) => ({
  path,
  severity: 'critical',
  title: `Environment file ${path} can be downloaded`,
  why: 'This file holds your secret keys and passwords, and anyone can open it in a browser.',
  fix: ENV_FIX,
  validate: (text) => {
    const names = envVariables(text);
    return names.length ? `Contains ${names.length} settings: ${listNames(names, 8)}. Values hidden.` : null;
  },
});

const jsonSecretProbe = (path) => ({
  path,
  severity: 'critical',
  title: `Credentials file ${path} can be downloaded`,
  why: 'This file holds private keys or passwords, and anyone can open it in a browser.',
  fix: 'Delete this file from the deployed site. Rotate every key inside it. Keep credential files out of the public or static folder.',
  validate: (text) => {
    if (isHtml(text)) return null;
    const hits = detectSecrets(text);
    if (hits.length) return `Contains: ${listSome(new Set(hits.map((hit) => hit.name)), 4)}.`;
    return /"private_key"\s*:/.test(text) ? 'Contains a private_key field.' : null;
  },
});

const sqlProbe = (path) => ({
  path,
  severity: 'critical',
  title: `Database backup ${path} can be downloaded`,
  why: 'A database dump contains every row of every table, including user data.',
  fix: 'Delete this file from the deployed site. Treat all data in it as leaked and reset user passwords and tokens.',
  validate: (text) => (!isHtml(text) && /\b(?:CREATE TABLE|INSERT INTO|COPY .+ FROM stdin)\b/i.test(text) ? 'Looks like an SQL dump.' : null),
});

export const PROBES = [
  envProbe('/.env'),
  envProbe('/.env.local'),
  envProbe('/.env.production'),
  envProbe('/.env.development'),
  envProbe('/.env.backup'),
  {
    path: '/.git/HEAD',
    severity: 'high',
    title: 'The .git folder is public',
    why: 'Anyone can download your full source code and history, including secrets that were ever committed.',
    fix: 'Do not deploy the .git folder. Deploy only the build output, or block /.git in your host or server config. Then rotate any secret that was ever committed.',
    // The whole file must be a plain ref or commit id. Its text goes into the report.
    validate: (text) => (/^(?:ref: refs\/[A-Za-z0-9._\/-]{1,80}|[a-f0-9]{40})\s*$/.test(text) ? text.trim() : null),
  },
  {
    path: '/.git/config',
    severity: 'high',
    title: 'The .git folder is public',
    why: 'Anyone can download your full source code and history, including secrets that were ever committed.',
    fix: 'Do not deploy the .git folder. Deploy only the build output, or block /.git in your host or server config. Then rotate any secret that was ever committed.',
    validate: (text) => (/^\s*\[core\]/m.test(text) && !isHtml(text) ? 'Git config file is readable.' : null),
  },
  {
    path: '/.npmrc',
    severity: 'critical',
    title: 'npm config file with a login token can be downloaded',
    why: 'The token inside can publish packages under your name.',
    fix: 'Delete this file from the deployed site and revoke the token on npmjs.com.',
    validate: (text) => (!isHtml(text) && /_authToken\s*=|_auth\s*=/.test(text) ? 'Contains an auth token. Value hidden.' : null),
  },
  {
    path: '/.aws/credentials',
    severity: 'critical',
    title: 'AWS credentials file can be downloaded',
    why: 'These keys give direct access to your AWS account.',
    fix: 'Delete this file from the deployed site and deactivate the keys in AWS IAM now.',
    validate: (text) => (!isHtml(text) && /aws_secret_access_key\s*=/i.test(text) ? 'Contains AWS keys. Values hidden.' : null),
  },
  jsonSecretProbe('/serviceAccountKey.json'),
  jsonSecretProbe('/service-account.json'),
  jsonSecretProbe('/firebase-adminsdk.json'),
  jsonSecretProbe('/credentials.json'),
  jsonSecretProbe('/secrets.json'),
  jsonSecretProbe('/config.json'),
  sqlProbe('/backup.sql'),
  sqlProbe('/dump.sql'),
  sqlProbe('/database.sql'),
  sqlProbe('/db.sql'),
  {
    path: '/.DS_Store',
    severity: 'low',
    title: 'A macOS .DS_Store file is public',
    why: 'It lists the file names in your folder, including ones you did not link anywhere.',
    fix: 'Delete .DS_Store from the site and add it to .gitignore.',
    validate: (text) => (text.slice(0, 16).includes('Bud1') ? 'Finder metadata file.' : null),
  },
];

/** Probes the site root for files that should never be served. */
export async function checkFiles(base, fetcher) {
  const origin = new URL(base).origin;
  const results = await Promise.all(
    PROBES.map(async (probe) => {
      const url = origin + probe.path;
      const response = await fetcher.get(url, { limit: 64_000 });
      if (response.status !== 200) return null;
      const evidence = probe.validate(response.text);
      if (!evidence) return null;
      return {
        id: `exposed-file:${probe.path}`,
        check: 'files',
        severity: probe.severity,
        title: probe.title,
        where: url,
        evidence,
        why: probe.why,
        fix: probe.fix,
      };
    }),
  );
  // /.git/HEAD and /.git/config are the same problem. Report it once.
  const seenTitles = new Set();
  return results.filter((finding) => finding && !seenTitles.has(finding.title) && seenTitles.add(finding.title));
}

/** The same idea for a build folder on disk: files that would be published with it. */
export function checkLocalFiles({ names, hasGitFolder }) {
  const findings = [];
  const add = (severity, title, where, why, fix) =>
    findings.push({ id: `stray-file:${where}`, check: 'files', severity, title, where, evidence: 'Present in the folder you are about to deploy.', why, fix });

  for (const name of names) {
    const file = name.split('/').at(-1);
    if (/^\.env(?!\.(?:example|sample|template)$)/.test(file)) {
      add('critical', `Environment file ${name} is inside the deploy folder`, name,
        'If this folder is published, the file and every key in it become public.',
        'Move the file out of the build output and keep it out with .gitignore and your host\'s ignore file.');
    } else if (/\.sql$/i.test(file)) {
      add('high', `Database file ${name} is inside the deploy folder`, name,
        'If this folder is published, anyone can download the dump.', 'Move database dumps out of the build output.');
    }
  }
  const maps = names.filter((name) => name.endsWith('.map'));
  if (maps.length) {
    add('low', 'Source maps are inside the deploy folder', maps[0],
      'Source maps let anyone read your original, unminified source code.',
      'Turn off production source maps in your build config, or upload them to your error tracker and delete them before deploying.');
    findings.at(-1).evidence = `${maps.length} .map files, for example ${maps[0]}.`;
  }
  if (hasGitFolder) {
    add('high', 'A .git folder is inside the deploy folder', '.git',
      'If this folder is published, anyone can download your full source code and history.',
      'Deploy only the build output, not the repository root.');
  }
  return findings;
}
