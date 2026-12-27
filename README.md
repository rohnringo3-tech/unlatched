# unlatched

Find what your AI-built app left unlatched: leaked API keys, open databases and exposed files.

One command. Read-only. Zero dependencies.

```bash
npx unlatched https://your-app.com
```

```text
unlatched 0.1.0  read-only scan

Target   https://your-app.com
Scanned  2 pages, 4 scripts, 412.6 KB in 3.1s (35 requests)

CRITICAL  Supabase table "profiles" is readable by anyone
  Where    https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles
  Found    1,204 rows readable without signing in. Columns: id, email, phone, plan. Personal
           or secret data: email, phone.
  Why      The public key is in your page and no Row Level Security rule stops reads. Anyone
           can download every row.
  Fix      Turn on Row Level Security for this table and add a policy for who may read it.
           Then run unlatched again.

             alter table public."profiles" enable row level security;

             -- Example: signed-in users can read only their own rows.
             create policy "read own rows" on public."profiles"
               for select to authenticated
               using ((select auth.uid()) = user_id);

CRITICAL  OpenAI API key is in public code
  Where    https://your-app.com/assets/index-abc.js:4:36
  Found    sk-proj-...5qKE (56 chars)
  Why      Anyone can copy this key from your site and spend your credits with it.
  Fix      Treat this key as stolen: revoke it and create a new one in the provider
           dashboard. Then call the provider from server code only (an API route, server
           action or edge function) and read the key from a server environment variable.

Result   Grade F   2 critical, 0 high, 0 medium, 0 low
Next     Run again with --format prompt and paste the output into your AI coding tool.
```

## Why this exists

AI tools write a working app in an evening. They do not stop to ask who else can read your database.

The same few mistakes keep turning up in apps built with Lovable, Bolt, Cursor, Claude Code, v0 and Replit:

- A secret key pasted into browser code, where every visitor can copy it.
- A Supabase or Firebase database with no access rules, so the public key reads everything.
- A `.env` file or `.git` folder sitting on the live site.

Public write-ups describe real breaches caused by exactly these ([Cloud Security Alliance research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-codegen-vulnerability-debt-2026), [The Next Web on Lovable](https://thenextweb.com/news/lovable-vibe-coding-security-crisis-exposed)).

None of them needs a hacker. They need a browser and the Network tab. `unlatched` looks at your site the way that stranger would, and tells you what it sees before they do.

## Quick start

You need [Node.js](https://nodejs.org) 20 or newer. Nothing to install.

```bash
# Scan your live site
npx unlatched https://your-app.com

# Scan your build folder before you deploy
npx unlatched ./dist

# Get a prompt you can paste into Claude Code, Cursor, Lovable or Bolt to fix everything
npx unlatched https://your-app.com --format prompt
```

Want to see it catch something first? This repository includes a small, deliberately broken site with made-up keys:

```bash
node examples/leaky-app/server.js
npx unlatched localhost:4173
```

## What it checks

| Check | What it looks for |
| --- | --- |
| `secrets` | 30 kinds of secret key in your pages, scripts and source maps: OpenAI, Anthropic, Stripe, Supabase service role, AWS, GitHub, database passwords, private keys and more. Also random-looking values stored under names like `clientSecret`. |
| `supabase` | Tables that the public key in your page can read. It tells you the row count and column names, and flags personal data such as emails and phone numbers. Also: a visible database schema, listed storage buckets, sign-up without email confirmation. |
| `firebase` | A Realtime Database that answers without a login. Firestore collections named in your code that anyone can read. |
| `files` | `.env` files, the `.git` folder, SQL dumps, service account keys and other files that should never be served. |
| `sourcemaps` | Source maps on the live site. It also reads the original source inside them, where removed comments and constants often still hold keys. |
| `headers` | Missing security headers, plain HTTP, login cookies without `HttpOnly` or `Secure`, and CORS that allows every site with credentials. |

Keys that are public by design are not reported: Stripe publishable keys, the Supabase anon key, Firebase web config, PostHog and Mapbox public tokens.

## What it will not do

These are promises, and each one is covered by a test.

- **It only reads.** All network traffic goes through one function that refuses every method except GET and HEAD. It cannot write to, change or delete anything.
- **It never shows a secret.** Keys are printed as a short prefix and the last four characters, so you can recognise yours and nobody can reuse it from a screenshot.
- **It never shows your data.** For an open table it asks for one row, keeps the column names and throws the values away.
- **It stays small.** A normal scan sends at most 160 requests, six at a time, with a size and time limit on each.
- **It sends your public key only to your own backend.** The Supabase key found in your page is sent to that Supabase project and nowhere else.
- **It does not trust the site it scans.** Table, column and file names that a site sends back are stripped of escape codes and of anything that could read as an instruction, before they reach your terminal or your AI tool.

## Fix it with your AI tool

```bash
npx unlatched https://your-app.com --format prompt
```

This prints the findings as instructions for a coding agent: what is wrong, where, why, and how to fix it, most severe first. It includes rules the agent must follow, such as never printing a secret and showing you database policies before applying them.

One thing no tool can do for you: a leaked key stays leaked after the code is fixed. You have to revoke it in the provider's dashboard and create a new one. The prompt tells the agent to list those steps for you.

### As an agent skill

The `skills/unlatched` folder is a skill for Claude Code and other agents that read `SKILL.md` files. Copy it into your project's `.claude/skills/` folder and your agent will know when to run a scan and how to act on the result.

## Use it in CI

`unlatched` exits with code 1 when it finds a high or critical problem, so it can stop a bad deploy.

```yaml
# .github/workflows/security.yml
name: Security scan
on: [push]
jobs:
  unlatched:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci && npm run build
      - run: npx unlatched ./dist
```

## Options

```text
--format <text|json|markdown|prompt>   output format (default: text)
--json                                 same as --format json
--fail-on <critical|high|medium|low|none>
                                       exit with code 1 at this severity or worse (default: high)
--deep                                 read more pages and scripts (slower, more requests)
--verify                               test found Google API keys against the Gemini API
--only <checks>                        run only these checks, comma separated
--skip <checks>                        leave these checks out, comma separated
--max-requests <n>                     request budget (default: 160, or 500 with --deep)
--timeout <ms>                         per-request time limit (default: 12000)
--quiet                                no progress messages
--no-color                             plain text output
```

Exit codes: `0` clean, `1` problems found, `2` could not scan.

## Use it from code

```js
import { scan } from 'unlatched';

const result = await scan('https://your-app.com');
console.log(result.grade, result.findings);
```

## How it works

1. It loads your page, up to five linked pages, and the JavaScript files they use. It follows lazy-loaded chunks too, because that is where keys tend to hide.
2. It searches that code for secret keys. Rules are based on each provider's key format, which keeps false alarms low.
3. It reads the public backend settings from your code (Supabase project and public key, Firebase database) and sends the same kind of read request your own site sends. If the answer has data in it and no login was needed, that is a finding. Table names come from four places: your code, the API's own table listing when it is open, a short list of common names such as `users` and `orders`, and the names the API suggests when a guess is close.
4. It asks your site for a short list of files that should never be public. Many sites answer every unknown path with their home page, so it checks what comes back and ignores look-alikes.
5. It checks the response headers of your main page.

The whole tool is about 1,900 lines of plain JavaScript with no dependencies. You can read all of it in one sitting, which is the point of a security tool you run on your own site.

## Limits

A clean report means these checks found nothing. It does not mean the app is secure.

- It sees your app as a visitor who is not logged in. It does not test what one logged-in user can do to another user's data.
- It does not test writes. A table can block reads and still allow anyone to insert or delete. Check your policies for `insert`, `update` and `delete` too.
- It tests up to 60 Supabase table names per project. A table with an unusual name that your browser code never mentions can be missed.
- Firestore collections are found only when their names survive in your code or source maps.
- It does not scan server code, dependencies or your Git history. Use a repository scanner for those.

## Use it responsibly

Scan sites you own or have permission to test. If you come across a leak on someone else's site, do not download the data. Tell the owner privately. See [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, false alarms and missed keys are all useful. Please include the command you ran and the output, with secrets left redacted.

```bash
npm test
```

Tests use made-up keys that are generated at run time, so the repository never contains anything that looks like a real secret. New rules need a matching fake in `test/helpers.js`.

## License

MIT
