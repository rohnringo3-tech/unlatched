# unlatched

[![CI](https://github.com/rohnringo3-tech/unlatched/actions/workflows/ci.yml/badge.svg)](https://github.com/rohnringo3-tech/unlatched/actions/workflows/ci.yml)

Find what your AI-built app left unlatched: leaked API keys, open databases and exposed files.

One command. Read-only. Zero dependencies.

```bash
npx github:rohnringo3-tech/unlatched https://your-app.com
```

This runs the tool straight from this repository. It is not on npm yet, so do not run `npx unlatched`: until this project publishes there, that name could belong to anyone.

![Terminal output of unlatched finding an open Supabase table and a leaked OpenAI key](docs/demo.svg)

The picture is real output, from a scan of a small simulated site with made-up keys (`node scripts/render-demo.js`).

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
npx github:rohnringo3-tech/unlatched https://your-app.com

# Scan your build folder before you deploy
npx github:rohnringo3-tech/unlatched ./dist

# Get a prompt you can paste into Claude Code, Cursor, Lovable or Bolt to fix everything
npx github:rohnringo3-tech/unlatched https://your-app.com --format prompt
```

Want to see it catch something first? This repository includes a small, deliberately broken site with made-up keys:

```bash
node examples/leaky-app/server.js
npx github:rohnringo3-tech/unlatched localhost:4173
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
npx github:rohnringo3-tech/unlatched https://your-app.com --format prompt
```

This prints the findings as instructions for a coding agent: what is wrong, where, why, and how to fix it, most severe first. It includes rules the agent must follow, such as never printing a secret and showing you database policies before applying them.

One thing no tool can do for you: a leaked key stays leaked after the code is fixed. You have to revoke it in the provider's dashboard and create a new one. The prompt tells the agent to list those steps for you.

### As an agent skill

The `skills/unlatched` folder is a skill for Claude Code and other agents that read `SKILL.md` files. Copy it into your project's `.claude/skills/` folder and your agent will know when to run a scan and how to act on the result.

## Use it in CI

`unlatched` exits with code 1 when it finds a high or critical problem, so it can stop a bad deploy. It can also write a SARIF file, which GitHub shows under Security, Code scanning.

```yaml
# .github/workflows/security.yml
name: Security scan
on: [push]
permissions:
  contents: read
  security-events: write
jobs:
  unlatched:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 22
      - run: npm ci && npm run build
      - run: npx github:rohnringo3-tech/unlatched ./dist --save sarif=unlatched.sarif --save markdown=$GITHUB_STEP_SUMMARY
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: unlatched.sarif
```

This repository is also a GitHub Action that runs the same scan and writes the job summary for you:

```yaml
      - uses: rohnringo3-tech/unlatched@v0.1.0
        with:
          target: ./dist
```

### Accepting a finding

Every finding has an Id. If you have looked at one and decided it is fine, for example a table that is meant to be public, leave it out by Id:

```bash
npx github:rohnringo3-tech/unlatched https://your-app.com --ignore supabase-table-public,missing-security-headers
```

Ignored findings are counted in a note at the end of the report, so they cannot disappear quietly. A trailing `*` matches a prefix, as in `exposed-file:*`.

## Options

```text
--format <text|json|markdown|prompt|sarif>
                                       output format (default: text)
--json                                 same as --format json
--save <format>=<file>                 also write the report to a file; can be repeated
--fail-on <critical|high|medium|low|none>
                                       exit with code 1 at this severity or worse (default: high)
--deep                                 read more pages and scripts (slower, more requests)
--verify                               test found Google API keys against the Gemini API
--only <checks>                        run only these checks, comma separated
--skip <checks>                        leave these checks out, comma separated
--ignore <ids>                         leave out findings you have accepted, by Id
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

The whole tool is about 2,000 lines of plain JavaScript with no dependencies. You can read all of it in one sitting, which is the point of a security tool you run on your own site.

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

Tests use made-up keys that are generated at run time, so the repository never contains anything that looks like a real secret. New rules need a matching fake in `test/helpers.js`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT
