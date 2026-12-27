---
name: unlatched
description: Scan a live website or a build folder for leaked API keys, open Supabase or Firebase databases, exposed files and missing security headers, then fix what it finds. Use before deploying, after deploying, when the user asks "is my app secure", or after adding auth, a database or a third-party API key.
---

# unlatched

`unlatched` is a read-only scanner for the mistakes AI-built apps ship with. It sends GET and HEAD requests only, never prints secret values, and exits with code 1 when it finds a high or critical problem.

## When to run it

- Before a deploy: scan the build output folder.
- After a deploy: scan the live address.
- After adding a database, login, payments or any API key.
- When the user asks whether the app is safe to share.

Only scan sites the user owns or has permission to test. If the address is not clearly theirs, ask first.

## How to run it

```bash
npx github:rohnringo3-tech/unlatched ./dist --json            # build folder, before deploying
npx github:rohnringo3-tech/unlatched https://their-site.com --json   # live site
```

Use `--json` so you can read the findings as data. Add `--deep` for large sites. Add `--verify` to test whether a found Google API key works for Gemini.

## How to act on the result

Work through `findings` in order. They are sorted most severe first. Each has `title`, `where`, `evidence`, `why`, `fix` and sometimes a `snippet` to start from.

1. **Leaked secret key** (`check: "secrets"`): move the call to server code and read the key from a server environment variable. Remove public prefixes such as `NEXT_PUBLIC_` or `VITE_`. Then tell the user the key must be revoked and replaced in the provider dashboard. You cannot do that step, and fixing the code does not undo the leak.
2. **Open database** (`check: "supabase"` or `"firebase"`): write the Row Level Security policy or Firebase rule. Read the app's queries first so the policy does not break them. Show the SQL or rules to the user before applying.
3. **Exposed file** (`check: "files"`): remove the file from the deployed output and fix the build or host config that published it. Every key inside the file needs rotating.
4. **Source maps and headers**: turn off production source maps and add the missing headers in the host config.

Rules while fixing:

- Never print, log or commit a secret value. Refer to it by its environment variable name.
- Make the smallest change that fixes each finding.
- Do not mark a finding as fixed until a new scan no longer reports it.

## Finish

Run the scan again. Report what changed, what is still open, and the manual steps left for the user (key rotation, dashboard settings). A clean scan covers the checks unlatched has; say that, and do not call the app "secure".
