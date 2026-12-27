# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Setup

There is nothing to install. You need Node 20 or newer.

```bash
npm test
node examples/leaky-app/server.js     # a broken demo site on port 4173
node bin/unlatched.js localhost:4173  # scan it
```

## Rules of the project

These are what make the tool safe to run, so changes that break them will not be merged.

1. **Read-only.** All network traffic goes through `src/fetcher.js`, which sends GET and HEAD only. Do not call `fetch` anywhere else.
2. **No secret or data values in output.** Secrets go through `redact`. For databases, keep names only.
3. **The scanned site is hostile.** Any name that comes from a site goes through `safeName` or `listNames` before it reaches a finding. Every regular expression that runs on site content has bounded repeats.
4. **No dependencies.** The whole tool stays readable in one sitting.
5. **No real-looking keys in the repository.** Tests build fake keys at run time (`test/helpers.js`). A test scans the repository itself and fails if anything looks like a secret.

## Adding a secret rule

1. Add the rule to `RULES` in `src/secrets.js`. Prefer the provider's documented key prefix. Avoid patterns that match ordinary code.
2. Add a fake for it in `test/helpers.js`, built from pieces so the file does not contain the full prefix and body together.
3. Run `npm test`. One test checks that every rule has a fake and that each fake gives exactly one hit.

## Reporting a false alarm or a missed key

Open an issue with the command you ran and the output. Keep secrets redacted, the way the tool prints them. For a missed key, the key's format (prefix and length) is enough. Never paste a real key.

## Security problems in unlatched itself

See [SECURITY.md](SECURITY.md).
