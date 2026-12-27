# Changelog

## 0.1.0 (2026-12-27)

First release.

- Checks: secret keys (30 formats, Supabase service role keys, and a cautious generic rule), Supabase tables and storage, Firebase Realtime Database and Firestore, exposed files, source maps, response headers.
- Scans a live site or a build folder on disk.
- Output as text, JSON, Markdown, SARIF 2.1.0, or a fix prompt for AI coding tools.
- `--save` writes extra report files. `--ignore` leaves out findings you have accepted.
- GitHub Action (`action.yml`) and an agent skill (`skills/unlatched`).
- Read-only by construction: one network function, GET and HEAD only.
- Treats the scanned site as hostile: names are defanged, control characters stripped, every pattern bounded.
- Safe in CI: reports cannot inject runner commands or Markdown, and report files are never written through a link.
- Tested on Node 20, 22, 24 and 26.
