# Initial dashboard snapshot

This static snapshot was generated using the SpyCanary 0.1.0 scanner and its
2026-12-31.1 ruleset, from seven reviewed observations of official public npm
release artifacts. It is a static byte inventory, not a runtime surveillance
assessment or a claim that any vendor shipped spyware.

- Claude Code Linux x64 2.1.357 and 2.1.358, exact full regular-member npm archives.
- Claude Code Linux x64 and macOS ARM64 2.1.358, selected main native binaries.
- Claude Code macOS ARM64 2.1.358, exact full regular-member npm archive.
- Codex Linux x64 0.180.0-linux-x64, selected main native binary and full regular-member npm archive.

All reports were complete for their declared scope, not for installed
dependencies or behavior. Official registry SHA-512 integrity was checked
before unpacking and SHA-256 was independently calculated. The snapshot
includes report and archive digests, exact public source URLs, release and
scan dates, static coverage and aggregate rule counts. The original reports
and per-file evidence were retained separately for review, not committed.

The dashboard has local CSS and JavaScript only and does not make network
requests. No service, analytics, deployment or automatic updater is enabled
by committing these static files. Serve this directory on a static web server
or open `index.html` locally. See [dashboard documentation](dashboard.md)
for the report manifest format, qualification boundaries and review steps.
