# SpyCanary dashboard and read-only audit pipeline

A provisional, standalone companion for the Rust static scanner. No vendor
packages are executed and no real vendor assertions are included. It does not
measure network traffic, runtime behavior, actual permission usage, or spyware.

## Try the synthetic demo

Python 3.10+ and a browser are sufficient; the dashboard has no dependencies,
external assets, analytics, or runtime service. From this directory:

```sh
python3 -m unittest discover -s tests -v
python3 dashboard/build.py dashboard/demo/manifest.json demo-site
python3 -m http.server 8000 --bind 127.0.0.1 --directory demo-site
```

Open http://127.0.0.1:8000. The synthetic timeline is intentionally fictional
and illustrates complete vs incomplete coverage, observation changes, and
static vs heuristic evidence. It must never be displayed as a real scan.

## Generate a dashboard from actual scanner reports

The input is the scanner's sanitized schema v1 JSON; reports must be immutable
and named in an operator-reviewed manifest. See the demo manifest shape; for
actual reports use `synthetic: false` in a **separate** manifest. Each entry
names its expected artifact/version, exact report SHA-256, scan timestamp in
UTC, source HTTPS URL (no credentials/query/fragment), external archive SHA-256
if available, and declared inspection scope. Dates are operator metadata,
not inferred from the package timestamp. Rule IDs and severity labels are
operator-allowlisted. If a rule has not been risk-rated, use `unrated`.
Unknown rules, changed hashes, unsupported schema or conflicting metadata
fail closed. The generator publishes only the public allowlisted metadata,
coverage counts, finding IDs/classes/counts, and provenance hashes.
Raw paths, details, file hashes, offsets, markers and reports are not copied.

The comparison is between successive scans of an artifact on the same scope,
scanner, ruleset and limits, with complete coverage; absence of a rule does not prove
absence of behavior, especially outside that scope. The public UI shows rule
presence differences, not exact file identities. A latest scan without any
observations is not a safety verdict. Runtime remains untested. To retain
history, keep explicitly reviewed manifest entries and report bytes together in
a private or otherwise controlled evidence store, then regenerate to a **new,
empty** output directory. Do not copy raw reports or demo data into public hosting.

## Rehearse the periodic pipeline

`pipeline/audit.yml.example` is inert; do not enable publication. The owner
must review each artifact for authorization/terms and provide an immutable,
public HTTPS package URL, exact SHA-256 (and optional registry_integrity SHA-512 in SRI form), artifact ID, version and scope in
`pipeline/packages.json` based on the empty example. Rule IDs must be
reviewed first. The script accepts only explicit allowlisted entries, rejects
redirects, validates compressed bytes before inspection, and never runs
downloaded artifacts. It supports `file-bytes-v1` (container bytes only) or
`zip-regular-members-v1` (bounded regular-file extraction into a private temporary
directory), or `tgz-regular-members-v1` (strict regular TAR members in gzip, bounded stream and payload, no extended-header or link support). Other packages/containers require independent qualification.
Any nested archive limitation remains part of scanner coverage. The example
builds the repository's own scanner with Cargo's locked dependency graph,
not a vendor executable. Adjust binary name if the project chooses another.
Run native scanner unit tests during normal CI independently.

Manual workflow first, then opt into the shown weekly schedule after verifying
the exact pinned workflow dependencies, package distribution URL, checksums,
scanner output and generated dashboard. The workflow produces only a
sanitized dashboard review artifact. It does not deploy, write repository
history or automatically discover new versions. A separate owner-reviewed history process can retain reports and regenerate a timeline. For an operator-local run, pass `--private-evidence-dir /path/to/new-private-directory` to preserve original reports and the manifest as owner-only files (0600) under a new 0700 directory. Keep this separate from public output, and never upload it to public-repository CI artifacts automatically. Source additions,
new releases and changed checksum require allowlist review; scans must not
quietly drift to latest.

The static output files can later be hosted by any static web server or
GitHub Pages following owner approval. Prefer HTTP response security headers
including Content-Security-Policy (the HTML contains a restrictive CSP meta tag),
Referrer-Policy: no-referrer, X-Content-Type-Options: nosniff,
and frame-ancestors 'none' in the response CSP. The page uses no third-party
JavaScript or analytics, no script network connections, and relative assets.

## Optional official npm discovery and immutable local history

The pinned allowlist workflow above is the explicit-input option. To track new
versions for reviewed platform-specific npm packages, use the separate
discovery command:

```sh
python3 pipeline/discover_npm.py pipeline/npm-variants.example.json history
```

This performs HTTPS metadata discovery only. The default operation does not
download binaries, create history, or write reports. It checks each reviewed
package name, OS and CPU, compares the latest tag record against its exact
immutable version record, requires an exact registry archive URL and a SHA-512
integrity value, and refuses redirects. The example currently includes only
the two verified Claude native npm variants. Other packaging schemes need a
reviewed resolver, not an assumption that their latest tag points to a native
variant.

To explicitly opt into private local auditing:

```sh
cargo build --release --locked
python3 pipeline/discover_npm.py pipeline/npm-variants.example.json history --audit target/release/spycanary
```

The archive is downloaded to a private temporary directory, checked against
registry SHA-512, and supplied with a locally calculated SHA-256. The strict
TGZ reader rejects unsafe members; the scanner must complete before history
is retained. The history directory contains a version-specific receipt,
canonical report and (when available) comparison against the last successful
audit. Nothing from the vendor archive is kept there. Existing matching
versions are no-ops; changes to previously recorded version metadata fail
closed. An error reports the last good scan metadata rather than replacing it.
The command emits a per-variant JSON status (including failures) for the
operator to review. Run one writer at a time against a private history
directory. Registry integrity is not a publisher signature or a guarantee
against registry compromise.

No scheduler is enabled by default, no public history is generated
automatically, and no upload or publication is performed. Review reports and
construct a dashboard manifest before publishing any derivative. A date in
the report manifest is the scan completion/observation date, not necessarily
release publication date.

When comparing a retrospectively acquired older release, include both
`released_at` (UTC seconds, verified from the official registry) and
`release_source_url` (public HTTPS provenance) on all manifest rows of that
artifact. The viewer orders such a group by recorded release date; otherwise
it orders by scan time and explicitly labels the most recent **scan**. This
avoids presenting an older artifact as a newer release just because it was
inspected later.

## Public release-monitoring pipeline

The public monitor is a separate projection from the private canonical report
history. The reviewed native package allowlist is `pipeline/public-variants.json`.
Each public observation in `docs/data/records/` contains the official source,
artifact/archive/report digests, registry SHA-512 integrity, version and
platform, scan and verified release timestamps, coverage counts, and fixed
normalized rule/category/evidence-class file counts. It contains no file names,
byte offsets, raw snippets, rule details, vendor binaries or private history.
The selected-main-binary observations are historical; the scheduled monitor
tracks full package regular-member archives. The Codex native variant is
resolved from the exact official wrapper's pinned npm optional-dependency
alias, not from an assumed native latest tag.

The read-only audit job validates source and native registry metadata,
downloads only new versions from the official registry, verifies SHA-512,
and statically scans in private temporary scratch. Publication candidates
contain only normalized public records and monitoring state. Existing records
are immutable: validate the candidate as an extension of the previous
snapshot before accepting any new version. Repeated unchanged versions never download artifacts or modify immutable
records. A status-only refresh records the UTC date of the most recent check
and the most recent successful check (which may be metadata-only), at most
once daily while unchanged. Repeated same-day checks are no-ops. A failure
transitions the monitor to stale (or untested if no prior result) without
dropping the last good audit. State transition time is distinct from check date.

To rehearse locally without altering the source tree:

```sh
cargo build --release --locked
python3 pipeline/public_audit.py audit docs/data /tmp/spycanary-records pipeline/public-variants.json target/release/spycanary
python3 pipeline/public_audit.py verify-extension docs/data /tmp/spycanary-records pipeline/public-variants.json
python3 pipeline/public_audit.py render /tmp/spycanary-records /tmp/spycanary-site
```

Open `/tmp/spycanary-site/index.html` to review. Output directories must be new.
The scheduled workflow runs daily at 07:17 UTC and supports owner manual
dispatch. Pull requests run only the read-only qualification job. The main
update job has only contents-write permission, independently validates the
immutable extension, regenerates the site, and stages only generated
`docs/data/` and static HTML/CSS/JS. A non-force push refuses a concurrent
branch update. The separate Pages job has only pages/id-token write permission
and receives the validated static artifact, never raw reports.

GitHub Pages must use the GitHub Actions source for this explicit deployment
job; default branch Pages builds are not triggered by commits made using
`GITHUB_TOKEN` ([official documentation](https://docs.github.com/en/pages/getting-started-with-github-pages/creating-a-github-pages-site)).
The owner can manually force a deployment after changing the source or after
a failed deploy; ordinary repeated same-day unchanged checks do not redeploy; the first check of a new UTC day refreshes the monitoring status and its dashboard. The
existing website remains available while switching publication methods.

The offline `spycanary review export` and `review validate` commands documented
in the README are a separate local workflow. They do not change immutable
public observations, call a model in CI, or publish a model verdict. Public
review annotations, if enabled later, require a separate human-reviewed
projection and must never include private evidence packets or rationales.

## Optional reviewed assessment presentation

The ordinary public static records remain unchanged. The local renderer
accepts an explicitly selected, operator-reviewed sidecar; without one
each release displays **Not assessed**. Static rule priority or generic
model confidence is never converted into likelihood.

```sh
python3 pipeline/public_audit.py render /path/to/normalized-data /path/to/new-preview \
  --reviews /path/to/reviewed-sidecar.json
```

The sidecar is a JSON object with `schema_version: 1`, `synthetic: false`,
and a bounded `reviews` array. Each entry contains the SHA-256 of the exact
normalized public record (`record_sha256`), UTC `reviewed_at`, explicit
`approved: true`, model identifier (`model`), qualitative `likelihood`
(`low`, `moderate`, `high`, or `very_high`), `trust_boundary` (a
`status` of `consistent`, `unclear`, or `appears_exceeded` and a
short `summary`), reviewed `rationale`, and an `evidence` array.
Each evidence item carries a `kind` (`static`, `decompilation`,
`syscall`, `packet`, `file_effect`, or `disclosure`), immutable
`receipt_sha256`, and short reviewed `summary`. High requires two
distinct signal classes, very high three; both require an observed
behavior class and apparent trust-boundary breach. Receipt digests must
be distinct. The operator must independently substantiate referenced
receipts and review the rationale before selecting the sidecar; the renderer
validates structure and record binding, not authorization or the truth
of the assessment. Do not include private paths, payloads, secrets or
unreviewed model output.

Fictional previews require both `synthetic: true` and `--synthetic-preview`.
The dashboard visibly labels fictional data. No checked-in model assessment
or automatic public sidecar source is enabled. The supplied file is not
copied into the renderer output; only selected, escaped reviewed summaries
and evidence references appear on the preview. Methodology and terms are
linked from the dashboard. The generated static methodology page is
checked in alongside the existing hashed assets.
