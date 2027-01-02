# SpyCanary

A vendor-neutral offline static audit CLI for coding harness distributions and desktop application artifacts. It inventories exact file bytes, records SHA-256 and bounded static capability indicators, and compares versioned reports. It never launches or imports a scanned artifact and does not contact the network.

## Build and scan

Rust 1.89 or newer. Build from the checked-in lockfile:

```sh
cargo build --release --locked
target/release/spycanary scan ./tests/fixtures --artifact-id demo --version 1.0 > demo.json
target/release/spycanary diff demo.json demo.json
cargo test --locked
```

For a public release binary, download from the vendor's official immutable release URL, independently verify the registry's published integrity, and use an isolated directory containing only the reviewed artifact(s). Never run an install script or the binary just to scan it. For example:

```sh
target/release/spycanary scan ./verified-binary   --artifact-id vendor-product-platform-main-binary   --version 1.2.3   --source-url https://example.com/releases/1.2.3/package.tgz   --archive-sha256 YOUR_VERIFIED_64_HEX_SHA256 > report.json
```

The archive SHA-256 is supplied by the operator, not verified by the scanner. Each inventoried file's SHA-256 is calculated from its actual bytes. Reports expose relative paths and operator-supplied metadata; review these before publishing and **never scan a home directory, credential store, workspace with proprietary content, or other private material for public reports**. Use an immutable private scratch tree, not a concurrently mutable or attacker-writable directory: this scanner rejects symlinks and special files visible during traversal but does not provide race-free filesystem confinement. Do not allow another process to modify the tree during scanning.

## Reading reports

Schema v1 contains scanner/ruleset versions, provenance, bounded scan coverage, sorted per-file inventory and findings. A deterministic report contains no scan timestamp (the separately reviewed dashboard manifest records the scan date and report digest). Evidence consists of fixed marker IDs and zero-based byte offset/length, not raw source snippets or decoded payloads. An indicator's capped evidence list is not an occurrence count.

- Static indicators: exact byte matches and known whole-file digests indicate that bytes exist. References to telemetry, debugger or hardware APIs can be ordinary code, documentation or bundled dependencies.
- Heuristics: co-occurrence and entropy indicators are review leads, not proof of execution, collection, transfer, targeting, or malicious intent.
- Runtime behavior is always untested. An absent marker does not establish the absence of a capability, and a positive marker is not a spyware verdict.

The case-specific Umber Finch literal and known payload digest are tracked separately from generic capabilities. See [rule provenance](docs/rules.md) for source and interpretation. Desktop-app evidence is not automatically evidence about a separately packaged CLI.

## Scan boundaries

Defaults: 512 MiB per file, 1 GiB total bytes, 20,000 entries (including directories), depth 32, at most eight evidence spans per rule. Lower limits: `--max-file-bytes`, `--max-total-bytes`, `--max-entries`, `--max-depth`. The scanner reads one file at a time; choose lower file limits for constrained systems. No archive is automatically expanded; recognized archive files are hashed and marked as unexpanded. Symlinks, special files, unsafe filenames, errors and limits explicitly make coverage incomplete. Coverage refers **only to the supplied file/directory**, not the entire vendor release or runtime. The initial scan of a native binary searches raw bytes; it does not disassemble, decompress embedded assets, deobfuscate, or resolve control flow.

Compare only equivalent artifact variants and ruleset/limits. `diff` emits path hash changes and added/removed rule IDs; incomplete coverage and changed identity/limits/ruleset are explicit caveats. Treat missing files in incomplete scans as unknown rather than removed from the distribution.

Licensed under Apache-2.0. See [LICENSE](LICENSE).

## Private component discovery

Use `spycanary components FILE` for a separate, offline inventory of structurally plausible executable headers and high-entropy windows, including candidates embedded inside a larger file. See [component discovery](docs/components.md) for evidence boundaries, limits and examples. It does not change the public audit or establish a spyware verdict.

## Optional local binary capability analysis

Use the [capa integration](docs/capa-static.md) to compare code-level
capability rules using FLARE's maintained analyzer rather than raw byte
markers. The optional local command accepts bounded x86-64 Linux ELF
and native Windows PE32+ artifacts, requires a verified standalone capa installation, and explicitly
distinguishes completed analysis from unsupported or incomplete results.
It does not execute the artifact or change the scheduled public audit.

## Optional package-to-analyzer routing

Use the [local package comparison](docs/package-analysis.md) to route new
leaf bytes from the existing bounded nested package inventory into the
Python source analyzer, optional capa adapter, [Mach-O Apple LLVM adapter](docs/macho-calls.md),
or optional ast-grep JavaScript structural analyzer. Physical aliases retain
their provenance without repeated analysis. Unrouted and unsupported
components remain visible as gaps in coverage.

## Optional local runtime evidence review

Review [qualified synthetic syscall observations](docs/syscall-evidence.md)
or summarize an [existing authorized Ethernet PCAP](docs/packet-evidence.md)
using local strace-log parsers and tcpdump. These commands do not start
subjects or capture live traffic. Keep each artifact and capture provenance
separate; a capability match or connection attempt alone is not evidence
of private data transfer.

## Static dashboard

Generate a local dashboard from a reviewed manifest using Python 3:

```sh
python3 dashboard/build.py dashboard/demo/manifest.json demo-site
```

See [dashboard and acquisition workflow](docs/dashboard.md) for the manifest format and limitations. The demo is synthetic. The [public dashboard](https://dbowm91.github.io/spycanary/) publishes normalized static audit records separately.

## Optional offline model-review boundary

The offline reviewer is separate from the public static report and never calls
a model or runs an inspected program. It currently supports verified
regular-member npm TGZ archives on Linux and macOS. Retain the original archive
from the verified acquisition and the private `report.json` and `receipt.json`
produced by the immutable npm history workflow. The receipt must describe a
complete full-package scan, not only one selected binary.

```sh
cargo build --release --locked
target/release/spycanary review export release.tgz report.json receipt.json > packet.json
# Supply only packet.json to your explicitly selected reviewer.
# Save the reviewer's JSON result in result.json; do not execute its text.
target/release/spycanary review validate packet.json result.json
```

Export verifies the canonical report digest, source URL and archive identity
against the supplied receipt, streams the original archive through bounded gzip
and regular-only TAR validation, recomputes every file's hash and static findings
against the report, and checks both archive SHA-256 and registry SHA-512
integrity. It does not extract files or read any member path from the host
filesystem. Explicit input files are opened through no-follow directory
descriptors; use physical paths, not symlinks or parent traversals. Matching
supplied integrity is not a publisher signature or an independent proof of a
registry's trustworthiness.

The packet contains only fixed rule/category/marker IDs, file hashes, formats,
sizes, entropy, bounded offsets/lengths, and provenance/coverage summary.
Identical files are deduplicated by content hash. Evidence is ordered
deterministically, prioritizing case markers, then capabilities, Unicode
markers and heuristics; at most 64 entries or 48 KiB of JSON are exported.
The omitted-evidence count does not represent all possible capabilities.
No raw member names, snippets, decoded payloads, credentials or commands
are included. Metadata can still reveal artifact characteristics: do not
send private/proprietary material to a remote service without authorization.

The reviewer result must use this shape (replace the digest and evidence ID
with exact values from the packet):

```json
{
  "schema_version": 1,
  "packet_sha256": "PACKET_HASH",
  "report_sha256": "REPORT_HASH",
  "runtime_behavior": "untested",
  "items": [
    {
      "evidence_ids": ["EVIDENCE_ID"],
      "classification": "needs_human_review",
      "confidence": "low",
      "rationale": "Static reference only; inspect the surrounding implementation manually."
    }
  ]
}
```

Accepted classifications are `benign_compatible`, `needs_human_review`,
`unresolved`, and `privacy_relevant_static`. Confidence (low/medium/high)
describes the reviewer's triage, not verified runtime behavior. The validator
rejects unknown fields, fabricated or duplicate evidence IDs, unsupported
labels, identity mismatch, and oversized or control-character-containing
rationales. It emits only a local structural-validation receipt with
classification counts and a human-review-required flag; it never echoes or
executes the model's rationale. Missing evidence is explicitly counted as
unreviewed. The receipt does not establish that an inference is true or
authorize any public assertion.

Keep the packet, result and archive private. Reviewers should have no shell,
filesystem access, repository write credentials or access to API keys. A
locally hosted harness that proxies remote inference still sends prompts
outside the machine. The optional boundary does not configure that harness,
publish annotations or change the scheduled public audit.

## Local review-worker protocol (fixture rehearsal)

A separate local queue protocol can associate a review request with an
immutable public full-package observation. The checked-in policy example
is **disabled**. The static review-jobs manifest is empty by default; no
background daemon, model, API key, repo token or review publication is enabled.

```sh
python3 pipeline/review_queue.py docs/data pipeline/review-policy.example.json
```

For a private local rehearsal, copy the policy example, explicitly enable it
and choose the approved artifact IDs/profile and **individual records**
(artifact ID, exact version, SHA-256 of normalized record JSON). Generate a queue, inspect it,
and use `--only-job JOB_ID` to select one exact existing observation. The
fixture worker accepts exactly one job and its matching verified local archive:

```sh
python3 pipeline/review_queue.py docs/data private-policy.json --only-job JOB_ID > private-queue.json
python3 pipeline/review_worker.py private-queue.json docs/data pipeline/review-worker.example.json private-state release.tgz target/release/spycanary
```

Run with physical paths and a new private state directory on Linux or macOS.
The local worker checks the normalized record and queue identity, verifies
the supplied archive, reproduces the exact canonical report SHA-256,
exports a metadata-only evidence packet, runs a fixed **synthetic** stdin/stdout
reviewer, and invokes the offline validator. It retains the packet, synthetic
result, validation and explicit fixture receipt for human review. No actual
model is invoked and there is no publication operation. Do not publish these
fixture results.

The local SQLite ledger is durable, allows one lease, and deduplicates the
same job on reruns. Failed acquisitions or validation are bounded to two
attempts with backoff; an expired lease recovers, including a retained result
after a crash without rerunning the reviewer. The queue polling transport
helper has a pinned repository-derived HTTPS origin, ETag and bounded
backoff, but the fixture worker does not launch or schedule polling. Its network
path is tested with a fake transport, not an active public endpoint.

The fake subprocess uses explicit arguments, no shell, a scrubbed environment,
bounded stdin/stdout, timeout and a private empty working directory. This is
**not** a sandbox for arbitrary model harnesses. Actual mcode or another
configured harness must have an appropriate OS sandbox/tool restrictions and
an explicitly authorized local profile before replacing the fixture adapter.
A separate credential-isolated, human-approved publication step would be
required for any public advisory annotation.

## Local review snapshot daemon (poll-only)

The owner-operated poller tracks the immutable jobs served by the public
review API. It uses the fixed GitHub repository main ref, then reads the queue,
policy and selected normalized records at that **same commit**. It checks the
ref again before accepting the snapshot, verifies canonical record hashes and
job IDs, and reconciles local flags atomically. The public Pages API is a view;
the pinned repository snapshot is the daemon's source of truth.

On Linux or macOS, start with the checked-in allowlist example and a new
private directory:

```sh
python3 pipeline/review_daemon.py pipeline/review-worker.example.json private-snapshot-state --once
# Remove --once to run in the foreground and poll periodically.
```

This process only performs read-only GitHub HTTPS requests. It has no API key,
does not download vendor archives, launch a model or execute any queue content,
and cannot publish any findings. Its state database is separate from the
fixture-worker database. It locks the local state against concurrent daemon
instances, remembers immutable job IDs across restarts, and revokes absent
flags only after a complete valid snapshot. Failed or expired snapshots are
explicitly stale; a last-known flag is not permission to start work. The
summary exposes counts, commit and status only, not private evidence. Polling
is bounded and failures back off; a fresh empty queue is normal.

See [local review operation and reviewer contract](docs/review-daemon.md)
and the [metadata review skill](skills/metadata-review/SKILL.md).
A configured harness runner, model/prompt-specific execution receipts,
lease fencing and human-approved publication are deliberately separate
future steps. Do not connect a model to the poll-only database by treating
its last-known flags as executable commands.
