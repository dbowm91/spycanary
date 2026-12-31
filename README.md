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

## Static dashboard

Generate a local dashboard from a reviewed manifest using Python 3:

```sh
python3 dashboard/build.py dashboard/demo/manifest.json demo-site
```

See [dashboard and acquisition workflow](docs/dashboard.md) for the manifest format and limitations. The demo is synthetic; no dashboard is deployed.
