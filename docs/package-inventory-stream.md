# Private streaming package inventory

Use this explicit profile when a locally retained, immutable artifact is
too large for the [small offline package inventory](package-inventory.md):

```sh
python3 pipeline/package_inventory_stream.py deb /private/application.deb
python3 pipeline/package_inventory_stream.py tar /private/archive.tar
python3 pipeline/package_inventory_stream.py asar /private/application.asar
```

The command does not accept URLs, unpack member paths onto the host, execute
the inspected artifact, contact a model, or change public records. It emits
a private JSON inventory only after all requested containers have validated.
The original small profile and public scanner retain their existing formats,
limits and behavior.

This profile accepts Debian ar 2.0 with one `data.tar` or `data.tar.xz`
member. Other data compression (including gzip and zstd) is refused.
Use the existing small profile for bounded gzip; this profile does not
silently fall back. A single XZ stream is accepted with a bounded stdlib
LZMA decoder; truncated, concatenated or trailing streams (including XZ
stream padding) are rejected. Control members are hashed but not decoded.
USTAR regular files and directories are supported, with checksum, exact
span, zero padding and zero terminator validation. GNU/PAX, symlinks,
hardlinks and special members are unsupported rather than silently skipped.

An XZ-decoded TAR is written to one private temporary file
(`TemporaryFile`, anonymous where supported, with close-on-exit cleanup), bounded independently of
compressed input. All TAR and nested ASAR member reads are bounded ranges of
the input or that one spool; no additional ASAR extraction or spool is
created. ASAR exact-span/exact-metadata aliases carry separate logical rows
sharing one physical hash and entropy calculation, and nested archives
are interpreted once per physical range. Other nonempty overlaps are
rejected. ASAR integrity metadata and unreferenced gaps are not separately
authenticated or interpreted (the container's hash covers its bytes).

| Bound | Explicit streaming profile |
| --- | ---: |
| Compressed/raw input | 256 MiB |
| Aggregate decompressed output | 512 MiB |
| Cumulative temporary spool bytes | 512 MiB |
| Cumulative read/write/metadata byte work | 2 GiB |
| XZ decoder memory limit | 128 MiB |
| Regular payload read/write chunk | 256 KiB |
| Entry operations | 8192 |
| ASAR header | 1 MiB |
| Nested container depth / ASAR directory depth | 4 / 32 |
| Name length | 1024 characters |
| Cooperative inspection deadline | 180 seconds |

The decoder memory limit is not a process-wide RSS limit. JSON parsing,
hash/entropy counters, Python runtime, buffers and report objects consume
additional bounded memory. The deadline is checked between operations,
not a preemptive kill. Spool byte count records cumulative bytes written,
not filesystem allocation or the caller's fixture storage. Ensure the
private temporary filesystem has sufficient space; failures refuse the
whole report rather than return partial success. File identity and metadata
are checked before open and after inspection, with no-follow/nonblocking
open flags where available. This is not race-free directory confinement or
a guarantee against coordinated in-place mutation. Use an immutable,
physically addressed private file.

Offsets refer to the immediate parent. Decoded TAR gets a new parent
without a fabricated physical offset. Hashes and entropy are byte evidence,
not malware verdicts or proof of execution, authenticity or absence of
capabilities. No package is accepted as an authentic vendor release through
this command alone; acquisition/integrity and coverage of unsupported
formats remain separate concerns.

The generated test suite exercises a greater-than-64-MiB XZ Debian file
with a large ASAR span, an exact alias, nested ASAR and small sibling,
checked digests and offsets, malformed/oversized/truncated cases and
cleanup. Its timing, byte work and optional Linux process peak RSS are
observations, not machine-independent performance thresholds.
