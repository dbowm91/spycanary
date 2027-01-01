# Private component discovery

The optional offline command examines one regular file from an immutable private
scratch directory and reports candidate embedded executable headers and opaque
regions. It does not depend on a vendor, case name, known payload digest, or
telemetry-library string. It neither decompresses, carves, executes nor uploads
the file.

```sh
cargo build --release --locked
target/release/spycanary components ./verified-binary > private-components.json
```

The separate report schema is version 1 and its profile is
`component-header-windows-v1`. It is not a canonical scan report or a review
packet. It contains the source file SHA-256 and byte count, fixed candidate
format labels, zero-based byte offsets, lengths, exact SHA-256 of each evidence
span, measured entropy and explicit limit flags. It contains no input filename
or raw extracted bytes. Offsets are relative to the input file; an offset of
zero is its outer header, not an embedded component.

## What is inspected

- ELF32/ELF64 headers with supported byte order, ordinary header counts,
  plausible types and in-bounds program/section header table ranges. Extended
  numbering is not recognized.
- PE32/PE32+ DOS plus PE/COFF header candidates with a bounded PE header
  offset, plausible section count and in-bounds optional and section headers.
- Thin Mach-O32/Mach-O64 header candidates with supported byte order and
  plausible in-bounds load-command table ranges.
- Exact WebAssembly version 1 header candidates.

These are structural header leads, not validated executables, object parsers,
carved payloads or proof of executable code. Their SHA-256 identifies only the
reported header span, which can be useful to compare evidence across versions;
identical spans do not prove identical components, nor do changed spans
establish malicious behavior. Embedded headers inside compressed or encrypted
data remain invisible. Fat Mach-O, archive and JavaScript structures are not
parsed by this profile.

Entropy is calculated for every complete 4096-byte window aligned to the start
of the file. Windows at least 7.5 bits/byte are retained as location-specific
opaque leads, not evidence of spyware. Compression, encryption, media and
legitimate packed data can all produce these results. The unmeasured final
partial window is reported explicitly. Region boundaries are not inferred.

## Limits and interpretation

The maximum input size is 512 MiB, or a lower positive limit with
`--max-file-bytes N`. The command rejects a directory, visible symlink, special
file or size mismatch. Like the ordinary scanner it is not a race-free
filesystem sandbox; supply a regular file in an immutable, physically addressed
private tree without concurrent writers or untrusted mutation.

At most 4096 matching header prefixes are examined and at most 64 validated
header leads and 64 opaque windows are retained. A probe-limit flag means
additional headers were not examined; evidence-limit flags mean additional
validated leads were omitted. A false flag says only that this particular
profile did not exceed its stated limit. Missing leads do not imply absence of
embedded code or privacy-invasive behavior.

For separately validated embedded gzip members (including recursively decoded
payloads and bounded source-flow inspection), see [embedded gzip discovery](embedded-gzip.md).
That tool remains separate from this structural header profile.

Keep the report private. This local diagnostic does not change the scheduled
public static scanner, its ruleset, canonical report, dashboard history,
review queue or publication flow. A later investigation can use the exact
source digest and bounded evidence spans to select safe, deterministic
deeper extraction/parsing and decompilation. Runtime behavior remains untested.

For a separate offline Debian/TAR/ASAR byte inventory, see [package inventory](package-inventory.md).
