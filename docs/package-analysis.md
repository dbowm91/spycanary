# Local package-to-analyzer routing

Compare two authorized, immutable local packages using the existing
[streaming inventory](package-inventory-stream.md):

```sh
python3 pipeline/package_analysis.py deb before.deb after.deb > private-analysis.json
```

Supported container profiles are Debian with raw or XZ TAR payload,
regular USTAR, and ASAR with the existing bounded nested and alias handling.
The command inventories both inputs using the same parser. It selects new
leaf content digests, not enclosing archive digests or already present bytes.
Physical aliases and distinct occurrences retain their original inventory
row IDs, offsets, names and parent links; identical new bytes are analyzed
once. A moved or renamed unchanged digest is not a new capability. The
two inventories retain the root package digests and declared container
coverage; the report is private because member names may reveal information.

A bounded new leaf beginning with ELF or Windows MZ magic is eligible for the existing
[capa adapter](capa-static.md). Supply the locally verified standalone
tool and its expected executable SHA-256. The adapter checks the native
header and only analyzes supported x86-64 ELF or PE32+ inputs:

```sh
python3 pipeline/package_analysis.py deb before.deb after.deb \
  --capa /path/to/verified/capa --capa-sha256 EXPECTED_SHA256 > private-analysis.json
```

New thin little-endian 64-bit Mach-O leaves are routed by magic, including
extensionless aliases, to the optional [Apple LLVM adapter](macho-calls.md).
Supply `--llvm-objdump` and `--llvm-objdump-sha256`; only thin native ARM64
executables are qualified. Import and annotated direct branch observations
are not actual execution or data-flow proof.

A new leaf with a Python-source name is sent to the existing
[limited source-flow analyzer](source-flow.md). An exact ASAR alias with a
Python-source name can select the same physical bytes even if the first name
has no extension. The source-flow result covers only its supported AST subset.
JavaScript leaves named .js, .mjs or .cjs can optionally use the local
[ast-grep structural analyzer](js-structure.md). Other formats (including
unsupported native binaries, opaque encoded data and unpacked external ASAR
members) need separate analyzers or inventory support. The current streaming profile does not cover all distribution
formats or arbitrary embedded spans.

Exact new component bytes are copied into owner-only, read-only,
non-executable scratch while the existing parser still owns its decoded
spool. The routing budget is four distinct staged digests and 32 MiB of
staged content total, in addition to inventory and per-analyzer limits.
Analysis begins only after inventory validation and input fingerprint checks.
Digests are verified again at the analyzer handoff. Scratch is removed
after completion or failure. Unrouted leaves, unavailable analyzers,
unsupported inputs and budget exhaustion are explicit statuses; they are
not negative findings. Inventory failure refuses the comparison. A complete
structural inventory is not complete application analysis. The command is
a private opt-in local entry point; no target runs, no acquisition or model
review occurs, and nothing is automatically sent to the public dashboard.
Do not use unknown applications outside a separately qualified isolated
analysis environment.
