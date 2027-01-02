# Local Mach-O import and branch evidence

The optional adapter runs a locally verified Apple LLVM 21.0.0
`llvm-objdump` executable, not the target. Pin the real tool path and SHA-256
(not an Xcode launcher or symlink):

```sh
python3 pipeline/macho_calls.py --llvm-objdump /path/to/llvm-objdump \
  --llvm-objdump-sha256 EXPECTED_SHA256 before.macho after.macho
```

It snapshots each bounded input (32 MiB, read-only), verifies the tool
digest/version, checks the thin ARM64 executable header and load-command
envelope, then requests the maintained tool's symbol table and `__TEXT,__text`
disassembly. The report retains only bounded undefined imported symbol names
and counts of tool-annotated direct branches to those stubs. Import presence
and annotated branches are distinct; zero means no branch matching this
output subset, not absence of a capability. Delta null count means that
symbol was not present in the corresponding reported import set. Raw code,
literal strings, paths, disassembly and tool stderr are not included.

Time is capped at 10 seconds per invocation and output at 8 MiB/64 KiB
(stdout/stderr), with 4,096 distinct imports and 16,384 annotated branches.
Malformed or unsupported headers, unsupported tool identity and extraction
failures return incomplete/unsupported evidence with null findings. Fat
binaries, x86-64, ARM64e, dylibs, packed/stripped cases with unavailable
symbol evidence, dynamic/indirect calls, and alternate executable sections
are not qualified. This is not decompilation, reachability, data-flow,
intent, or observed behavior evidence. A separately qualified Ghidra
headless analysis and bounded semantic extraction can extend it later;
this adapter does not implement a decompiler. The selected tool's native
parser must itself run in suitable isolation before analyzing untrusted
artifacts; snapshotting and output limits are not a sandbox.

The same optional tool can route new thin Mach-O magic in
[local package comparisons](package-analysis.md). Nothing is automatically
run, acquired or published by the recurring public audit.
