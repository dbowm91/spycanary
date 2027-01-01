# Bounded JavaScript source-flow fixture

This separate, non-shipping Rust crate rehearses a narrow deterministic static
data-flow model on self-authored fixtures only. It never evaluates JavaScript,
loads a module named by the input, reads a referenced file, makes a network
connection, invokes a model, analyzes vendor artifacts, or changes the static
scanner/report/dashboard schema. The public scanner's manifest and lock are
unchanged. The witness is Linux-only; no Mac/Windows resource-containment
qualification or arbitrary-artifact scanning is claimed.

## Parser choice and limits

Official registry and source review (2027-01-01):

- [tree-sitter 0.27.3](https://crates.io/crates/tree-sitter/0.27.3) requires
  Rust 1.90, above the repository's 1.89 floor. The newest non-yanked release
  declaring compatibility at that floor was
  [0.26.13](https://crates.io/crates/tree-sitter/0.26.13) (Rust 1.77,
  MIT, registry SHA256
  `17ebdd3a5a7e28a1890b876fdbd0c3c0fe0a6336cffaa104f11b9f720c9daa29`).
  [tree-sitter-javascript 0.25.0](https://crates.io/crates/tree-sitter-javascript/0.25.0)
  is the current grammar (MIT, registry SHA256
  `68204f2abc0627a90bdf06e605f5c470aa26fdcb2081ea553a04bdad756693f5`).
  Both exact official archives were fetched and their digests matched.
  Grammar binding and parser library use upstream C/FFI; the fixture owns
  no unsafe Rust. The optional Wasm runtime is not selected.
- The progress callback in
  [the pinned parser API](https://docs.rs/tree-sitter/0.26.13/tree_sitter/struct.ParseOptions.html)
  is cooperative, not a hard deadline. Its allocator hook is unsafe
  process-global and does not provide a safe bounded-failure contract.
  Do not modify allocator hooks or parse untrusted artifacts in the main
  scanner process. The separate process supervisor supplies hard OS bounds.
- [Oxc parser 0.165.1](https://crates.io/crates/oxc_parser/0.165.1) declares
  Rust 1.99; the last declared compatible 0.102.0 has a larger AST/allocator
  and related dependency family. [Boa parser 0.22.0](https://crates.io/crates/boa_parser/0.22.0)
  requires 1.91; compatible 0.21.1 uses AST/interner/ICU dependencies.
  [SWC parser 48.1.2](https://crates.io/crates/swc_ecma_parser/48.1.2) has
  no declared MSRV and several AST/visitor dependencies. They are not
  selected. A grammar parser is preferable to regex matching or
  hand-written JavaScript lexing; the typed model below intentionally
  rejects unsupported syntax rather than treating it as safe.

The fixed crate uses its own Rust-version-aware resolver and lock. Ordinary
Cargo resolution with resolver 2 selected tree-sitter-language 0.1.9,
which requires Rust 1.90. Resolver 3 selected 0.1.7 (declared Rust 1.77);
an exact Rust 1.89 parser-only compile/run and locked check passed in the
separate resolver rehearsal. This is not a reason to pull those dependencies
into the current scanner.

The Linux supervisor applies 128 MiB address-space, two CPU-second, 16 KiB
output-file, zero core and 16 descriptor limits before exec, and a four-second
parent wall deadline. The worker refuses analysis unless required hard/soft
limits are present. It reads at most 65,537 bytes and rejects input over
64 KiB, caps the AST at 8,192 nodes/depth 64, has a cooperative parser
progress cutoff (100 ms or 4,096 callback invocations), and caps 256
bindings, 8,192 expression steps and 16 leads. Exceeding a bound means
no partial finding. The supervisor must prove memory refusal via an actual
oversized mapping, CPU termination, wall-time cleanup and output-file
limit before running the fixed fixture tests. This Linux process proof is
not the separate disposable VM gate needed before processing untrusted
third-party artifacts. No CPU/memory/network/security claim is made from a
parser API alone.

## Narrow AST model

Only top-level straight-line exact imports, immutable single-name const
declarations/aliases, and a two-argument recognized fetch call with
explicit POST/PUT/PATCH method and a body are modeled. Recognized module
specifiers are `node:process`, `node:fs` and `undici` (named or namespace
imports); API members are based on their documented source/result/body
behavior ([Node environment](https://nodejs.org/api/process.html#processenv),
[Node file read](https://nodejs.org/api/fs.html#fsreadfilesyncpath-options),
[Undici fetch](https://github.com/nodejs/undici/blob/main/docs/docs/api/Fetch.md)),
not a case-specific marker, variable name, package hash or destination string. Environment property values and exact static-string
`readFileSync` calls are source categories. An ordinary file-read result
does not establish that the file is private. A simple value alias can
carry the source to a fetch body; reading a source and making an unrelated
call yields no lead. The static module label does not establish what
would actually be imported or executed. No source path, environment key,
variable name, URL or payload text is output, only fixed categorical
status and exact source/sink byte spans within the input.

The model refuses unknown modules, arbitrary calls, implicit globals,
require/dynamic imports, let/reassignment, functions, nested scopes,
control flow, string escapes, interpolation, transforms, object spread,
computed/dynamic keys and unsupported syntax. A syntax/runtime model miss
is not evidence of privacy. Larger/minified bundles, scope-sensitive flow,
cross-module resolution, promises/callbacks, computed aliases, transforms,
native code and browser APIs need separate bounded qualification. A
candidate flow is an offline review lead, never proof of a sent byte,
spyware or intent. Unsupported, malformed or bounded-out input yields no
partial lead.

Run only the fixed witness in Linux:

```sh
cargo build --release --locked --manifest-path tests/js-flow/Cargo.toml --target-dir tests/js-flow/target
python3 tests/js-flow/qualify.py
```

The witness uses independently generated deterministic identifiers and
positive/negative synthetic fixtures, not a vendor binary or known
marker. No public findings, release or dashboard integration.
