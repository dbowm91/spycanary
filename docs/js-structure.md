# Optional local JavaScript structural evidence

The package comparison can optionally route changed JavaScript leaves
(`.js`, `.mjs`, `.cjs`) into the maintained
[ast-grep](https://ast-grep.github.io/) tree-sitter-based analyzer. It uses
two small general AST patterns: an environment-property expression or a
literal-shaped file-read call in a body-like property beneath a syntactically
named fetch call. It reports exact byte ranges and fixed categories, not
raw source text. This is a structural lead, not resolved imports or data
flow. A nested property, shadowed binding or unused branch may match. A
distinct existing [Linux source-flow rehearsal](js-flow-fixture.md) remains
unchanged; this adapter does not replace that typed model.

Verify a standalone [ast-grep 0.51.4 release](https://github.com/ast-grep/ast-grep/releases/tag/0.51.4)
archive and extract its executable. The actual Mac ARM64 qualification used
published archive SHA-256
`84f40ecf1732d4c3adf62a1a5e4b4d02f825f05cf82acdfcd71a85e7100fea2c`
and extracted executable SHA-256
`273448fb8a2e3d1df8c41e91be5906ae3613b57fb4eaf010cd387c2c7935cf56`.
Different host binaries have different hashes; other hosts have not yet been
qualified through this adapter.

```sh
python3 pipeline/package_analysis.py deb before.deb after.deb \
  --ast-grep /path/to/verified/ast-grep --ast-grep-sha256 EXPECTED_SHA256 \
  > private-analysis.json
```

The tool uses a private explicit empty config and only its built-in
JavaScript grammar; custom native languages are ignored. The wrapper
verifies the tool digest and version, source digest, fixed rule digest and
returned byte ranges against exact copied bytes. Each input is limited to
64 KiB and each command to 10 seconds with bounded output and at most 64
matches. Observable parser ERROR nodes, limits, tool and report failures
withhold findings. A completed query with no matches means only that these
patterns did not match; other parser recovery, aliases, computed names,
modules, transformations, bundles and alternate APIs remain unqualified.
There is no claim of full syntax or program coverage, actual behavior,
data flow or transfer. No subject, imported module, network request,
third-party artifact or model is executed or acquired. These invocation
bounds are not a substitute for a separately qualified isolated environment
before inspecting untrusted content.
