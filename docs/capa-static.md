# Local capa capability comparison

SpyCanary can optionally use [FLARE capa](https://github.com/mandiant/capa)
instead of building its own disassembler and binary capability rule set.
This local command uses capa's embedded rules and its Vivisect backend.
It accepts little-endian x86-64 Linux ELF executables and shared objects,
and native x86-64 Windows PE32+ executables and DLLs. Managed .NET, other
architectures and Mach-O are unsupported in this adapter, even where other
backends may have relevant support.

Install the official [capa v10.0.0 standalone release](https://github.com/mandiant/capa/releases/tag/v10.0.0)
for your analysis machine. Verify the published archive SHA-256 independently
before extracting it, then compute the executable's SHA-256. The expected
hash is a local trust input; a user-supplied hash alone is not proof of
publisher authenticity. The Mac ARM64 release archive SHA-256
`04a827aef9517da045403da6927721c6489263a4a7e3846cc7da05f745062b73`
and extracted executable SHA-256
`203ecddf9215b039f1d11150f6cb75c48a9967aab1e8d71f1b4dea95cb6db78e`
were verified for the local synthetic qualification. Other host builds
have different digests and have not yet been qualified here.

```sh
python3 pipeline/capa_scan.py --capa /path/to/verified/capa \
  --capa-sha256 EXPECTED_EXECUTABLE_SHA256 \
  /isolated/synthetic-before.elf /isolated/synthetic-after.elf > capa-diff.json
```

Omit the second artifact for a single scan. The wrapper copies exact tool
and file bytes to its private scratch tree, verifies tool version and digest
before running capa, and verifies the sample identity from capa's output.
It never launches a subject and does not download anything. It bounds each
sample to 32 MiB, analyzer binary to 128 MiB, each invocation to at most
120 seconds and captured analyzer stdout/stderr to 8 MiB/64 KiB, killing an
owned timed-out process group. Set `--timeout` lower if needed. Analysis
can take significant time and memory even for small binaries. These are
invocation limits, not an OS sandbox or a memory/disk quota; use a separately
qualified isolated analysis worker before accepting untrusted inputs. The
current qualification is limited to first-party benign compile-only fixtures.
The command uses no custom rules, existing Vivisect workspaces, plugins,
network fetches or credentials. Use a private, immutable input directory
and trusted tool installation.

The normalized output retains exact artifact and analyzer hashes, capa rule
names, namespaces and matched-location counts, not raw strings, file names,
paths or rule-match trees. Match counts are not execution counts. Delta
entries compare the same pinned tool and native format on two distinct artifacts; empty deltas
mean no change within this analysis, not that an artifact is clean. Bundled
libraries, unused code and expected application functionality can all match
capability rules. A tool limitation may retain partial positive observations
but suppresses the delta. Unsupported input, tool refusal, timeout and failed
analysis produce null evidence or delta and a nonzero exit status. Neither
completion nor a rule match establishes full program coverage, behavior,
data transfer or malicious intent. See the official
[output documentation](https://github.com/mandiant/capa/blob/v10.0.0/doc/usage.md)
and [v10.0.0 loader behavior](https://github.com/mandiant/capa/blob/v10.0.0/capa/main.py).

This is an opt-in **local** pipeline entry point. It does not change or
activate scheduled release audits, the public dashboard, or model-review
jobs. Review capability differences before deciding on additional
deterministic probing.
