# Generic synthetic structural reachability

This experimental, test-only witness extends the fixed named-function graph
without knowing the fixture's helper names, binary digest, or expected delta.
The analyzer and capability mapping were frozen before separate fixture
authoring. The qualification oracle lives outside the analyzer and isolated
container; it is consulted after capture.

The supported input is a self-authored, dynamic, non-PIE, little-endian
x86-64 ELF executable with a declared `spycanary_text` section and a
symbolized `main` root. All covered application functions must have exact
sized, contiguous, nonoverlapping symbols in that section. The tool
validates section and symbol bounds and exact disassembly byte coverage;
direct relative call bytes and destination address must match the
disassembly and resolve to one exact internal function entry or a known
dynamic import at a conventional PLT entry. The capability mapping covers
a small declared set of file, console and socket APIs. It does not infer
API meaning from application-specific function names.

The frozen branchless model rejects unsupported instructions, indirect calls,
unknown external calls, recursive paths, incomplete bytes and ambiguous
symbols; any incomplete side withholds the entire comparative delta.
Unreachable functions in the covered section are still checked. Section
coverage is *not* whole-program coverage. CRT/startup, other sections,
stripped symbols, alternate PLT layouts, branches, dynamic dispatch,
runtime loading, dependencies' implementation details and data-flow are
outside this witness. It does not establish runtime execution, transferred
data, or absence of intrusive behavior, even when the delta is empty.
The fixture-only compiler profile disables compiler-generated IBT to select
the conventional PLT form; it does not prescribe production build flags.

Only independently authored benign fixture sources are compiled, using the
same pinned GNU tool image, with network disabled during compilation. The
resulting subjects have execute permission removed. The test container
independently verifies network-none, nonroot, read-only root, dropped
capabilities, no-new-privileges, no host binds, and bounded CPU, memory,
processes, file output and elapsed time. It never executes a subject.
Source, artifact, analyzer, helper, tool and output hashes bind the
normalized record; raw disassembly is not published. This qualification
does not analyze vendor packages, alter production scanning, contact a
model, or create public findings.

The held-out controls require detection of a newly reachable capability in
distinct, matched linked-capability artifacts, no delta for a matched
benign variation, and refusal rather than a clean result for unsupported
or ambiguous inputs. Those are narrow analyzer correctness checks, not a
claim of blind spyware discovery on real software.

## Qualification provenance

The analyzer SHA-256 was frozen as
`0154e2067b8e3a24b263b8725684216b389804141130b3ad4b5d86ff5b496445`
before a separate author produced the held-out fixtures. The frozen source
and expectation manifest is
`b7a9ececb512cbbd9dd1e83fde6ad222fd782cb5053113811993f2dff1e7ab00`;
the separately frozen raw API oracle is
`885f19e6f8f56eca99d2f4cddc1d1291e85d6b21a53476a95b9a7d4b55f3145f`.
The compiler-profile amendment was made before binary capture, without
altering source or expectations. The original recipe is retained as
provenance only, not run by CI.

The separate x86-64 build-host diagnostic's raw normalized output was
frozen before reading the oracle:
`2796f4cc24e50dd04864c1b58eb32ceb869f07bc2b8db33343d0b7ac22917851`.
Two complete pairs and four incomplete controls matched the oracle.
No tool-image identity is asserted for this diagnostic; the normal
CI verifier refuses it. New container-built artifact identities are
expected to differ by toolchain. The container verifier must independently
accept the complete pair outcomes and reject nine altered records.
