# Bounded synthetic direct control-flow evidence (version 2)

This test-only qualification extends the frozen branchless structural
analyzer with a separate versioned direct control-flow graph. The prior
analyzer and its independent held-out witnesses remain unchanged.

Within the same declared symbolized application ELF section, every byte
must belong to one sized nonoverlapping function and one ordered
disassembled instruction. Direct relative call and jump displacements
must resolve exactly. A conditional jump must also match its encoded
condition-code nibble. Targets and fallthroughs must be instruction
boundaries within the current function; calls must resolve to known
function entries or defined supported external capability classes. The
bounded graph checks every instruction, including unreachable blocks.
Unresolved or indirect edges, malformed targets, ambiguous symbols,
cross-function jumps and unknown instructions refuse the comparison.

Unlike linear direct-call reachability, a direct unconditional jump
excludes its skipped fallthrough from the possible-reach graph. A
conditional jump conservatively includes both arms. Direct calls include
the target entry and possible post-call fallthrough; no assumption that
a call always returns is necessary. Cyclic graph traversal is finite and
does not imply the application terminates. Linked classes count supported
direct calls anywhere in the covered section; possible classes only count
calls at nodes that may be reached from the declared root.

The resulting evidence is deliberately conservative: it is not a proof
that a particular branch condition is satisfiable, any instruction
executed, any file read, any connection established, or any data
transferred. Empty deltas do not certify clean software. Only the declared
section and supported instruction vocabulary are covered; indirect
dispatch, dynamic loading, dependencies' bodies, data-flow, whole-program
coverage and stripped or other ABI layouts remain outside this witness.

The analyzer is frozen before separate fixture authoring. Only self-authored
benign fixture sources are built, and no subject binaries are executed.
The pinned compiler/tool image and strict container configuration preserve
network-none, read-only root, nonroot, dropped capabilities, no host
binds, bounded CPU/memory/processes/file output and elapsed time. The
oracle is excluded from the image and evaluated after the normalized
capture is hashed. No raw disassembly, vendor artifacts, model calls,
public finding or product scanner integration is part of this test.

## Frozen independent qualification provenance

The separate analyzer is SHA-256
`5fa87f171648c1d1c862b4a5469123ed11c247aa16fd351d100abb1d6d019238`.
Original sources and distinct raw/normalized independent expectations
were separately frozen before any analyzer capture:
`af0d854a5556806449784091616b480796fff317a19085797f914a87f06f4dab`,
`5da5540329bff8dc14aa7000d61cb0625fc149fb66bdab51d0a338094780b9c6`,
and `80645255e506fb5884fdee1f9713ebe0da524f418d1c4067df85b8c55e7e9db8`.
Independent cloud-built, non-executable fixtures produced a normalized
capture frozen as
`1284be160876ea6d5122ffa1a88e18d6c7e0a1813aafb8b703553bf088227a94`
before the expectations were consulted. All six pair results matched:
new possible file capabilities inside a conditional arm with unchanged
linked inventory, benign restructuring with no delta, an unconditional
jump around a linked-only file-open call, and three refusers. The original
malformed target fixture refused earlier because its conventional PLT
was absent; this is not evidence of the instruction-boundary check.

An explicitly labeled supplemental independently authored fixture
addresses that coverage gap. Its source and independent oracle were
frozen before analysis, with SHA-256
`ae5ab1ef5ab4faa8efe8271079f7525519178aabc7d6e2dd476e1b885d57b664` and
`d8f0ed0df20016e88e46df9ed75a27cd72ed6661dbed8285090e614a701e7faf`.
Its normalized actual capture was frozen as
`ffde1375b917d300a2995332a06c9a64951035942e0f85c0361019d784cad745`
before the oracle was read. The unchanged analyzer refused precisely at
the instruction boundary and withheld the delta. This follow-up is not
part of the original blind set. The source/expectation identities are
verified by CI separately; no diagnostic claims a container identity.
