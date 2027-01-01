# Fixed synthetic structural evidence

The separate `structural-capture.yml` Linux witness uses an immutable
Docker Official Image Python 3.14 Bookworm Linux amd64 manifest, pinned to
`sha256:60085124ee6bb2aa2597139f73c6c0715bba533b0ac3868420010ea099cae30a`.
The earlier slim behavioral-capture image did not supply the compiler tools. Its installed GNU compiler and
readelf must be present; absence is a failure, not an instruction to install
an unpinned analyzer. The image is built with networking disabled using only
the two fixed self-authored C fixtures and the analyzer wrapper. Neither
compiled subject is executed.

The matched subjects both import file-open/read operations and contain the
same networking words in string data. The baseline has no networking
function imports; the candidate adds socket creation and connection imports.
The actual GNU readelf dynamic symbol table must independently establish both
controls. Named undefined function imports are categorized; this is not a
string-signature scan or a proof of invocation. The table must have a valid
header, exact ordinal coverage and bounded row count, supported import names,
and no analyzer diagnostics. Truncated ELF, unterminated output, unexpected
extra rows and excessive counts produce explicit incomplete/refusal with no
class counts.

The analyzer runs nonroot in a read-only, network-none container with no
host mounts, dropped capabilities and bounded memory, processes, CPU, temp
storage and wall time. Only fixed subject paths are inspected. Tool output
is capped at 1 MiB (including an inherited file-size limit), subprocess
time at five seconds, binary digest input at 16 MiB and symbols at 4096.
Source, binary, analyzer output, analyzer/ compiler executable and wrapper
digests bind the evidence to the declared immutable image; supported tool
versions are recorded. Raw symbol dumps and fixture file contents are not
printed.

Coverage is **dynamic undefined function imports only**. Static linking,
packed code, resolved function pointers, inline syscalls, dead code, other
binary formats and language-specific runtime loading are not qualified.
An import demonstrates a structural capability clue, not execution,
telemetry, data transfer, privacy invasion or a malicious verdict. No
third-party binary, public result, runtime scanner dependency or real
model is involved. The synthetic witness is not a general artifact parser
or executable runner.

The isolated witness now emits one versioned, bounded paired record. Its
collector identity binds the immutable image, compiler, analyzer and fixture
digests separately to each observation. The host passes the record to
`python3 pipeline/structural_compare.py` on standard input; this validates
closed fields, digest shapes, symbol counts, and distinct artifacts without
loading any executable. Incomplete, unsupported, truncated or uncollected
observations carry null evidence; mismatched collector identities withhold
the class delta even when both observations are complete. Invalid records
are rejected with a fixed diagnostic. An empty delta means only that the
measured categories did not change under the declared analysis scope.
The comparison is synthetic and declared provenance is not independently
authenticated by the comparison command. The isolated CI witness checks the
actual comparison output; tool versions and negative controls remain
separate diagnostic output. No public audit or review queue consumes it.
