# Local discovery comparison

The offline comparison command combines already collected, analyst-owned synthetic evidence. It neither executes an artifact nor opens a capture interface.

```sh
python3 pipeline/discovery_compare.py --contract comparison-contract.json < evidence-receipts.json
```

The contract has schema version 1, a source kind of `analyst_declared` or
`reconstructed_sanitized_metadata`, baseline and candidate artifact SHA-256
values, a shared scenario SHA-256, and expected canonical JSON receipt digests
for both roles in each `static`, `syscall`, and `packet` channel. Use null for a
receipt not yet collected. The contract is an analyst-owned input, not a
signature or an attestation. Do not generate its pins from untrusted receipts
and then treat them as independently verified provenance.

The envelope is `{"schema_version":1,"receipts":{...}}`. Each channel maps
`baseline` and `candidate` to receipts containing the artifact digest, scenario
digest, and `report`. Canonical hashes use the existing JSON canonicalization
in `behavior_compare.py`. The static report comprises source digest, collector
digest (null if not retained), scope `direct_symbolized_calls_in_declared_function`,
and a direct named-call-site count. The syscall report uses the existing
`syscall_evidence.py` normalized read-connect output without alteration. The
packet report wraps the existing `packet_evidence.py` output with the
collector's captured, received, and dropped counts and a declaration of one
independent zero-payload UDP control packet per role. This initial scope is
the closed local synthetic marker/connection comparison, not general packet
or platform support.

A missing receipt produces an incomplete channel with null delta. Invalid
or differently pinned input is refused. Matching scoped changes indicate
an analyst review lead, not malicious intent, demonstrated data flow, complete
capture, process attribution, or a clean or malicious verdict. Reconstructed
metadata is labeled as such and must never be represented as independently
retained original receipts. No raw packet bytes, syscall text, paths, or
symbols appear in the comparison output.

## From a retained static report

Use the same command in receipt mode to convert existing normalized local reports
without invoking an analyzer or acquiring/executing anything:

```sh
python3 pipeline/discovery_compare.py --static-report-sha256 EXPECTED_REPORT_SHA256 \
  --scenario-sha256 DECLARED_SCENARIO_SHA256 < analyzer-report.json
```

Input is bounded to 4 MiB and must match the separately recorded byte digest.
Supported outputs are the paired capa/Vivisect ELF or PE and Apple LLVM Mach-O
reports, individual JavaScript structural reports (`--role baseline` or
`--role candidate`), and changed-leaf package reports. The compact result is the
same `receipts.static` envelope used above, not a trusted contract generator.
An analyst still owns the artifact/scenario identities and canonical receipt
pins. The source-report and collector digests and profile travel with each
receipt; they are declarations, not independent attestation.

Direct same-profile, same-collector reports permit a scoped count delta: summed
capa rule-match locations (not unique instructions), recognized generic read,
write and communication namespaces, Mach-O import/annotated branch counts, or
existing JavaScript syntax-class counts. Historical capa reports lacking native
format retain observations but cannot establish a format-comparable delta.
Package reports contribute candidate-only counts for analyzed new component
digests and their additional references; unsupported/unrouted changed leaves
are counted as unknown, and analyzers not run contribute no artificial zeros.
No baseline capability count is inferred from an inventory. Package attribution
also binds the actual inventory baseline digest. The comparison preserves such
observations with a null delta and withholds a combined lead. Direct call-site
joint leads remain narrow; other static profiles are review observations, not
new behavioral/causal verdicts. No raw paths, rule names, symbols, source text,
or literals are emitted in compact receipts.

## From retained dynamic summaries

```sh
python3 pipeline/discovery_compare.py --dynamic-report-sha256 EXPECTED_REPORT_SHA256 \
  --scenario-sha256 DECLARED_SCENARIO_SHA256 < behavior-comparison.json
```

Use the byte digest of an already retained normalized summary (maximum 64 KiB).
The paired `behavior_compare.py` output yields both syscall-channel roles;
individual `syscall_evidence.py` read-connect summaries require `--role`.
Outcome-specific connection and read counts and policy deviations stay
separate. A complete declared behavioral scope permits count deltas; missing,
lossy, or unverified capture yields observations only. Historical reports
that retain only a delta rather than per-role counts cannot supply these
receipts; do not invent the missing counts.

An individual `packet_evidence.py` summary also requires `--role` and
`--artifact-sha256`. That artifact is a declaration of the comparison role,
not packet/process attribution. It retains categorical packet counts and IPv4
TCP flag observations, collector identity, decoder coverage and unknown capture
loss. Without independent acquisition scope and loss evidence it supplies
only observations, never a comparative delta or a combined lead. In
particular a SYN/ACK or traffic on a service port does not establish a
successful socket connection, DNS resolution or data transfer. Source and
underlying evidence digests remain declared, not signed attestation. No
capture, syscall tracing or target execution is invoked by these commands.

## Private dashboard and disabled review-queue preview

For a synthetic or first-party benign local comparison, render the existing
release dashboard with an investigation card and verify the review selection
without invoking a worker:

```sh
python3 pipeline/discovery_preview.py --synthetic-preview \
  --data /private/fixture-records --contract comparison-contract.json \
  --receipts evidence-receipts.json --baseline-record-sha256 BASELINE_RECORD_SHA256 \
  --candidate-record-sha256 CANDIDATE_RECORD_SHA256 --review-profile local-review-v1 \
  --output /private/new-discovery-preview
```

The record digests pin the existing canonical immutable release records; their
artifact digests, artifact scope and identity must match the comparison pair.
The preview recomputes the comparison from bounded inputs, with the same receipt
validation and coverage semantics. A matching scoped lead or an increase in
comparable declared policy deviations is a review recommendation, not a rated
likelihood or a verdict. Incomplete or noncomparable coverage is visible;
absence of a recommendation is not evidence of safety. The card links local
canonical receipts, the contract and comparison by their exact SHA-256.

The existing queue compiler runs with `enabled=false` and returns zero jobs.
A recommended candidate with complete package coverage can show its exact
proposed record selection and prospective job identity; an incomplete or
selected-native-only record cannot become a queue job. No actionable job body
is emitted. The output must be a new private directory outside the repository;
there is no publication, record mutation, collection, model call or queue
activation. The preview deliberately uses the synthetic dashboard banner and
keeps likelihood unassessed until separately reviewed evidence exists.
