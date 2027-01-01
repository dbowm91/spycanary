# Synthetic behavior comparison

```sh
python3 pipeline/behavior_compare.py < comparison.json
python3 -m unittest discover -s tests -p test_behavior_compare.py -v
```

This offline diagnostic extends the existing
[behavior fixture contract](behavior-fixtures.md). It compares two
synthetic release observations under an explicitly declared operator policy,
not vendor claims or known artifact signatures.

The input object requires schema_version 1, source_kind
`synthetic_fixture_comparison`, policy, baseline, and candidate. The policy
lists expected_file_classes and expected_connection_classes using only the
existing fixture enums. Its SHA-256 is over canonical compact sorted-key
JSON with both lists sorted. Both observations must bind that digest.

Each observation contains an artifact_sha256, numeric dotted version,
scenario_sha256, collector_sha256, policy_sha256, coverage, and fixture (the
existing schema). The two distinct versions and artifact digests must
share scenario, collector and policy; the embedded fixture subject digest
must match its enclosing artifact. These are declared identities, not
cryptographic proof of acquisition or collection.

Coverage has status (complete, incomplete, error, not_collected), channels
(process, file_read, connect) and lost_events (nonnegative integer or
null when unknown). Complete requires all three declared channels,
zero known event loss and all observed processes closed. A missing fixture
is valid only for error or not_collected with no declared channels and
unknown loss. Partial events may be retained in an incomplete observation
but a comparative delta is withheld. A malformed or truncated document
fails closed with no report.

The result retains the raw input digest, canonical fixture digests,
declared provenance and aggregate categorical event counts. It distinguishes
attempted/denied/failed reads and connections from succeeded observations.
A policy deviation means that a category was not declared expected; even
a denied attempt can be a lead, not evidence of successful access.
Comparison emits signed aggregate deltas only with complete coverage on
both sides. No process identities, raw file names/paths, payloads, command
lines or actual endpoint identifiers are accepted or retained in the report.
The only destination categories here are controlled_local and
nonlocal_denied; they do not identify who controls any real service.

A same-process read-then-connect count reuses the fixture's bounded temporal
lead logic. It is not a data-flow proof. Neither no deviations nor a
count decrease establishes a clean program; runtime is always untested,
transfer is never established. Do not publish these results or feed them
into the public alert schema.

Combined input is capped at 2 MiB plus 16 KiB of envelope overhead and
each fixture retains its independent 1 MiB/2,048-event limits.
