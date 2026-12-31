# Behavioral evidence qualification

The separate offline fixture normalizer rehearses the evidence contract for
future dynamic observation. It consumes only bounded, structured synthetic
fixture observations. It does not launch a program, collect syscalls, access
the network, inspect a real file's contents, or publish a report.

On any Python 3.10+ machine:

```sh
python3 pipeline/behavior_fixture.py < synthetic-fixture.json
python3 -m unittest discover -s tests -p test_behavior_fixture.py -v
```

Example self-authored fixture (the declared subject hash is fictitious):

```json
{
  "schema_version": 1,
  "source_kind": "synthetic_fixture",
  "declared_subject_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
  "events": [
    {"seq": 1, "kind": "process_start", "process": 7, "parent": null},
    {"seq": 2, "kind": "file_read", "process": 7, "category": "synthetic_private_file", "outcome": "succeeded", "bytes_read": 12},
    {"seq": 3, "kind": "connect", "process": 7, "endpoint": "nonlocal_denied", "outcome": "denied"},
    {"seq": 4, "kind": "process_exit", "process": 7}
  ]
}
```

The input is capped at 1 MiB and 2,048 events. Each event has a contiguous
sequence number, a unique lifetime process identity (not an OS PID), and
typed fields; process starts after the first must name a live parent. Exit
retires an identity. Read outcomes record a positive byte count only on
success; allowed categories are synthetic private, project or public files.
Connection outcomes distinguish success, denied and failed. A nonlocal
connection is only representable as a denied fixture observation. No
addresses, raw paths, command lines, payloads or arbitrary text are accepted.
The result retains the exact input SHA-256 and the declared subject digest;
the latter is not verified and does not identify an inspected artifact.

A temporal lead links the most recent positive private/project read to a
later connection event from the same lifetime process within 32 event
positions, independent of names or known artifact hashes. The event gap is
not a time interval. This does not show that a file's bytes were sent; even
a successful connection may transfer nothing. It does not infer data flow
between a parent and its children or other processes. The result is always
marked **synthetic**, capture not collected, runtime untested, transfer not
established. A missing lead says nothing about behavior outside the fixture.

## Before enabling actual observation

A separate operator-controlled disposable VM gate must be qualified before
running unknown artifacts. Use an exact verified distribution and pinned
guest/observer versions, a clean snapshot, no shared host home or credentials,
no host services mounted, no public network, and a controlled local sink.
Use synthetic project/files and known benign scenarios. Capture process
lifetime identity and child linkage, actual file reads and connection outcome
from an independent observer, rather than trusting target-provided logs.
Record collector provenance, observation bounds, explicit event loss and
coverage limitations, and a separate verified local sink receipt for any
claimed transfer. Keep original traces private and bind normalized evidence to
their digests. Do not infer exfiltration from connect, DNS, or file-read records
alone. Use blinded positive/negative synthetic scenarios without marker
knowledge, then qualify real package analysis separately with owner approval.
No VM or capture tool is configured by this fixture normalizer.
