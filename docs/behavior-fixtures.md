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

## Fixed first-party capture witness

The separate Linux CI workflow `behavior-capture.yml` qualifies a fixed,
self-authored fixture only. It builds an immutable image from a pinned
linux/amd64 Python base and independently hash-pinned Debian strace and
libunwind packages, then creates a disposable nonroot container with
network-none, no host mounts, no added capabilities, all capabilities
dropped, default seccomp, no-new-privileges, read-only root, bounded
temporary storage, processes, memory, CPU and runtime. Inspection precedes
execution; the observer also requires only loopback, no IPv4 routes,
nonroot/effective capabilities zero and a read-only root. Failed containment
or unavailable tracing is a failed check, not permission to loosen controls.
On failure the fixed witness reports only a categorical phase, scenario,
error code and (where available) subprocess return code. Trace subprocess
stderr is bounded inside the same ephemeral storage, classified only for
a ptrace policy denial or generic trace/subject failure, and deleted.
Raw diagnostics and trace rows are never printed.

The observer traces only the baked-in subject, with syscall output string
length zero and raw traces confined to ephemeral container storage. It
derives lifetime process identities, actual synthetic read byte counts and
connection outcomes from those traces, then feeds the same strict fixture
normalizer. The five fixed scenarios test actual local send, local connect
without send, public-file read, parent-read/child-connect separation, and
a denied documentation-address connection. An independent loopback sink
must receive the exact synthetic bytes for the send case; other local
connections must receive zero bytes. The denied attempt must have no send
and no sink receipt. Output is categorical events, byte counts and hashes;
raw trace files, PIDs, addresses, filenames and payloads are not exported.
The raw trace and its SHA-256 are bound during the disposable run; the
trace is deleted rather than retained as a redistributable artifact.

This witness is not a general capture parser, artifact runner, vendor
analysis, spyware verdict, or public dashboard result. A local transfer
of the self-authored sentinel is not evidence of exfiltration or a claim
about unknown binaries. The offline normalizer retains its original
`capture_status`, `runtime_behavior`, and `data_transfer` semantics;
the separate witness describes actual capture only for these fixed
synthetic scenarios. It does not satisfy the separate disposable VM gate
for running unknown artifacts.

For offline aggregate comparisons of two declared synthetic release fixtures
under one local policy, see [behavior comparison](behavior-comparison.md).

### Synthetic release-comparison capture

Two additional self-authored fixed startup subjects have distinct source
digests and the same scenario argument. The baseline reads the designated
public dummy file then connects to the isolated local sink without sending;
the candidate reads the private dummy file then attempts a documentation
address connection that must be denied in the network-none container. Both
runs independently require the existing process/read/connection and sink
oracles. The observer rejects unterminated or oversized traces, unmatched
syscalls, live processes at end, any execution diagnostic or timeout.
Failure aborts this fixture instead of continuing with a clean assessment.
The outer container timeout and cleanup handle cancellation; no host
mounts or user namespace/security changes are introduced.

The captured synthetic events feed the existing behavior comparison with
one fixed scenario/dummy-content digest, collector source/strace executable
and Python version digest, and operator policy. Expected
read/connection class deltas, declared subject hashes and exact trace
digests are checked and emitted without raw trace rows or payloads. Complete
coverage and zero known loss are claims only for these fixed, verified
synthetic fixture classes, not complete syscall or network surveillance.
The comparison remains marked synthetic/no transfer established; it cannot
qualify a general artifact, actual software release, or public alert.
