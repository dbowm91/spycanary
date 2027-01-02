# Local syscall evidence

The local adapter reuses SpyCanary's previously qualified
[strace](https://strace.io/) 6.1 file and socket parsers and the existing
normalized behavior comparator. It does not start strace, run a target, or
capture live traffic. It currently handles the two fixed first-party synthetic
capture profiles, not arbitrary Linux application traces.

Review the retained, independently pinned results of the existing isolated
first-party capture jobs without rerunning them:

```sh
python3 pipeline/syscall_evidence.py historical read-connect
python3 pipeline/syscall_evidence.py historical actual_private_write
python3 pipeline/syscall_evidence.py historical unsupported_descriptor
```

The first actual result shows an added synthetic private marker read and
refused controlled loopback connection; the second shows a synthetic private
marker write and independent changed-file evidence. Those jobs measured
**different artifact pairs**. The third retains unsupported coverage (null
deltas). The original raw traces were intentionally not retained; these
commands consume the already-verified normalized receipts, validate their
source identities, and do not recapture the experiments.

For an existing authorized, private log from one of the same first-party
controlled scenarios, use the bounded stdin parser:

```sh
python3 pipeline/syscall_evidence.py trace --profile read-connect \
  --subject candidate --artifact-sha256 ARTIFACT_SHA256 \
  --trace-sha256 TRACE_SHA256 --collector-sha256 COLLECTOR_SHA256 \
  --scenario-sha256 SCENARIO_SHA256 < private-synthetic-strace.log
```

The alternate `file-write` profile supports the existing named synthetic
subjects (for example `private_write`). Both expect the exact supported
strace 6.1 format with process IDs, decoded descriptors, normal process
closure and declared synthetic path classes. Unsupported syscalls,
descriptors, outcomes and incomplete traces are refused. Input is bounded
to 256 KiB and the expected trace SHA-256 must match. The artifact, collector
and scenario identities are caller declarations, not an attestation; the
output reports scoped parsed counts with capture coverage unverified and
lost events unknown. A correctly parsed log does not prove that any program
ran, that the tracer captured all operations, or that a connection carried
private data. File-write intent, successful write-byte counts and confirmed
on-disk effect are separate; only prior normalized historical receipts
include independent changed-file evidence.

Keep the repository checkout intact: the adapter intentionally uses the exact
frozen parser and historical-receipt sources already qualified rather than
copying the grammar. It emits normalized classes/counts and hashes, no raw
paths, process IDs, addresses, payload contents or log text. No new acquisition,
subject execution, packet capture or public output is enabled.

The separate [capa](capa-static.md) and [packet](packet-evidence.md) commands
can be used on their own authorized inputs. They need independent evidence
binding to associate them with a particular capture or release; proximity in
time, same tool or a matching capability name is insufficient.
