# Local review operation

The static page is an evidence dashboard. Its review-jobs JSON is a read-only
projection of explicit maintainer flags. No public request submission, worker
credentials, or automatic publication endpoint exists.

## Poller

Use Python 3 on Linux or macOS. Use a trusted account and a physical, private
state directory. The repository and main ref are fixed to
`dbowm91/spycanary`; the local artifact/profile allowlists are explicit.
Copy and edit the example allowlist to limit scope. A change to the allowlist
requires a new local state directory, to avoid ambiguous deduplication.

```sh
python3 pipeline/review_daemon.py pipeline/review-worker.example.json private-state --once
```

With no `--once`, the process stays in the foreground and stops on Ctrl-C.
A successful one-shot prints a JSON summary and exits zero; stale, failed or
unchecked status exits nonzero. The process uses a five-minute normal interval,
bounded exponential retry delay up to an hour, and a 180-second snapshot budget
with per-request socket timeouts. All paths are built from fixed GitHub URLs,
a 40-character commit hash and validated artifact/version IDs; redirects and
implicit proxy credentials are disabled. This can require direct outbound HTTPS.
No authentication is requested. HTTPS and GitHub are the trust boundary;
the daemon is not independently verifying Git commit signatures.

The read-only snapshot is accepted only after all selected record hashes,
canonical job identities, queue policy selections and both main-ref observations
agree. The public policy may be disabled with a fresh empty queue. A flag
removed from a later valid snapshot is revoked in the local ledger; its
immutable historical job body is retained. Reflagging the exact same job does
not duplicate it. A failed fetch cannot silently replace a good snapshot
or remove flags. Status becomes stale when a refresh is due or fails, including
if the local wall clock moves backwards.

The summary fields `last_known_flagged` and `revoked` are historical local
counts, not execution authorization. Both `execution_enabled` and
`publication` are always false. The poll-only CLI never starts a local model, registry download or
subprocess. An empty queue is expected until
a maintainer explicitly selects an immutable build in the policy and its
generated queue is committed. The existing offline fixture worker remains
separate and synthetic.

## Reviewer interface

The predefined [metadata review skill](../skills/metadata-review/SKILL.md)
defines a task for a separately configured local harness, not commands
provided by the queue. In a future execution step, the worker must re-acquire
the exact official package, verify SHA-256/SHA-512 and reproduce the deterministic
report before generating the metadata-only packet. It must bind the job,
locally approved model and prompt/skill revision to a durable execution receipt,
use bounded single-job concurrency and stale-lease fencing, and retain results
only after the Rust validator accepts the exact packet/result identity.

Only local operator configuration may select a harness executable, fixed
arguments or model. Use a dedicated OS sandbox or equivalent containment
with no repository write key or unnecessary filesystem/shell/network access.
A locally hosted harness that calls a remote model sends its supplied packet
outside the machine. The poller does not set up a model or a sandbox.

A private result may be considered for publication only after human review.
The model cannot add a new deterministic rule result or authorize publication.
Any future publishing adapter should be separate and credential-isolated.
No claim of runtime collection, transmission, intent, or absence is derived
from metadata alone. Do not publish fixture output or raw evidence.

## Fixture execution reservations

The local snapshot database also stores internal synthetic-test execution
reservations. The identity binds the immutable queue job to a local model
identifier and exact prompt and skill SHA-256 revisions. One reservation may
exist at a time, with a 90-second renewable lease, a one-hour absolute deadline,
a two-attempt limit, and a 60-second retry delay. No CLI command starts these
reservations. They are a tested prerequisite for the future fixture runner,
not a model adapter.

A failed or expired snapshot, removed job, expired lease or backwards clock
invalidates its nonce; subsequent reflagging never restores a revoked nonce.
The poller and reservations share the same SQLite transaction boundary. The internal offline fixture completion method reuses the existing archive
verification, scanner, fixed synthetic subprocess and Rust validator. It
checks the full reservation before processing and again in the same SQLite
transaction that retains the packet, result and validation bytes, plus their
receipt. Revocation or expiry during work discards the output. A completed
execution identity cannot be claimed again, including after restart. Only
synthetic fixtures use this path; no CLI launches it, no real model is
involved and no result is published. The standalone completion seam remains available for bounded offline tests.
The supervised path below renews only the current lease.
A crash before the atomic commit may require a retry; after commit the receipt
is durable and no repeat occurs.

The bounded POSIX child transport also accepts an internal, nonblocking
ownership checkpoint. It runs before spawn, during pipe I/O, while waiting
for exit after EOF, and before accepting output. Revocation attempts to terminate the child's process group and reaps the
owned child. If the group signal is refused after the child has exited, the
original revocation is preserved. A refusal while the child is still live
fails closed and attempts direct child termination; no output is accepted.
This is not a containment guarantee for arbitrary descendant processes. The supervised fixture uses this transport for each child. No
new executable selection, network polling or execution CLI is introduced.

An internal owner-thread refresh seam starts at most one trusted snapshot
fetch in a daemon thread, returning without waiting for network I/O. The
fetcher never touches SQLite. During an active reservation, its owner can
drive refresh and heartbeat checkpoints; refresh starts early enough for the
existing snapshot deadline. The new snapshot's freshness is measured from
fetch start, not completion. Failed, late or backwards-clock refreshes fence
the lease; a stalled network thread retains its slot until it exits, preventing
additional fetch threads. No CLI enables this internal seam.

The scanner, export and validation subprocesses now use the same bounded
child transport, with their existing restricted environment and no stdin.
Output is capped while reading the pipe rather than after a file has grown;
only successful, checkpoint-approved output is written to the private file.
The internal fixture preparation accepts a scanner checkpoint also applied
to the fixed synthetic response. Archive processing accepts a separate checkpoint as described below. The poll-only CLI remains unchanged.

The archive-copy and USTAR extraction phases also accept an internal owner
checkpoint. They check before copying or reading each bounded chunk and at
completion, retain the exact archive digest and extraction limits, and remove
only the outputs they created on failure or revocation. A partially prepared
archive is not handed to the scanner. The existing fixture CLI remains separate from the supervisor.


The internal `run_supervised_fixture` entry point claims one revision-specific
synthetic reservation on the SQLite owner thread. It uses one long-lived
`SnapshotRefresh` instance across attempts, drives the same checkpoint during
archive copying/extraction, scanning, packet export, the fixed synthetic
response, validation and immediately before receipt retention. No network
access is performed by the child processes. A revoked, expired or stale
reservation fails closed and private temporary files are discarded. A due
refresh that is still pending at final acceptance also prevents retention;
the reservation is abandoned with the existing bounded retry policy rather
than waiting for network I/O. An uncooperative fetch retains its single
slot until it exits. The final SQLite transaction separately verifies the
full nonce, contract, attempt and active job identity before storing any
receipt bytes. Only validated synthetic fixture receipts are retained; this
does not enable local models, arbitrary commands, public reporting or a new
execution CLI. It does not guarantee interruption of a stalled filesystem
system call; checkpoints execute between bounded operations.

## Disabled mcode contract rehearsal

The internal `review_mcode` module builds an immutable local invocation plan,
but has no harness executor and is not reachable from a worker CLI or queue.
It requires an explicitly approved absolute executable, CLI model selector and
separately expected result provider/model identity (these need not use the
same naming convention). Only the fixed checked-in schema is accepted; its
bytes are pinned. Private owner-only physical working and data directories
must be distinct, and the working directory must initially be empty. These
checks are configuration hygiene, not a sandbox or race-free file authority.
No actual local profile or credentials are shipped.

Before building the prompt the Rust offline validator must accept the exact
canonical packet, using an empty triage result for preflight. The prompt
contains fixed no-tools instructions and only that packet. The plan uses
the documented headless stdin and JSON interface, fixed smart permission
policy, advisor disabled, no PTC, 10-minute limit and 12-step limit. No
caller-supplied arguments, attachments or session reuse are supported.
The data-directory path is retained for a future isolated broker; the
module does not set environment variables or launch a process.

Supplied synthetic completion bytes must fit within 32 KiB, zero process
exit code, succeeded status and bounded duration. Select one local completion
contract explicitly; no automatic fallback occurs. The original
`legacy-string` contract (the default for existing rehearsal callers) retains
its string output and independent expected result identities.

`mcode-0.9.3-custom-openai` accepts only the exact observed synthetic custom
OpenAI-completions version-1 result. Set the local expected provider ID and
model ID, and require the selected CLI model to equal their exact concatenation
with `/`; nested model IDs with two bounded segments are supported. Both
requested and effective identities must agree, including the observed
`thinking` variant, custom provider source/kind, completion protocol and
`native_strict` structured output mode. The exact usage fields and observed
usage provenance are required; other variants or fields fail closed until
separately qualified. This contract requires a JSON object as final output,
which is deterministically serialized as sorted-key compact UTF-8 JSON with
nonfinite values rejected before the independent Rust validation. The legacy
string contract accepts neither the modern envelope nor the object, and the
modern parser accepts no mixed or legacy shape. The nested final answer must
fit within 16 KiB. Duplicate keys, unknown
fields, invalid JSON, mismatched identity or runtime conclusions fail closed.
The Rust validator then checks the exact packet/result and evidence references
again. Only its structural-validation receipt is returned. Raw output and
error details are not logged or retained by this adapter. Failed ownership
checkpoints prevent preparation or acceptance. This does not prove
cancellation of a real model process: none can be started.

Synthetic fixture tests exercise the actual export/validate CLI, a fake
completion, identity and malformed-output refusal, and checkpoint revocation.
The command grammar is based on the official [headless interface](https://code.minimax.io/docs/cli/automation)
and [permission and data-directory guidance](https://code.minimax.io/docs/cli/security).
The `smart` policy is not a no-tools mode; the prompt is not containment.
A separate reviewed OS confinement and credential/inference transport design,
separately qualified real inference transport, bounded process supervision,
and reservation/receipt integration are required before any real harness can
be enabled. The private local result is not a public finding or authorization
to publish.
