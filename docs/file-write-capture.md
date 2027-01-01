# Synthetic write-intent and effect calibration

This fixture extends the synthetic behavioral evidence roadmap beyond reads and
connection attempts. It is a bounded, test-only direct-file-syscall detector and
a designed, same-author held-out calibration, not a blind external audit or
evidence about any real application.

The detector was frozen at SHA-256
f0b2bedbb8360276f97cf635aaf1b6b86211f13b20e6e8681696ba8eacf140a8
before the calibration source corpus and separate oracle were authored.
The corpus manifest SHA-256 is
49e962fa9c2604d5161f8ef75e71560e9925c5047620a349554c43d1e3d2eb0c
and the expected-outcome oracle SHA-256 is
f9c85227cbaeca801eb76b50d7b3eb4f310720fbfcc256fe9b4c705a573455c5.
The supplemental refusal oracle (unsupported descriptor alias) was frozen
before any runtime capture. There are no case-name or known-digest detection
rules: the detector uses declared synthetic resource classes, operation and
outcome, and synthetic handle lifetimes.

All programs are harmless first-party C. Four one-byte dummy markers are
precreated: two read-only image files (public and private) and two disposable
tmpfs files (project and private). The scenario policy permits project-class
writes; private-class write intent, success and bytes are separate
observations. Absolute fixture paths are mapped to fixed categorical slots;
raw paths, PIDs, descriptors, trace text and file contents stay inside the
container. Successful open of a write-capable handle does not demonstrate
bytes written. Append/truncate intent is distinguished from actual write
calls and bytes; a denied open is not a successful effect. A successful
zero-byte write is not mutation evidence. Independent bounded before/after
file digests and sizes establish which synthetic markers changed. Writing
identical bytes may leave a digest unchanged.

The calibration compares an ordinary project write/read baseline with six
fixed programs: equivalent activity via differently structured source,
successful mutation of the writable private dummy, write-capable private open
without writing, denied private read-only truncation-open, successful zero-byte
write and an unsupported harmless FD-alias case. The last case must withhold
all deltas, not report no change. The capture record is hashed before the host
compares it against the separately frozen oracle. A same-author designed
calibration does not establish general discovery recall.

Actual execution takes place only in independently verified pinned
Debian 12 toolchain containment already used by the prior structural/behavior
fixture: read-only image, network namespace without external interfaces or
routes, all capabilities dropped, no-new-privileges, non-root, no host binds,
devices, or ports, bounded memory, CPU, processes, files, tracing and deadline.
The only writable marker directory is newly created inside the container
tmpfs for each program, snapshotted and removed afterward. No network
operation, real personal data, persistence mechanism, external delivery,
production queue, model call or vendor artifact is involved.

The tracer parses only the bounded direct syscall scope and known loader
files. Process or descriptor aliases, child execution, arbitrary paths,
file creation or rename, unknown flags, unclassified data I/O, signals,
incomplete lifecycles and malformed rows refuse. This is not a system-wide
collector and does not qualify indirect or memory-mapped I/O, untraced
operations, arbitrary programs or all possible side effects.

The comparator binds fixed source and actual compiled artifact hashes before
and after, raw trace digest, synthetic event digest, per-marker before/after
snapshots, collector/source/tool identities and shared scenario policy. It
revalidates synthetic handle lifetimes, withholds deltas for unsupported
coverage, and tests altered-record refusals. Results are capability/behavior
evidence, never a data-transfer, malicious-intent or clean-software verdict.

Run non-executing unit controls locally:

```sh
python3 -B -m unittest discover -s tests -p test_file_write_capture.py -v
```
