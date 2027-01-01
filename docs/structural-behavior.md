# Same-artifact structural and observed synthetic evidence

This isolated qualification fixture combines two established, separate
evidence stages: the unchanged bounded direct CFG analyzer and the existing
normalized behavioral comparison. It is a deliberately matched first-party
control, **not** another blind hold-out evaluation, vendor audit, generic
binary runner or finding about any actual product.

The two compiled variants of the fixed C source link the same normalized
open/read/close/socket/connect classes. The baseline reads one byte from a
harmless synthetic public marker; the candidate has a conditional path that
reads one byte from a separate harmless synthetic private marker and attempts
a connection only to the test's contained IPv4 loopback port. The analyzer
may reach the file classes in both and adds socket creation/connection in the
candidate. It cannot infer which marker was read or establish branch
feasibility, execution, privacy impact or data flow from that evidence.

The runtime witness independently traces the exact same built artifacts,
in a verified read-only non-root network-none container, with all capabilities
dropped, no-new-privileges, no host binds or devices, no published ports and
bounded processes, memory, CPU, file sizes, trace size, descriptors and
deadlines. The test controller binds an ephemeral container-local socket at
the fixed port without listening or accepting; the fixed candidate's
connection must fail with ECONNREFUSED. Neither fixture sends or transfers
the marker content. The trace parser checks marker open/read/close, socket
creation/attempt/close, exact root process execution/exit, and refuses unknown,
unowned, unfinished, unexpected payload or unsupported syscall rows within the
declared trace scope. It allows only the pinned environment's explicitly
known loader files in addition to the two test markers. It does not claim
comprehensive observation of all host or process activity.

The immutable image is built from the pinned structural toolchain and the
checksum-pinned Debian 12-compatible [strace 6.1](https://packages.debian.org/da/bookworm/amd64/strace/download)
and [libunwind8 1.6.2](https://packages.debian.org/bookworm/amd64/libunwind8/download)
packages. The separate behavior-capture fixture uses Debian 13 packages, which
are incompatible with this pinned structural image. The static analyzer and helper hashes are pinned
and remain unchanged. The host verifies image identity and containment
before execution. The capture binds the source, exact build manifest, actual
tool/source hashes, each artifact's SHA-256 before analysis and before/after
runtime, trace SHA-256, normalized fixture SHA-256, scenario, comparison
policy and coverage. The raw trace, file contents, socket addresses, PID and
diagnostic details do not leave the container.

The host comparator verifies compatible scopes and identities, requires both
complete observations and matching linked inventory, recomputes the possible
class delta, and feeds the trace's process/file-read/connect events through
the existing behavioral normalizer and comparator. The observed marker-open
and socket-creation proof remains separate. Missing or refused records,
mismatched identities or policies, unknown coverage, incomplete lifecycle,
unsupported events, unexpected stdout/stderr, and timeout are not converted
into empty deltas. The fixed fixture's expected outcome is checked only after
capture and does not modify the frozen analyzer. Altered-record negative
controls must withhold all deltas.

A completed result is evidence that this synthetic candidate opened and read
the private-class dummy marker and attempted one refused contained connection;
the static witness establishes only possible capability. A temporal lead
does not establish data transfer, data flow or malicious intent, and the
result is not a cleanliness verdict. No actual vendor binary, model, account,
credential, outside connection, queue, public dashboard or production
integration is involved.

The independent hosted workflow is the only execution gate for the subjects.
Non-executing local tests exercise parser and comparison controls:

```sh
python3 -B -m unittest discover -s tests -p test_structural_behavior.py -v
```
