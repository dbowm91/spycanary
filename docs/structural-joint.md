# Fixed synthetic joint reachability and stdout evidence

The standalone direct-call witness remains static-only. This separate gate
uses the identical pinned self-authored `subject.c`, static parser and helper,
and compiles the same baseline/candidate macros in the same digest-pinned
Bookworm image. Source and static collector digests are checked before build
and execution. The only executed subjects are those two fixed binaries. The
source reads `/dev/null`; its candidate emits a fixed constant marker.

The host verifies the new container's immutable image ID, no network, read-only
root, nonroot UID/GID, dropped capabilities, no-new-privileges, no host binds,
no devices or exposed ports, and PID/CPU/memory/file descriptor limits before
starting it. The in-container runner independently checks network, identity,
capabilities, seccomp, no-new-privileges and read-only root. It inspects both
binaries with the existing static witness first, then bounds stdout/stderr to
128 bytes each and uses a two-second monotonic deadline per subject. Only
complete zero-exit runs with exactly the expected stdout and empty stderr are
accepted. The host independently checks a bounded normalized evidence record.

The joint witness binds before/after execution artifact digests to the exact
static graph evidence and compares the declared image/source/collector identity.
The baseline's empty stdout is valid only with complete zero-exit coverage; the
candidate must produce exactly the constant marker. Unsupported, incomplete,
missing, mismatched, failed or timed-out observations have no joint delta.
No raw stdout/stderr, disassembly or file contents are published. Separate
negative comparator controls exercise these refusals, not arbitrary execution.

This is a narrow synthetic qualification, not a general runtime collector. It
proves neither which instructions were executed nor private-data flow or
network transfer; neither artifact handles private data. It is not connected
to release scanning, real vendor artifacts, model review, or public alerts.
