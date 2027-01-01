# Synthetic MCode subprocess cancellation

This opt-in Linux fixture exercises the existing bounded POSIX subprocess
transport and private snapshot ledger against installed MCode 0.9.3, with a
synthetic host broker and no real provider or model. Run it from the reviewed
checkout on a trusted Linux machine where Bubblewrap unprivileged namespaces,
Python 3 and the specified installed release are already available:

```sh
python3 tests/review-boundary/mcode_cancel_fixture.py --install-root /path/to/mcode-installation
```

The fixture retains the earlier [host broker profile](review-mcode-host-broker.md):
a cold disposable guest HOME/data, clear environment, read-only installed
release and system mounts, unshared network and PID namespaces with
die-with-parent, guest loopback HTTP, and only a private mode 0600 Unix socket.
The guest verifies absence of host home, SSH state, unrelated socket, and
IPv4 route before invoking MCode. Namespace or version failure aborts; there
is no host-network fallback. It imports the qualified broker's exact
synthetic request validator and its first successful structured guest
invocation. Only the guest socket's fixture wait increases to 25 seconds
so the supervisor can cancel a fully submitted request before its response.

Three sequential fresh guest processes use one serial host broker:

1. The host accepts and deliberately stalls one exact synthetic model
   request. The owner observes the live subprocess and its visible
   descendants, then revokes the synthetic job in a private SQLite snapshot
   transaction. The real bounded process checkpoint denies the old lease.
   The owner requires the process reaped, each observed Linux PID/start-time
   identity gone, and the stalled socket fully hung up (not just its initial
   write-half EOF). No bytes return from the canceled invocation, no fixture
   receipt exists, and old heartbeat/abandon attempts are refused.
2. Another independent synthetic reservation starts a fresh installed
   process and reaches the same stall. The transport's 12-second bounded
   wall deadline expires while the guest is still waiting. It must close
   the broker slot, reap the observed subprocess tree and return no output
   or receipt; the owner abandons the still-current reservation. This is
   the transport deadline, not a 12-second production lease setting.
3. A third fresh reservation and installed guest must reach provider
   selection and the exact synthetic structured success through the same
   broker; the test verifies the guest completion marker, then abandons the
   reservation without publishing or accepting a review receipt.

Both stalls have a bounded broker read, a maximum held socket interval,
a bounded process output and finite owner deadlines. The host prints only
status/reason counters, observed process counts and elapsed seconds, not
requests, responses, keys or identities. All temp files and the private
SQLite ledger are removed. The real MCode stdout is consumed by the
bounded transport; it is not printed by this fixture.

This is an opt-in installed-runtime rehearsal, not a generic process
containment proof. Descendant checks cover observed owned process identities
under the tested Linux PID namespace, not a guarantee for arbitrary
untrusted executables, other OSes, or detached processes outside this
boundary. The operator must continue to trust the installed release.
There is no production worker activation, remote provider forwarding,
credential provisioning, upstream cancellation, real model, actual review
receipt, queue mutation or public finding.
