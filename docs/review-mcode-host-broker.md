# Synthetic headless MCode host-broker seam

This opt-in Linux fixture combines the installed MCode 0.9.3 launcher with
a synthetic host broker outside the guest network namespace. It never
contacts an upstream service and does not run a real model.

On a trusted local MCode installation with unprivileged Bubblewrap namespaces
and Python 3 already available:

```sh
python3 tests/review-boundary/mcode_host_broker_fixture.py --install-root /path/to/mcode-installation
```

Only the specified application release, version pointer, launcher and required
system directories are mounted read-only. A fresh guest HOME, data directory,
working directory and temporary filesystem are used; inherited environment is
cleared, and the guest verifies no host home, SSH state or IPv4 route. The
installed runtime is trusted for this rehearsal. Namespace failure aborts;
there is no host-network fallback.

The host creates a private mode 0700 temporary directory containing a mode
0600 Unix socket. The directory is mounted read-only in the guest. MCode uses
its disposable custom provider at guest loopback HTTP; a fixed bridge copies
bounded requests to the Unix socket. The host accepts only the exact synthetic
chat-completions path, placeholder bearer token, model, observed bounded body
shape and synthetic prompt or provider-test ping. JSON duplicate fields and
nonfinite constants are rejected. HTTP bodies are capped at 64 KiB, framed
socket requests at 96 KiB, responses at 4 KiB, and the entire fixture at fifteen
requests. The single host listener thread processes one request at a time with
an absolute one-second request-read deadline. It emits fixed synthetic
responses only; there is no upstream HTTP client, credential or URL parameter.
The explicit token-count auxiliary path is refused.

The actual installed CLI and bridge exercise:

- Cold custom-provider add and selection with a synthetic key, then headless
  success with the exact requested/effective synthetic model and structured
  JSON object, and a second malformed schema result with exit code 4.
- Wrong path, token, model and body shape refusal; oversized body and socket
  envelope refusal.
- A deliberately stalled partial socket request. A queued valid request cannot
  complete until the first request receives a deadline refusal; the valid
  request then succeeds.
- An abandoned partial request is refused and a subsequent valid request
  succeeds. This tests socket-level abandonment and broker recovery, not
  cancellation of a running real model process.
- Exact observed sequence of fifteen outcomes, zero external calls and removal
  of the private socket directory.

This is not a production inference broker. It does not prove upstream TLS,
credential provisioning, budget enforcement over real model calls, prompt or
tool isolation within MCode, actual Explore/Verifier execution, process-tree
cancellation, durable lease fencing or acceptance of an actual review result.
Neither the review queue nor the disabled completion contract is modified.
