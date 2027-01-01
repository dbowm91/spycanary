# Synthetic contained review-broker fixture

This development-only Linux fixture demonstrates a possible boundary for a
local model review worker. It does not invoke a model, read credentials,
install software, inspect vendor code, or contact any network endpoint.

Run on a dedicated Linux host with Python 3 and functional unprivileged
Bubblewrap:

```sh
python3 -I -B -S tests/review-boundary/broker_fixture.py
```

It starts a fixed-response AF_UNIX server in a new private temporary
directory and exposes only that directory read-only inside a process with
all namespaces unshared, an empty work directory and temporary filesystem,
cleared environment, and read-only system mounts. The guest checks host
home/SSH paths are absent and the IPv4 routing table is empty. If isolated
IPv4 loopback is available, a bounded HTTP fixture forwards requests to the
Unix socket; otherwise the fixture exercises the Unix seam directly.

Exactly one fixed synthetic request receives the expected answer. Four
requests containing a different path, model, body, or oversized input must
be rejected by the host broker. The host independently verifies the five
outcomes; the temporary directory is removed. The fixture has timeouts and
does not use a container daemon or change host namespace policy.

This is not a production proxy, client, sandbox policy, or authentication
mechanism. It does not demonstrate access to an actual provider; all
responses are fixed locally. Do not use it with untrusted workloads or
real account keys. Production qualification must independently verify the
runtime dependency mounts, credential handling, permitted upstream
request schema/model and exact egress, bounded streaming and cancellation,
concurrency and resource controls, and absence of arbitrary tool access
before executing real review jobs. Host configurations may prevent
Bubblewrap setup; failure must not lead to unsandboxed execution.
