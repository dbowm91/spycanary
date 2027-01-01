# Preferred local review admission windows

This is a local scheduling policy and an internal synthetic reservation
gate, not a running review service or CLI configuration. The policy itself
never reads queue records, claims leases, runs models or contacts a provider.

A local operator can construct the policy from:

```json
{
  "timezone": "America/New_York",
  "windows": [
    {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "23:00", "end": "06:00"}
  ],
  "allow_operator_override": false
}
```

Use UTC or an explicit available IANA timezone. Ranges are half-open
(including their start, excluding their end). For overnight ranges, the
listed weekday is the starting day. Overlap is the union of windows. Equal
endpoints are invalid, not an ambiguous full-day window. Up to 32 windows
are supported. Empty windows or no policy preserve always-eligible time
behavior; malformed configuration fails rather than silently enabling
execution. Timezone data must be installed for non-UTC zones.

Supply an aware clock instant. Local windows follow actual wall-clock
time in the configured zone: both occurrences of a repeated DST hour can
admit, and skipped DST time never occurs. Reinitializing the policy after
restart reconstructs the same decision from the clock; no reservation
state is stored in the policy. The clock-instant input should originate
from UTC, not an invented local wall time.

A caller may pass an explicit local operator override only when that
policy is enabled. A remote queue's priority field is not equivalent to
operator authority. A positive decision merely allows checking existing
queue eligibility, retry/backoff, revocation, and single-slot lease
constraints; it cannot override those constraints.

The internal `SnapshotLedger(root, settings, schedule=local_policy)` parses
the separate local policy once, before opening state. Omitting the keyword
or specifying empty windows keeps the existing always-eligible behavior.
This does not add a field to the public queue, local allowlist file or
poll-only CLI. The local caller can explicitly request
`operator_override=True` for a claim only if the schedule permits it.
No queue metadata, priority or job flag can override the gate.

The synthetic reservation entry point evaluates the policy immediately
before its database claim transaction. A declined claim does not insert a
row, consume an attempt, expire or renew a lease, or check for an idle slot.
The supervised fixture samples the local clock again after refresh and
before claiming when windows are configured; a backwards movement between
those observations defers the claim. Refresh/reconciliation,
revocation, heartbeat, cancellation, absolute deadline, retry/backoff and
single-slot rules are unchanged. An already-admitted fixture can finish
after the window closes; it is not cancelled merely because of that close.
A changed schedule on restart does not change execution identity or reset
an existing attempt count or receipt. The legacy offline fixture worker
and poll-only CLI are unchanged; no real model execution is enabled.

Tests use real SQLite state and a controlled clock, including the real
synthetic archive/packet/validator path crossing the exclusive window end.
No provider's off-peak hours are assumed.
