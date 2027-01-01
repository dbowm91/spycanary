# Preferred local review admission windows

This is a pure scheduling policy, not a running review service or CLI
configuration. It intentionally does not read queue records, claim leases,
run models or contact a provider.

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

Future integration must check this gate before attempting a normal
claim. A deferred job consumes no attempt, reservation or idle-slot probe.
Normal admission pauses outside preferred windows, but an already
admitted job is not cancelled simply because the window closes. Existing
revocation, lease/expiry and cancellation fences remain authoritative.
This change does not wire the policy into the existing worker or alter
its behavior. No provider's off-peak hours are assumed.
