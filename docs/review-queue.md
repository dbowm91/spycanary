# Review queue protocol v1

The queue generator and validator in `pipeline/review_queue.py` are shared
between future static server publication and the local consumer. The JSON
schema (`pipeline/review-queue.schema.json`) describes structure; the validator
also binds every job to the exact existing normalized public record,
complete full-package scope, local profile and artifact allowlists.

A future reviewed public endpoint can serve `docs/api/v1/review-jobs.json`
through the existing static dashboard. No endpoint is written by this
fixture. Queue input is immutable maintainer-reviewed policy and normalized
public release data, never arbitrary issue text or external commands.

- Queue: schema_version 1, policy_id metadata-only-v1, at most 500 fixed-shape
  jobs sorted by job_id (no duplicates), at most 2 MiB canonical JSON.
- Job: report/archive/artifact identity via the existing normalized fields,
  exact registry source/SHA512 integrity, scanner/ruleset/limits versions,
  exact normalized record SHA256, local review profile ID, review policy ID,
  requested_at derived from the record's scanned_at. No prompt, shell command,
  credential or local path is accepted from the queue.
- Job ID: lower-case hexadecimal SHA256 of the byte prefix
  `spycanary-review-job-v1\0` (NUL suffix) followed by compact UTF-8 JSON of
  all fields except job_id, lexicographically sorted object keys, ASCII
  escapes, comma/colon separators without whitespace, no trailing newline.
  The published queue itself uses pretty sorted canonical JSON and a final
  newline. The record SHA256 is over exact canonical normalized record bytes.
- Local polling helper derives only
  `https://raw.githubusercontent.com/OWNER/REPO/main/docs/api/v1/review-jobs.json`
  from an explicitly configured trusted repository, refuses redirects and
  malformed ETags, and persists the last valid ETag/backoff. The complete queue
  is checked against a locally trusted copy of normalized records before
  enqueue. A future daemon can synchronize those records from the explicitly
  approved repository; this fixture does not do so.

The local result store is private and append-only per job identity, with a
validated artifact/report digest, packet, synthetic result and structural
validation receipt. The state `awaiting_human_review` does not mean a
review was accepted or that a privacy claim was established. The synthetic
adapter is deliberately marked in a separate worker receipt so it cannot be
mistaken for real model output. No public result endpoint or write credential
is present.
