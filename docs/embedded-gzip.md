# Private embedded gzip discovery

This separate offline diagnostic validates bounded RFC 1952 gzip members at
arbitrary offsets in one regular file. It does not need a filename, vendor,
known binary hash, payload name or case-specific signature. It inflates only
the DEFLATE gzip format, validates bounded header fields (including optional
header CRC), and requires zlib's verified end-of-member CRC32 and ISIZE before
retaining evidence. Adjacent members are separate, and bytes after a member
are not attributed to it.

```sh
python3 -B pipeline/embedded_gzip.py ./private-component > private-gzip.json
python3 -B -m unittest discover -s tests -p 'test_embedded_gzip.py' -v
```

The input must be a regular file in an immutable private scratch tree. The
command rejects visible symlinks, special files, size/identity mismatches and
oversized inputs; it is not a race-free filesystem sandbox. The maximum input
is 64 MiB (or lower with `--max-input-bytes`); larger artifacts are not inspected
by this profile. There is no file extraction or output directory: decoded
bytes are private, ephemeral memory used solely for bounded analysis.

For each validated member the report includes:

- Exact compressed span offset, length and SHA-256, including gzip header and
  trailer. The parent hash identifies the byte sequence the offset refers to.
- Full expanded byte length and SHA-256, computed from the actual decoded bytes.
- Parent member ID and depth. An embedded gzip nested inside decoded bytes uses
  offsets relative to its expanded parent, not invented original-file offsets.
- The existing narrow [source-flow](source-flow.md) syntactic inspection of
  eligible expanded bytes, with offsets relative to the expansion. The analyzer
  never imports or executes decoded source. A benign string or a raw magic
  collision is not a source-to-sink lead.

The separate profile `embedded-gzip-members-v1` does not change public
scan/ruleset/schema, dashboard history, review queue, model or worker. No
filenames from gzip headers, source snippets, URL strings, raw payloads,
decoded bytes or execution results are in the report. The synthetic fixture
demonstrates case-independent detection of compressed Python definition-use
evidence with an unknown field name and a benign compressed sibling. This is
not malicious-intent, runtime or transfer evidence.

## Limits

Per-member expanded output: 8 MiB; aggregate returned inflate bytes: 32 MiB,
including bytes returned from failed probes; an additional one-byte sentinel
detects overflow without retaining it. At most 128 MiB cumulative compressed
bytes offered to zlib (including retries of unconsumed input), 256 candidate
probes, 64 validated members, 4 KiB header and three recursive gzip levels.
Inflate calls offer and return at most 64 KiB at a time. The existing AST limit
is 128 KiB per eligible expansion; at most 16 AST analyses and 64 retained
leads total. Source-flow limits are reported separately from extraction
limits. Unsupported or malformed source is not silently treated as benign.

A five-second cooperative monotonic inspection deadline is checked around
search, inflation and AST operations; it does not preempt a running library
call or include filesystem read time. Use an external process timeout for a
hard deadline. The command returns 0 if it completed the selected profile, 1
on a discovery limit (retaining only already validated complete members), or
2 with no report for refused local input. Rejected/truncated candidate counts
are explicit. Finishing the profile means only that this scoped gzip search
ended under the limits, not that every component in the file was discovered.

Raw DEFLATE, ZIP/TAR entries, encrypted or custom packed formats, executable
carving/disassembly, JavaScript analysis, runtime telemetry and true vendor
qualification remain outside this profile. An absence of validated members
or syntactic leads cannot rule out spyware. Keep these reports private.
