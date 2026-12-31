# Rules and evidence

Ruleset `2026-12-31.1` uses case-sensitive raw byte matches. A rule's evidence may include incidental bundled library strings. Every rule is static or heuristic, never a runtime verdict.

| Rules | Interpretation |
|---|---|
| case.umber-finch.literal | Case-name string, separately tracked; no implementation inference. |
| case.umber-finch.payload-sha256 | Exact whole-file SHA-256 from Objective-See's independent desktop-app analysis. Does not search deeper embedded payloads. |
| case.glistening-summit.literal | Separate case-name literal, not equated with Umber Finch or spyware. |
| capability.antianalysis.api | Debugging/process inspection references (ptrace, IsDebuggerPresent, TracerPid). |
| capability.environment.analysis | Environment references (CI, NODE_ENV), common in ordinary application code. |
| capability.telemetry.api | Telemetry reference (OpenTelemetry/Sentry-related marker); actual collection and destination untested. |
| capability.performance.api | Timing API reference. |
| capability.fingerprint.api | Environment/hardware identifier reference; actual use untested. |
| marker.unicode.invisible | Selected UTF-8 invisible/bidi code points, including legitimate typography. |
| heuristic.analysis-fingerprint-telemetry-cluster | Anti-analysis API plus at least two other categories in the same file. Not a dataflow link or a risk score. |
| heuristic.opaque.high-entropy | File at least 4096 bytes with entropy of at least 7.5 bits per byte (rounded to millibits). Not proof of encrypted malicious code. |
| heuristic.opaque.encoded-run | Encoded-looking token at least 4096 bytes with entropy at least 5.5 bits per byte. No decoding or execution. |

Case references:

- [Objective-See, independent desktop-app investigation](https://objective-see.org/blog/blog_0x8B.html): case-specific strings and a published whole-file digest `141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429`. Its desktop version findings must not be inferred for the CLI.
- [LiteLoaderCC research report](https://github.com/LiteLoaderCC/claude-risk-control-report/blob/main/README.en.md): related independent discussion.
- [Vendor response](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude): vendor-described fraud-prevention test removal, distinct from independent static evidence.
