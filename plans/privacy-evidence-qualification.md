# Generic privacy-evidence qualification plan

Status: active, development only. Separate private diagnostics from public
alerts; a reviewed method and independent controls precede vendor evaluation.

## Staged work and gates

1. **Acquisition and coverage.** Verify exact release source, artifact
   digest, version and provenance; inventory nested components, aliases,
   unsupported spans, and extraction refusal. Electron's
   [ASAR documentation](https://www.electronjs.org/docs/latest/tutorial/asar-archives)
   explains that packaged source is accessible through its virtual filesystem.
   Do not assume the main executable covers the entire application.
   Test malformed and synthetic large archives before comparing releases.
2. **Generic static capability evidence.** No vendor-name signatures as
   prerequisites. Use structural imports, source-to-sink leads and version
   diffs; [capa's usage guide](https://github.com/mandiant/capa/blob/master/doc/usage.md)
   distinguishes rule-based capabilities from proof of maliciousness, and
   supports static and dynamic evidence. Qualify pinned offline analyzers
   on independent synthetic components. [Ghidra headless analysis](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md)
   can support batch processing, but any future integration requires bounded
   imports, analyzer provenance, time/size limits, no untrusted scripts and
   explicit incomplete analyses. Neither analyzer executes a subject here.
3. **Isolated behavior.** Build an independently qualified disposable VM
   boundary, no host home, credentials, host services or public egress;
   controlled synthetic files, local sink and observer. Firecracker's
   [production host recommendations](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md)
   motivate jailer, resource limits and hardened host configuration, not a
   blanket isolation guarantee. First verify containment, denied egress,
   trace/collector provenance, process identities, event gaps and sink
   receipts. Only then seek approval for exact unknown-artifact scenarios.
4. **Correlation (this tranche).** Normalize existing synthetic fixture
   observations; compare identical policy/scenario/collector provenance
   across distinct releases, with explicit coverage status. Preserve
   read/connection classes and outcomes, expected/undeclared aggregate
   deltas, digest binding and limitations. Missing coverage must not
   authorize a clean result; a connect after a read does not prove transfer.
5. **Triage.** Human review and an isolated, explicitly authorized model
   may examine selected deterministic evidence. Ground conclusions in
   verified offsets/receipts, don't treat untrusted content as instructions,
   and keep automatic publication disabled.
6. **Frozen blinded controls.** Before method changes, freeze configuration,
   coverage criteria and labels; evaluate previously untouched benign disclosed
   telemetry, benign expected resource access, unexpected accesses, denied
   connections, and novel hidden synthetic behaviors. Record denominators,
   rejected/uncovered samples separately, false-positive and detection counts,
   and repeatability. Don't tune on holdouts and then report them as independent.

Current implementation is only step 4 on synthetic evidence. No actual
unknown code execution, third-party decompilation, deployment, model review,
automatic ground truth, or real-world detection performance is implied.
