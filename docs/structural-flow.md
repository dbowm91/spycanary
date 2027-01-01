# Fixed synthetic direct-call reachability

A separate CI witness compiles one benign C source twice using the same
pinned GNU tools. Both binaries contain the same named dynamic imports and
direct-call capabilities. Neither binary is executed. The baseline has a
retained but unreachable relay and console-output function. The candidate
adds the direct call from main to the relay, which calls the output
function. The input file is /dev/null and the output is a constant marker;
the fixture does not read private data or use a network.

The x86-64 Linux witness invokes GNU objdump for four fixed named functions.
Each must present a bounded, ordered, branchless instruction sequence ending
in a return. Only a closed vocabulary is accepted. Internal calls must
resolve to the exact corresponding entry address, and external PLT targets
must agree with named undefined function imports. Indirect calls, jumps,
unknown targets, truncated output, and mismatched target addresses refuse
the comparison. The traversal starts at main; equal imports need not imply
equal reachable capabilities.

The isolated CI configuration uses the same pinned Bookworm image and
network-none, nonroot, read-only, no-capability, resource-limited container
contract as the import witness. The source, tools, wrapper, helper, artifact
and analyzer-output digests bind the bounded record to this declared
collector. A local build-host diagnostic may call the witness on the fixed
self-authored source without an image identity; it is not a substitute for
the contained CI gate. The emitted evidence has no raw disassembly or
application-output contents.

This is a narrow direct-call graph qualification, not decompilation or a
generic reachability engine. It does not account for branches, aliases,
indirect calls, inlining, stripped symbols, runtime loading, any data-flow
between functions, or execution from other entry points. A reachable call
does not demonstrate invocation or data transfer. No vendor-specific
signature is required, no third-party subject is analyzed, and no public
audit, model-review queue or alert consumes this witness.
