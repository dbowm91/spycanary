# Private Python source-flow leads

This standalone offline tool parses one UTF-8 Python source file using the standard-library AST. It never imports or executes the input. No vendor file, model, network, or public report is involved.

```sh
python3 -B pipeline/source_flow.py fixture.py
python3 -B -m unittest discover -s tests -p test_source_flow.py -v
```

Within a deliberately small module-level straight-line subset it recognizes imports of known library API categories, direct source calls, simple assignment chains and direct named data arguments to recognized network API calls. A lead is a syntactic direct definition-use relationship with byte offsets for the source, argument, and sink, not merely co-occurring names. Neither runtime behavior, actual binding of imported modules, successful invocation, real sensitive content, nor transfer is established. Source values and text are never copied into evidence. The digest is of exact input bytes.

Supported examples include environment or host information passed directly to an HTTP POST/data API. Comments and literal text are not calls. Source reassignment invalidates old origins; changes in import bindings are honored. Branching, function definitions, transformations, arbitrary expressions, unrecognized APIs and syntax outside this subset are refused for the entire report, including any earlier leads. A supported empty result does not establish safety. This is **not** a Python-wide taint analyzer, binary decompiler, JavaScript parser, or capability proof.

Input is limited to 128 KiB, 4096 parsed nodes and 128 retained leads; exceeding any limit yields no leads. Use an immutable private operator-owned input file, not a concurrent attacker-controlled filesystem; direct nonregular files are rejected and reads bounded. Output is private and separate from the scheduled public audit schema or scanner history. Exit 0 means supported subset, 1 unqualified input syntax/limit, 2 input file refused. No output automatically triggers a public review or spyware assertion.
