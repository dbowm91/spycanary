# Synthetic headless MCode provider rehearsal

This opt-in Linux fixture checks the installed **MCode 0.9.3** custom-provider
and structured-output behavior with a synthetic local HTTP server; it is not
a model benchmark or a production review worker.

On a trusted Linux installation with unprivileged Bubblewrap namespaces,
Python 3 and MCode already installed, run:

```sh
python3 tests/review-boundary/mcode_provider_fixture.py --install-root /path/to/mcode-installation
```

Supply only the trusted application installation root containing `bin/mcode`,
`current` and `releases/0.9.3`. The script mounts the launcher, version pointer
and exact release read-only; it also mounts system directories required by
the installed runtime. It creates a fresh in-namespace home, data root,
working directory and temporary filesystem, clears inherited environment,
and requires no host home mount or IPv4 route. It does not mount normal
provider configuration or SSH/authentication state. Namespace failure is
terminal; there is no host-network fallback. The mock listens only on the
isolated loopback, accepts one fixed synthetic provider/model and fake token,
caps request size and count, and never forwards a request. All generated
configuration and logs disappear with the namespace. No install step.

The official [configuration guide](https://code.minimax.io/docs/cli/configuration)
documents the alternate `MINIMAX_DATA_DIR`, custom provider add/list and
`--use` selection. The [headless guide](https://code.minimax.io/docs/cli/automation)
and [security guide](https://code.minimax.io/docs/cli/security) document bounded
execution, structured results and permissions.

Observed on Linux with the real installed launcher and synthetic responses:

- Cold custom-provider selection with `provider add --use` first tests the model
  at the mock, then allows headless execution without a managed login. Creating
  a custom provider without selecting it was insufficient on the tested version.
- Headless success exits 0, reports the configured provider/model in both
  requested and effective identities, and returns a structured output **object**.
  The wrapper also has model variant/protocol/source/kind/structured-output-mode
  and usage provenance fields not accepted by the earlier disabled prototype
  parser. Any production parser update must be explicit and preserve independent
  exact packet/receipt validation, rather than ignoring unexpected fields.
- A malformed schema result exits 4 with `STRUCTURED_OUTPUT_INVALID`.
- The client attempts `/v1/responses/input_tokens` even for the
  OpenAI-completions model. The mock denies that path; the client then succeeds
  through the allowed `/v1/chat/completions` request. A production broker should
  not forward unqualified auxiliary endpoints.
- Even with smart permissions and `--no-ptc`, the main request advertises tool
  schemas, including a task tool naming the Explore and Verifier roles.
  This is evidence of availability in the advertised interface, not execution
  of either agent or a permission guarantee. The mock emits no tool calls.
  Treat fresh investigative and verification contexts as workflow separation,
  not confinement. An actual subagent run requires separate qualification and a
  shared global request/admission budget.

The fixture sends only generated synthetic metadata and fake responses.
No real provider, credential, corpus or review queue is involved. The mock
runs entirely within the isolated namespace, not through the separate host
socket fixture. Those two proofs do not establish production inference
transport, credential provisioning, output acceptance, isolation of arbitrary
vendor binaries, or public findings. The existing model plan remains disabled.
