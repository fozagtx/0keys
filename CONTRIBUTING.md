# Contributing

## Setup

You need Linux, Rust 1.100, a C compiler and `curl`. KVM and a Virtax cluster are not required.

```sh
cargo test
cargo fmt
cargo clippy --all-targets -- -D warnings
```

CI runs the same checks plus a release build.

## Where things go

The README describes the [request path](README.md#request-path) and the [source layout](README.md#source-layout). Run
`cargo doc --open` for API docs.

- Policy rules and checks: `src/policy.rs`
- Request handling and forwarding: `src/proxy.rs`
- Virtax calls: `src/virtax_ctrl.rs` only
- CLI options: `src/main.rs`, with the implementation in `src/commands/`

## Tests

There are no mocks. Tests run real code against real services.

- **Unit tests** are at the bottom of each source file.
- **Gateway tests** are in `tests/gateway.rs`. They start the gateway with `policy.example.yaml` and call through it with
  `curl`.
- **The OpenServ test** checks credential injection against the real OpenServ API. Set `SERV_API_KEY` and use
  `cargo test -- --include-ignored`. CI runs it when the repository has that secret.
- **`scripts/demo.sh`** covers everything that needs a VM: `init`, `run`, `inspect`, network isolation, pausing and
  capturing. It needs a real Virtax cluster.

If you change `src/virtax_ctrl.rs`, `src/freeze.rs`, `src/commands/` or the Virtax version, run the demo and include its
output in your pull request.

## Security rules

Any change to these needs a test that fails without it:

1. Real credentials never reach a sandbox, log, error message or command output. Pass them as `broker::Secret`.
2. Fail closed. If the gateway can't identify the caller or parse the request, it refuses it.
3. Write the audit event before forwarding a request.
4. A frozen VM stays blocked, even if pausing or capturing it fails.
5. Always set `Egress::Nothing` explicitly. A fork otherwise inherits its point's egress rules.

## Updating Virtax

The four `virtax` crates are pinned to the same exact version. Update them together in `Cargo.toml`, then run the demo.

## Pull requests

Keep each pull request to one change and describe its effect for users. Contributions are licensed under Apache-2.0.
