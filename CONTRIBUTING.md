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

Unit tests are at the bottom of each source file.

End-to-end tests are in `tests/end_to_end.rs`. They run the real binary, gateway and `curl` against `tests/fake`, which
implements the Virtax API with its own protobuf types. A "VM" there is a local process with its own loopback address.

These tests can't verify Virtax's network isolation or live capture. If you change `src/virtax_ctrl.rs` or the Virtax
version, run `scripts/demo.sh` on a real cluster and mention the result in your pull request.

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
