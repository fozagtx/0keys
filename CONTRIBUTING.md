# Contributing

## Setting up

You need Rust 1.100, a C compiler and `curl`, on Linux. You do not need KVM or a Virtax cluster.

```sh
cargo test
cargo fmt
cargo clippy --all-targets -- -D warnings
```

CI runs these three and a release build.

## Finding your way

The README's [technical breakdown](README.md#technical-breakdown) follows one request through the code and lists what
each file holds. `cargo doc --open` has the rest. Start from the file the change belongs to:

- A new kind of rule or check: `src/policy.rs`. It only judges, and knows nothing of connections.
- How requests are read or sent: `src/proxy.rs`.
- Any call to Virtax: `src/virtax_ctrl.rs`, and nowhere else.
- A new option or subcommand: `src/main.rs` for the command line, `src/commands/` for what it does.

## The tests

**Unit tests** are at the end of each file.

**End-to-end tests** are in `tests/end_to_end.rs`. They run the real binary, gateway and `curl` against `tests/fake`, a
cluster made of Virtax's own wire types. A "VM" there is a local process whose `curl` calls from an address of
its own, so the tests see real connections, TLS and headers.

**The real thing** is `scripts/demo.sh`, on a Virtax cluster. Only it can show that Virtax lets nothing out past the
gateway, or that a live machine is paused and captured. Run it when you change `src/virtax_ctrl.rs` or move to another
Virtax version, and say in the pull request whether you did.

## What a change must keep

1. No real credential reaches a sandbox, a log, an error message or a command's output. Secrets travel as
   `broker::Secret`, and every `expose()` needs a reason.
2. What cannot be judged is refused: a worker that does not answer, a tunnel that is not TLS, a path that reads two ways.
3. What goes out is logged before it goes out.
4. A frozen machine stays cut off, whatever else fails.
5. Every sandbox's egress is said outright as `Egress::Nothing`. A fork left unsaid takes what its point had.

A change to one of these comes with a test that fails without it.

## Virtax versions

The `virtax` crates are pinned to one exact version, since the fake cluster and the host service protocol follow it.
Move all four together in `Cargo.toml`, then run the demo.

## Pull requests

Keep each to one thing, and say what it changes for someone who runs 0keys. Contributions are under Apache-2.0.
