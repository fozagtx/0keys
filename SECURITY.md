# Security

## Reporting a vulnerability

Please don't open a public issue. Use **Report a vulnerability** on the repository's Security tab, and include the
version, the policy and the impact. A failing test in `tests/gateway.rs` is very helpful.

Only the latest version on `main` is supported.

## Threat model

The agent and everything else in its VM are treated as hostile, including root in the guest.

| Attack | Mitigation |
| --- | --- |
| Reading keys from the environment, disk or memory | Real keys are never in the VM |
| Bypassing the gateway | VM egress is set to `Nothing`, enforced by Virtax |
| Impersonating another VM | The Virtax worker identifies callers by address |
| Keeping access after the run ends | The identity is a 2-minute lease that only the runner can renew |
| Reaching another host through an allowed one | `Host` must match `CONNECT`, and private addresses are refused after DNS |
| Disguising a path | Ambiguous paths are never allowed |
| Calling the admin API from a VM | Rejected, even with a valid token |
| Terminal injection through logged values | Control characters are escaped |

## Out of scope

- Misuse of requests the policy allows
- Attackers with root on the host, control of Virtax, the Virtax API key or the admin token
- VM escapes in Virtax or KVM
- Upstreams that echo credentials back in their responses
- Side channels between VMs on the same host

## Where secrets are stored

| Secret | Location |
| --- | --- |
| Provider keys, Virtax API key | Virtax secret store and gateway memory |
| CA private key, admin token | The same, plus `~/.zerokeys` with owner-only permissions |

Only sandboxes trust the 0keys CA. Don't install it anywhere else.
