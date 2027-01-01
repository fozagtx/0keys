# Security

## Reporting

Do not open an issue for a way around the gateway or a leaked credential. Use **Report a vulnerability** on the
repository's Security tab. Say which version, which policy, and what an agent could do with it. A failing test
against `tests/fake` is the best report there is.

Only the newest version on `main` is supported.

## What 0keys defends against

The agent, and everything that runs in its VM, is taken to be hostile. It may have root there.

| It tries to | What stops it |
| --- | --- |
| Read a key from its environment, disk or memory | No real key is ever in the VM |
| Go around the gateway | The VM's egress is `Nothing`. This rests on Virtax |
| Pass for another machine | The Virtax worker says who has an address, and not the caller |
| Go on after its run has ended | Its identity is a lease of 2 minutes that only the runner can renew |
| Reach another host through an allowed one | `Host` must match the `CONNECT`, and private addresses are refused after DNS |
| Hide a path from the policy | A path that can be read in two ways is never allowed |
| Register itself, or read the audit log | The admin API refuses every caller that is a machine, even with the token |
| Write to your terminal through the log | Control characters are escaped |
| Act on between its violation and its capture | It is cut off first, then paused, then captured |

## What it does not

- **Misuse within the policy.** An agent can do all that its rules allow, and send what it knows wherever it may write.
- **A hostile server or operator.** Root on the host, the Virtax control plane, and whoever holds `VIRTAX_API_KEY` or
  the admin token are trusted.
- **A break out of the microVM.** That is Virtax's and KVM's to prevent.
- **An upstream that gives the key away.** One that repeats request headers in its answer shows them to the agent.
- **Side channels** between VMs on one host.

## Where the secrets are

| Secret | Where it is |
| --- | --- |
| Provider keys, Virtax API key | Virtax's secret store, and the gateway's memory |
| The CA's private key, the admin token | The same, and `~/.zerokeys`, readable by its owner alone |

The CA is trusted only inside sandboxes. Do not add it to any other machine.
