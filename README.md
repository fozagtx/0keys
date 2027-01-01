# 0keys

[![ci](https://github.com/fozagtx/0keys/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fozagtx/0keys/actions/workflows/ci.yml)
[![image](https://github.com/fozagtx/0keys/actions/workflows/image.yml/badge.svg?branch=main)](https://github.com/fozagtx/0keys/actions/workflows/image.yml)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Unattended remote agents hold zero raw credentials. Every external call goes through a gateway with a short-lived,
scoped machine identity.**

0keys runs AI coding agents in [Virtax](https://github.com/boxd-sh/virtax) microVMs. An agent gets a whole machine to
work in and can call Anthropic, OpenAI or GitHub, but the keys are never in that machine: the gateway adds them, on the
host, to the requests a policy allows. An agent that breaks the policy is blocked, paused and captured, memory and all.

```sh
zerokeys run --policy policy.yaml --name agent-1 -- claude -p "fix the failing test"
```

> **Everything in this repository was built during the Virtax Holiday Hackathon.**

| The promise | What makes it true | Where it is checked |
| --- | --- | --- |
| **Zero raw credentials** | The VM's variables hold `zerokeys-placeholder`. Real keys are in Virtax's secret store and the gateway's memory. `run --env` refuses a value that holds a real key | `an_agent_works_without_ever_holding_a_key`, demo 1 |
| **Every external call through the gateway** | Each sandbox's network has `Egress::Nothing`. A Virtax host service is the one thing a guest can still reach, and the gateway is one | demo 3, which needs a real cluster |
| **Short-lived** identity | An identity is a lease of 2 minutes that `zerokeys run` renews while it watches the agent. When `run` ends or dies, so does the identity | `an_identity_holds_while_the_agent_is_watched_and_no_longer` |
| **Scoped** identity | It is good for the hosts, methods and paths of that sandbox's own policy, and nothing else | `policy::tests`, demo 2 and 4 |
| **Machine** identity | The worker says which VM an address belongs to. The guest holds no token that could be stolen or replayed | `who_is_no_registered_sandbox_gets_nothing` |

**Contents:** [Architecture](#architecture) · [Technical breakdown](#technical-breakdown) ·
[What is new](#what-is-new) · [What you need](#what-you-need) · [Quickstart](#quickstart) · [Commands](#commands) ·
[The policy](#the-policy) · [The audit log](#the-audit-log) · [Limits](#limits) ·
[When something fails](#when-something-fails) · [Contributing](#contributing)

## Architecture

```mermaid
flowchart LR
  subgraph server["Virtax server"]
    subgraph vm["microVM, on a network of its own"]
      agent["agent<br/>ANTHROPIC_API_KEY=zerokeys-placeholder"]
    end
    subgraph gateway["0keys gateway, a Virtax host service"]
      who["identity<br/>WhoIs, registered, lease, not frozen"] --> policy["policy<br/>host, method, path"]
      policy -->|allow| broker["broker<br/>adds the real key"]
      policy -->|freeze| freeze["freeze<br/>pause, then capture"]
    end
    store[("Virtax secret store")] --> broker
    policy --> log[("audit.jsonl")]
    freeze --> point[("forensic point")]
  end
  agent -->|"TLS, trusted through the 0keys CA"| who
  broker -->|"TLS, checked as usual"| api["api.anthropic.com<br/>api.github.com"]
  agent -.-x|"dropped by Virtax"| net["internet, outside DNS"]
```

| Virtax feature | What 0keys does with it |
| --- | --- |
| Points and forks | `init` captures one warm machine. Every `run` is a fork of it, with its own copy of the disk |
| Networks and egress | Every sandbox has a network to itself, with nothing let out |
| Host services | The gateway is one, at `10.64.255.200:8080` |
| `WhoIs` on the worker's socket | Turns a caller's address into a machine id |
| Secret store | Holds the keys, the CA's private key and the admin token |
| Pause, live capture | Hold a violating machine still, then keep it as a point |

## Technical breakdown

### One request, step by step

```mermaid
sequenceDiagram
  participant A as Agent in the VM
  participant G as 0keys gateway
  participant W as Virtax worker
  participant U as api.anthropic.com
  A->>G: CONNECT api.anthropic.com:443
  G->>W: WhoIs(10.64.0.9)
  W-->>G: machine mch_7
  Note over G: registered? not frozen? lease still good?
  G-->>A: 200, then TLS with a certificate for that host
  A->>G: POST /v1/messages, x-api-key: zerokeys-placeholder
  Note over G: policy on host, method and path
  Note over G: placeholder replaced, audit event written
  G->>U: POST /v1/messages, x-api-key: the real key
  U-->>G: answer, streamed
  G-->>A: answer, streamed
```

1. **Connect.** The guest's `HTTPS_PROXY` leads to the gateway. An address that is no registered machine gets `403`.
2. **Identify.** The machine is asked of the worker, once for each connection. Its registration, freeze and lease are
   looked at again on *every request*, so a connection kept open gains nothing.
3. **Open the TLS.** The gateway ends the guest's TLS with a certificate made for that host by the 0keys CA, which `init`
   made and the template trusts. HTTP/1.1 and HTTP/2 are spoken inside. What is not TLS is a violation, as it
   cannot be judged.
4. **Check the names.** The request's `Host` must be the host of its `CONNECT`. Otherwise a request could be judged as
   one host and routed as another.
5. **Judge.** The first rule that matches host, method and path decides.
6. **Inject.** The guest's own header of that name is taken out, and the real key put in.
7. **Record.** The audit event is written before anything is sent. It names the credential and never holds it.
8. **Send.** The upstream's certificate is checked against the public CAs. An address that is private, loopback or
   link-local is refused after the name is resolved, so an allowed name cannot lead to a metadata service.

### The life of an identity

| Moment | What happens |
| --- | --- |
| `run` forks the sandbox | `POST /v1/machines` registers machine id, address and policy. The worker must agree that the machine has the address |
| `run` watches | The lease is renewed every 30 seconds |
| `run` ends | The sandbox is unregistered and removed |
| `run` is killed, or its connection is lost | The lease ends within 2 minutes. Requests get `403`, logged as `identity_expired` |
| A violation | The identity is frozen at once. It cannot be renewed or registered again, even after the gateway restarts |
| The VM is removed by other means | The gateway drops it within about 30 seconds, as its address may go to another machine |

The admin API that registers sandboxes is on the port after the gateway's. It wants a token, and refuses every caller the
worker knows as a machine, whatever token it has.

### What a freeze does

1. The request gets `403` with `{"error":"0keys: policy violation — sandbox frozen"}`, and is logged.
2. The identity is frozen, so nothing more of that machine is let through.
3. The machine is **paused**, then **captured** as `forensic-<machine>-<time>`, with the violation in the point's labels.
   Paused first, it runs nothing between the violation and the capture.
4. A `freeze` event with the point's id is logged, and `run` ends with exit code 42.

Any number of violations at once make one freeze. A control plane that does not answer is asked again, up to six times,
while the machine stays cut off. A machine that cannot be paused is captured running and then stopped.

### The code

| File | What it holds |
| --- | --- |
| [`src/proxy.rs`](src/proxy.rs) | The gateway: `CONNECT`, TLS, judging, sending on |
| [`src/identity.rs`](src/identity.rs) | `WhoIs`, the registry of sandboxes, leases |
| [`src/policy.rs`](src/policy.rs) | `policy.yaml`: parsing, checking, matching |
| [`src/broker.rs`](src/broker.rs) | Real keys, and putting them into requests. The type that holds one cannot be printed |
| [`src/freeze.rs`](src/freeze.rs) | One freeze for each machine, with retries |
| [`src/audit.rs`](src/audit.rs) | `audit.jsonl` and the live feed |
| [`src/admin.rs`](src/admin.rs) | The API between the CLI and the gateway |
| [`src/virtax_ctrl.rs`](src/virtax_ctrl.rs) | Every call to Virtax: template, fork, exec, pause, capture |
| [`src/config.rs`](src/config.rs) | `~/.zerokeys`, the CA and the certificates it signs |
| [`src/commands/`](src/commands) | `init`, `proxy`, `run`, `audit`, `inspect`: one file for each |
| [`tests/`](tests) | The end-to-end tests and the fake cluster they run on |

It is one static Rust binary with no `unsafe` code of its own. The gateway is the same program, started as `zerokeys proxy`.

## What is new

- **Nothing to steal.** Giving a sandbox a short-lived token still gives it a token. Here the machine itself is the
  credential, and it is worth nothing anywhere else.
- **A violation leaves evidence.** The usual sandbox kills the process. 0keys keeps the agent's memory and disk as they
  were, and you can fork that moment as often as you like, with no way out.
- **Policy on HTTP, not on addresses.** `POST api.anthropic.com/v1/messages` can be allowed while every other path of
  the same host is not.

## What you need

- A Linux server with KVM, kernel 6.17 or newer, and a running [Virtax](https://github.com/boxd-sh/virtax) cluster.
  0keys is for a **single-node** cluster: on several workers, each would have a gateway and an audit log of its own.
- `VIRTAX_API` and `VIRTAX_API_KEY` set, as for `vx`, and your `cluster.toml` with `virtax-install`.
- Rust 1.100 and a C compiler to build. `jq` for the commands that `inspect` prints.
- An x86-64 server for the published image. For arm64, build the `Dockerfile` there and give `init` your
  `--proxy-image`.

It is built against the `virtax` crate 0.1.29.

## Quickstart

Run all of this on the cluster's server, as the gateway's admin API is on an address of the worker.

```sh
cargo build --release && sudo install target/release/zerokeys /usr/local/bin/
cp policy.example.yaml policy.yaml
export ANTHROPIC_API_KEY=... GITHUB_TOKEN=...   # the real ones, for init alone
```

**1. Set up.** This makes the CA, the secret store, a locked-down network and the warm template.

```sh
zerokeys init --image docker.io/library/node:22-bookworm --policy policy.yaml
```

The image needs `sh`, and whatever your agent needs: bake the agent in, as a sandbox can only download what the policy
allows.

**2. Start the gateway.** `init` wrote its entry for your cluster file. It holds no secrets, only their names.

```sh
cat ~/.zerokeys/host-service.toml >> cluster.toml
virtax-install up cluster.toml
```

On a single node, stop or hibernate its machines before `up`. If you run `init` again, replace the entry rather
than adding a second one.

**3. Run an agent.** What the policy decides is shown live. `-t` gives the agent a terminal.

```sh
zerokeys run --policy policy.yaml --name agent-1 -- curl -sS https://api.github.com/user
zerokeys run --policy policy.yaml --name agent-2 -t -- bash
```

`run` has to stay up for the agent to keep its access. For an agent nobody watches, start it under `tmux`, `nohup` or
`systemd-run` on the server.

`run` ends with the command's own exit code and removes the sandbox. When the sandbox was frozen it ends with **42** and
keeps it.

**4. Look back.**

```sh
zerokeys audit --follow
zerokeys audit --machine <machine-id> --json
zerokeys inspect <point-id>     # the violation, and the vx commands to fork the frozen VM offline
```

### The demo

`scripts/demo.sh` proves four things on your cluster, and fails loudly when one does not hold:

1. `env` in the VM shows no real key.
2. An allowed request to GitHub succeeds, with a key the VM never had.
3. A direct connection to an outside address, or to a name, fails.
4. `curl https://example.com/steal` is blocked, logged, and freezes the VM into a forensic point.

```sh
export VIRTAX_API=... VIRTAX_API_KEY=... GITHUB_TOKEN=...
scripts/demo.sh     # sets up, and stops for step 2 above
scripts/demo.sh     # the four proofs
```

## Commands

| Command | What it does |
| --- | --- |
| `zerokeys init --image <image>` | Makes the CA, the secret store, the network and the warm template. Writes the gateway's entry for `cluster.toml` |
| `zerokeys run --name <name> -- <command>` | Runs a command in a fresh sandbox and shows what the policy decides |
| `zerokeys audit [--machine <id>] [--follow] [--json]` | Shows the audit log |
| `zerokeys inspect <point-id>` | Shows why a sandbox was frozen, and how to fork it |
| `zerokeys proxy --listen <address>` | Serves the gateway. The Virtax worker starts this for you |

`--help` on each lists its options.

| Variable | Read by | What it is |
| --- | --- | --- |
| `VIRTAX_API`, `VIRTAX_API_KEY` | all but `audit` | The cluster, as for `vx` |
| What `env:` names in the policy | `init` | The real keys, put into the secret store |
| `ZEROKEYS_HOME` | all | Where 0keys keeps its files, in place of `~/.zerokeys` |
| `ZEROKEYS_LOG` | all | What is logged to stderr, such as `zerokeys=debug` |

## The policy

See [`policy.example.yaml`](policy.example.yaml). The first rule whose host, method and path match decides, and
`default_action` decides the rest.

| Action | What happens |
| --- | --- |
| `allow` | Sent on, with the key of `inject_credential` in place of whatever the guest sent |
| `deny` | `403`, and the agent goes on |
| `freeze` | `403`, the machine is cut off at once, paused and captured |

A host is exact or `*.example.com`. A path is a glob, and `*` in it crosses `/`. A rule may also name `ports`, and needs
`allow_private: true` to reach a private address. A key is never sent over plain HTTP, and a policy that would send one
to any host at all (`host: "*"`) is refused. Paths that could be read in two ways, such as `/a/%2e%2e/b`, are never allowed.

`run` sends its `--policy` along, and it holds for that sandbox. The gateway only has the keys `init` put in the store,
so run `init` again when you add a credential.

## The audit log

One JSON object per line, in the service's own directory: `/var/lib/virtax/services/host/zerokeys/data/audit.jsonl`.
`zerokeys audit` reads it through the gateway.

```json
{"timestamp":"2027-01-01T12:00:00Z","machine_id":"mch_1","peer_ip":"10.64.0.9","method":"POST","host":"api.anthropic.com","path":"/v1/messages","decision":"allow","matched_rule":"allow-anthropic-messages","credential_injected":"anthropic","forensic_point_id":null,"event":"request"}
```

A violation makes two: the request, written before anything else happens, and then `"event":"freeze"` with the
`forensic_point_id`. Query strings and credentials are never written.

## Limits

0keys has not been audited. Know these before you trust it. [SECURITY.md](SECURITY.md) has the threat model.

- **The gateway holds your Virtax API key**, as it pauses and captures machines. It is in the cluster's secret store and
  in the gateway's memory. Give `init` a key of its own rather than your personal one.
- **An allowed API can be misused within what is allowed.** If a rule lets an agent write to GitHub, it can write
  secrets of your *code* there. An upstream that repeats request headers in its answer would show the agent its key.
- **DNS lookups are refused and not logged.** Virtax's gateway answers them, so 0keys never sees them.
- **WebSockets and other upgrades are refused**, as what goes through one cannot be judged.
- **A program with its own list of CAs fails** rather than going around the gateway. `init` covers the system's trust store,
  OpenSSL, curl, Python's `requests`, git and Node.
- **An identity is checked when a request starts.** An answer that is already streaming is let finish.
- A forensic point holds the agent's memory. Nothing of yours is in it but what the agent was given to work on.

## When something fails

| What you see | What to do |
| --- | --- |
| `the 0keys proxy does not answer` | Run it on the cluster's server. Check that the entry is in `cluster.toml` and that `virtax-install up` was run after. The gateway's log is `/var/lib/virtax/services/host/zerokeys/log` |
| The gateway never starts | The image must be one the worker can fetch, and every secret the entry names must be in the store |
| `credential ... is not set up on the host` | The key was not set when `init` ran. Set it, run `init` again, and replace the entry |
| `the guest did not finish TLS` in the gateway's log | That program does not use the system's trust store. Give it `/usr/local/share/ca-certificates/zerokeys-ca.crt` |
| `403` with `identity_expired` in the log | The `zerokeys run` that started the sandbox is gone |
| An honest agent is frozen | `zerokeys audit` shows the request. Add a rule for it: `allow` if it needs it, `deny` if it does not |

## Contributing

`cargo test` needs only Rust, a C compiler and `curl`: the tests bring their own cluster.
[CONTRIBUTING.md](CONTRIBUTING.md) says how the tests are built, what they cannot show, and what a change needs. Report a
way around the gateway as [SECURITY.md](SECURITY.md) says, and not in an issue.

## License

[Apache-2.0](LICENSE)
