# 0keys

[![ci](https://github.com/fozagtx/0keys/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/fozagtx/0keys/actions/workflows/ci.yml)
[![image](https://github.com/fozagtx/0keys/actions/workflows/image.yml/badge.svg?branch=main)](https://github.com/fozagtx/0keys/actions/workflows/image.yml)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Unattended remote agents hold zero raw credentials. Every external call goes through a gateway with a short-lived,
scoped machine identity.

0keys runs AI coding agents in [Virtax](https://github.com/boxd-sh/virtax) microVMs. The VM only ever sees placeholder
API keys. All of its traffic goes through a gateway on the host, which checks each request against a policy and swaps in
the real key. If an agent breaks the policy, the gateway blocks the request, pauses the VM and snapshots it for
inspection.

```sh
zerokeys run --policy policy.yaml --name agent-1 -- <your agent> "fix the failing test"
```

Everything in this repository was built during the Virtax Holiday Hackathon.

[Architecture](#architecture) · [How it works](#how-it-works) · [Requirements](#requirements) ·
[Set up Virtax](#set-up-virtax) · [Quickstart](#quickstart) · [Commands](#commands) · [Policy](#policy) · [Audit log](#audit-log) ·
[Limitations](#limitations) · [Troubleshooting](#troubleshooting) · [Contributing](#contributing)

## Architecture

```mermaid
flowchart LR
  subgraph server["Virtax server"]
    subgraph vm["microVM on its own network"]
      agent["agent<br/>MY_API_KEY=zerokeys-placeholder"]
    end
    subgraph gateway["0keys gateway, a Virtax host service"]
      who["identity<br/>WhoIs, registered, lease, not frozen"] --> policy["policy<br/>host, method, path"]
      policy -->|allow| broker["broker<br/>injects the real key"]
      policy -->|freeze| freeze["freeze<br/>pause, then capture"]
    end
    store[("Virtax secret store")] --> broker
    policy --> log[("audit.jsonl")]
    freeze --> point[("forensic point")]
  end
  agent -->|"TLS, 0keys CA"| who
  broker -->|"TLS, public CAs"| api["any API you add"]
  agent -.-x|"blocked by Virtax"| net["internet, public DNS"]
```

| Virtax feature | How 0keys uses it |
| --- | --- |
| Points and forks | `init` snapshots one warm VM. Each `run` forks it with its own copy of the disk |
| Networks and egress rules | Each sandbox gets its own network with egress set to `Nothing` |
| Host services | The gateway runs as one, at `10.64.255.200:8080`. It is the only thing a sandbox can reach |
| `WhoIs` | Maps a source address to a machine ID, so the guest never has to prove who it is |
| Secret store | Holds the provider keys, the CA private key and the admin token |
| Pause and live capture | Freezes a VM that breaks the policy |

Compared with handing a sandbox a short-lived token, there is no token to steal: the key depends on which VM is calling.
Compared with killing a misbehaving sandbox, its memory and disk are kept and can be forked later.

## How it works

### Request path

```mermaid
sequenceDiagram
  participant A as Agent in the VM
  participant G as 0keys gateway
  participant W as Virtax worker
  participant U as Your API
  A->>G: CONNECT api host:443
  G->>W: WhoIs(source address)
  W-->>G: machine ID
  Note over G: registered? not frozen? lease still good?
  G-->>A: 200, then TLS with a certificate for that host
  A->>G: request with zerokeys-placeholder
  Note over G: policy on host, method and path
  Note over G: placeholder replaced, audit event written
  G->>U: request with the real key
  U-->>G: answer, streamed
  G-->>A: answer, streamed
```

1. The guest's `HTTPS_PROXY` points to the gateway. Connections from unregistered addresses get `403`.
2. The gateway asks the Virtax worker which machine owns the source address. It checks that the machine is registered, not
   frozen and within its lease on every request, including on connections that are already open.
3. It terminates TLS with a certificate signed by the 0keys CA, which the VM template trusts. HTTP/1.1 and HTTP/2 both
   work. Tunnels that don't carry TLS count as a violation.
4. The `Host` header must match the `CONNECT` target.
5. The first policy rule that matches the host, method and path decides.
6. On `allow`, the gateway removes the guest's auth header and adds the real one.
7. It writes the audit event before sending the request. The event has the credential's name, never its value.
8. It verifies the upstream certificate against public CAs. Private, loopback and link-local addresses are refused after
   DNS resolution, so an allowed hostname can't be pointed at a metadata service.

### Identity

`zerokeys run` registers the VM's machine ID, address and policy with the gateway, which confirms the address with the
worker. The registration is a 2-minute lease that `run` renews every 30 seconds.

| Event | Result |
| --- | --- |
| `run` exits | The sandbox is unregistered and deleted |
| `run` is killed or loses its connection | The lease expires within 2 minutes, and requests get `403` (`identity_expired`) |
| The policy is violated | The identity is frozen permanently, including across gateway restarts |
| The VM is deleted some other way | The gateway drops it within about 30 seconds |

The admin API listens on the port above the gateway's. It requires a token and rejects any caller that is a VM.

### Freeze

1. The request gets `403` with `{"error":"0keys: policy violation, sandbox frozen"}`.
2. The gateway blocks all further traffic from that VM.
3. The VM is paused, then captured as `forensic-<machine>-<timestamp>`. Pausing first means nothing runs between the
   violation and the snapshot.
4. The point ID is logged, and `run` exits with code 42.

Concurrent violations cause one freeze. Failed control plane calls are retried up to six times while the VM stays blocked.
If a VM can't be paused, it is captured while running and then stopped.

### Source layout

| Path | Contents |
| --- | --- |
| [`src/proxy.rs`](src/proxy.rs) | Gateway: `CONNECT`, TLS, request checks, forwarding |
| [`src/identity.rs`](src/identity.rs) | `WhoIs` lookups, sandbox registry, leases |
| [`src/policy.rs`](src/policy.rs) | Policy parsing, validation and matching |
| [`src/broker.rs`](src/broker.rs) | Credential storage and injection |
| [`src/freeze.rs`](src/freeze.rs) | Pausing and capturing after a violation, with retries |
| [`src/audit.rs`](src/audit.rs) | Audit log and live event feed |
| [`src/admin.rs`](src/admin.rs) | API between the CLI and the gateway |
| [`src/virtax_ctrl.rs`](src/virtax_ctrl.rs) | All Virtax SDK calls |
| [`src/config.rs`](src/config.rs) | `~/.zerokeys`, CA and certificates |
| [`src/commands/`](src/commands) | One file per subcommand |
| [`tests/`](tests) | Tests that call through the real gateway with `curl` |

## Requirements

- Linux with KVM and kernel 6.17 or newer
- [Virtax](https://github.com/boxd-sh/virtax) on that one server. See [Set up Virtax](#set-up-virtax)
- A key for the API your agent uses. It is the only key you have to get yourself
- Rust 1.100 and a C compiler to build, and `jq` for the commands `inspect` prints

The published gateway image is x86-64 only. On arm64, build the `Dockerfile` and pass your image to `init` with
`--proxy-image`. 0keys is built against version 0.1.29 of the `virtax` crate.

## Set up Virtax

Virtax is software that you install on a Linux server. It runs the microVMs, and 0keys runs on top of it. Follow
[Try Virtax on one server](https://docs.virtax.dev/setup/install/one-server). 0keys is built for release 0.1.29, so set
`version = "0.1.29"` in `cluster.toml`.

**You don't sign up for a Virtax API key.** `virtax-install up` creates one on your server and saves it in
`.virtax-state/api-key`, next to `cluster.toml`. 0keys uses it to start, pause and capture VMs. In the directory with
`cluster.toml`, run:

```sh
export VIRTAX_API=<the server's IP address>
export VIRTAX_API_KEY="$(cat .virtax-state/api-key)"
vx node list
```

The worker should be `alive`. The sandboxes never get this key.

A [boxd](https://boxd.sh) machine can be the server. A boxd API key is a different key: it manages the machines you rent,
and 0keys doesn't use it. Two things to know on a boxd machine:

- No SSH server runs inside it, and `virtax-install` connects over SSH. Install and start `openssh-server` first.
- Docker is installed and drops forwarded traffic. Let the VMs' network through:

  ```sh
  sudo iptables -I DOCKER-USER -s 10.64.0.0/10 -j ACCEPT
  sudo iptables -I DOCKER-USER -d 10.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ```

## Quickstart

Run these on the Virtax server, with `VIRTAX_API` and `VIRTAX_API_KEY` set as above.

```sh
cargo build --release && sudo install target/release/zerokeys /usr/local/bin/
```

Add the API your agent uses. Any API that takes its key in a header works. Give the name of the variable that holds your
key, not the key itself:

```sh
export SERV_API_KEY=...
zerokeys add https://inference-api.openserv.ai/v1 SERV_API_KEY
```

Create the CA, secret store, network and VM template. The image needs `sh` and your agent, since a sandbox can only
download what the policy allows.

```sh
zerokeys init --image docker.io/library/node:22-bookworm --policy policy.yaml
```

Add the gateway to your cluster. On a single node, stop or hibernate running VMs first. If you run `init` again, replace
the existing entry instead of appending a second one.

```sh
cat ~/.zerokeys/host-service.toml >> cluster.toml
virtax-install up cluster.toml
```

Run something. Policy decisions are printed as they happen, and `-t` allocates a terminal.

```sh
zerokeys run --policy policy.yaml --name agent-1 -- curl -sS https://inference-api.openserv.ai/v1/models
zerokeys run --policy policy.yaml --name agent-2 -t -- bash
```

`run` returns the command's exit code and deletes the sandbox, or returns 42 and keeps it if it was frozen. It has to
keep running for the agent to have access, so use `tmux` or `systemd-run` for unattended jobs.

Review what happened:

```sh
zerokeys audit --follow
zerokeys inspect <point-id>
```

### Demo

`scripts/demo.sh` checks four things on a real cluster and exits with an error if any fails:

1. `env` inside the VM shows no real keys.
2. An allowed request to a real API succeeds with an injected key.
3. Direct connections that skip the gateway fail.
4. `curl https://example.com/steal` is blocked, logged and freezes the VM.

It takes the API to use: a URL that answers `GET` with 200 only when the key is valid, and the name of the variable with
your key. This one uses [OpenServ](https://console.openserv.ai/docs), whose list of models is free. Set `VIRTAX_API` and
`VIRTAX_API_KEY` as in [Set up Virtax](#set-up-virtax), then:

```sh
export SERV_API_KEY=...
scripts/demo.sh https://inference-api.openserv.ai/v1/models SERV_API_KEY   # setup, then add the gateway to cluster.toml
scripts/demo.sh https://inference-api.openserv.ai/v1/models SERV_API_KEY   # the four checks
```

## Commands

| Command | Description |
| --- | --- |
| `zerokeys add <url> <KEY_VARIABLE>` | Allow an API in the policy, with your own key |
| `zerokeys init --image <image>` | Set up the CA, secrets, network and VM template |
| `zerokeys run --name <name> -- <command>` | Run a command in a new sandbox |
| `zerokeys audit [--machine <id>] [--follow] [--json]` | Show the audit log |
| `zerokeys inspect <point-id>` | Show a violation and the `vx` commands to fork the frozen VM |
| `zerokeys proxy --listen <address>` | Run the gateway. Normally started by the Virtax worker |

Use `--help` for all options.

| Variable | Used by | Description |
| --- | --- | --- |
| `VIRTAX_API`, `VIRTAX_API_KEY` | all except `add` and `audit` | Your server's address and the key `virtax-install` made. See [Set up Virtax](#set-up-virtax) |
| The `env` names in your policy | `init` | Provider keys to put in the secret store |
| `ZEROKEYS_HOME` | all | Data directory, default `~/.zerokeys` |
| `ZEROKEYS_LOG` | all | Log filter, for example `zerokeys=debug` |

## Policy

See [`policy.example.yaml`](policy.example.yaml). Rules are checked in order and the first match wins. `default_action`
applies when nothing matches.

| Action | Effect |
| --- | --- |
| `allow` | Forward the request, with the key from `inject_credential` if set |
| `deny` | Return `403` |
| `freeze` | Return `403` and freeze the VM |

- `host` is an exact name or a wildcard such as `*.example.com`.
- `paths` are globs, and `*` also matches `/`.
- `ports` is optional and defaults to the scheme's port.
- `allow_private: true` is required to reach private addresses.
- Keys are never sent over plain HTTP, and `inject_credential` can't be used with `host: "*"`.
- Ambiguous paths such as `/a/%2e%2e/b` are never allowed.

### Add any API

```sh
zerokeys add https://inference-api.openserv.ai/v1 SERV_API_KEY
zerokeys add https://<host>/<path> MY_API_KEY --header x-api-key --methods POST
```

This allows the methods you give, `GET` and `POST` by default, on that path and everything below it. Keys go in
`Authorization: Bearer` unless you give another `--header` or `--prefix`. Edit the policy to narrow it further.

Then set the variable, run `zerokeys init` again and replace the gateway's entry in `cluster.toml`. In the sandbox, the
variable holds a placeholder, so SDKs that read it work unchanged.

Each `run` uses the policy it was given. The gateway only has the keys that were set when `init` ran, so run `init` again
after adding a credential.

## Audit log

The log is JSON Lines at `/var/lib/virtax/services/host/zerokeys/data/audit.jsonl`. `zerokeys audit` reads it through the
gateway.

| Field | Contents |
| --- | --- |
| `timestamp` | UTC time of the event |
| `event` | `request` or `freeze` |
| `machine_id`, `peer_ip` | The VM that made the request |
| `method`, `host`, `path` | The request, without its query string |
| `decision` | `allow`, `deny` or `freeze` |
| `matched_rule` | The policy rule that decided, `default_action`, or a built-in check such as `identity_expired` |
| `credential_injected` | The credential's name, never its value |
| `forensic_point_id` | The snapshot, on `freeze` events |
| `reason` | Extra detail, when there is any |

A violation writes two events: the blocked request, then an `"event":"freeze"` entry with the `forensic_point_id`. Query
strings and credential values are not logged.

## Limitations

0keys has not had a security audit. See [SECURITY.md](SECURITY.md) for the threat model.

- The gateway holds your Virtax API key so it can pause and capture VMs. Create a separate key for it.
- Agents can still misuse what the policy allows, for example by putting private code in a prompt. An upstream that echoes
  request headers would reveal the key.
- DNS lookups are blocked by Virtax, so they don't appear in the audit log.
- WebSockets and other protocol upgrades are not supported.
- Programs that ship their own CA list will fail. The system store, OpenSSL, curl, Python `requests`, git and Node are
  set up by `init`.
- The lease is checked when a request starts. A response that is already streaming will finish.
- Multi-node clusters are not supported, because each worker would have its own gateway and log.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `the 0keys proxy does not answer` | Run the command on the Virtax server. Check that the entry is in `cluster.toml` and that you ran `virtax-install up`. Gateway log: `/var/lib/virtax/services/host/zerokeys/log` |
| The gateway doesn't start | Check that the worker can pull the image and that every secret in the entry exists |
| `credential ... is not set up on the host` | Set the key, run `init` again and replace the `cluster.toml` entry |
| `the guest did not finish TLS` in the gateway log | The program ignores the system CA store. Point it to `/usr/local/share/ca-certificates/zerokeys-ca.crt` |
| `identity_expired` | The `zerokeys run` process for that sandbox has exited |
| A legitimate agent gets frozen | Find the request with `zerokeys audit` and add an `allow` or `deny` rule for it |

## Contributing

`cargo test` needs Rust, a C compiler and `curl`. It runs the real gateway and calls through it with `curl`. With
`SERV_API_KEY` set, one more test calls the real OpenServ API to check that the key is injected. Nothing is mocked, so
everything that involves a VM is only tested by `scripts/demo.sh`, on a real Virtax cluster.

See [CONTRIBUTING.md](CONTRIBUTING.md) to get started and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[Apache-2.0](LICENSE)
