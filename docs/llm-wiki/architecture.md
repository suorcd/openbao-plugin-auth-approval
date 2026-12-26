# Architecture

This page describes the current repository.
It also names the planned `cmd-proxyd` boundary.
The OpenBao plugin is an optional provider adapter for `cmd-proxyd`.
See [diagrams.md](diagrams.md) for Mermaid JS views.

## Current components

### OpenBao plugin

The plugin is a Go auth backend in `plugin/`.
OpenBao loads it as `cmd/openbao-plugin-auth-approval/`.
It registers one mount path such as `auth/approval/`.

The plugin does these jobs:

- It checks login requests and caller limits.
- It authenticates enrolled agent tokens when needed.
- It resolves scopes, policies, lifetime, and use limits.
- It sends approval prompts through a notifier.
- It verifies callback, review, and poll capability tokens.
- It rechecks token controls before a token mint.
- It returns `logical.Auth` to OpenBao after approval.

The plugin stores config, agents, and scopes in OpenBao storage.
Storage entries are seal wrapped where the seal supports it.
Pending requests live in the memory of one active node.
A reload, seal, or step-down cancels waiting requests.

### Notifier providers

The notifier registry is in `plugin/notifier.go`.
Two providers ship in the alpha release:

- `ntfy` posts a JSON message to an ntfy topic.
- `webhook` posts a JSON payload to an HTTP endpoint.

Providers are factories behind one interface.
The backend builds one cached outbound HTTP client from config.
Secret config keys are write-only and read back as `*_set` booleans.
Notifier URLs require HTTPS except on a loopback IP.

### Client helpers

`cmd/bao-approval-helper/` provides these subcommands:

- `kubectl` gets a short-lived Kubernetes credential.
- `priv` approves and runs one command as root through doas.
- `ssh` approves, signs one ephemeral key, and runs one ssh command.

Root and priv use a fixed root-owned config path.
Agent users may select a config path for `kubectl` and `ssh`.
The `priv` path opens the executable before approval and execs it by fd.

### MCP proxy

`cmd/bao-approval-mcp/` is a standalone MCP server.
It maps one bearer credential to one enrolled agent.
It asks the plugin for approval with `request_approval`.
It polls with `poll_approval`.
It reads one approved path with `read_secret`.
The issued token stays inside the proxy.
The agent receives only a handle and a result or error.

The current executor is `inProcessExecutor`.
It calls OpenBao from the proxy process.
`executor.go` also holds a minion Job manifest template and catalog types.
No code creates Jobs, dispatches commands, or manages a minion pool yet.

### MCP proxy deployment

`deploy/k3s/bao-approval-mcp.yaml` has a Deployment, Service, and NetworkPolicy.
It runs as uid 65534.
The pod sets `fsGroup: 65534`.
The secret volume uses mode 0440.
`deploy/k3s/minion/` holds template manifests for one-shot Jobs.
Those manifests are examples only and no live cluster has verified them.

### NixOS module

`nix/module.nix` installs the helper binary and two config files.
The priv config is mode 0400 and root-owned.
The agent config is mode 0444 and root-owned.
It adds doas rules for the two helper paths.
It warns that Nix store sources are world-readable.
Secrets belong in `/run/secrets` through sops-nix or agenix.

## Storage and paths

OpenBao storage keys:

- `config`: mount config.
- `agents/<name>`: enrolled agent record.
- `scopes/<name>`: scope profile.

Unauthenticated plugin paths:

- `login`
- `callback`
- `review/*`
- `poll`

Root or sudo paths:

- `config`
- `agents*`
- `scopes*`
- `pending*`

## Build and release

The flake builds the plugin, helper, MCP proxy, and proxy image.
The dev shell pins Go 1.27.5 through the locked nixpkgs input.
The test workflow runs build, vet, race tests, govulncheck, root helper tests, and `nix build`.
The release workflow runs tests before GoReleaser.
It signs `checksums.txt` with keyless cosign and uploads the bundle.
GoReleaser builds three binaries: plugin, helper, and MCP proxy.
`scripts/cross-build.sh` builds all three for Linux and Darwin on amd64 and arm64.

## Code map

| Path | Responsibility |
| --- | --- |
| `plugin/backend.go` | Backend state, paths, config defaults. |
| `plugin/path_login.go` | Login, callback, poll, recheck, token template. |
| `plugin/pending.go` | Pending store, decisions, capability tokens, poll results. |
| `plugin/enrollment.go` | Agent records and enrollment auth. |
| `plugin/scopes.go` | Scope profiles and validation. |
| `plugin/path_config.go` | Mount config read and write. |
| `plugin/review.go` | HTML review page and confirmation page. |
| `plugin/request.go` | Sanitization, prompt rendering, size cap. |
| `plugin/claims.go` | Claim validation. |
| `plugin/notifier*.go` | Provider registry, ntfy, webhook. |
| `plugin/httpclient.go` | Cached outbound HTTP client. |
| `plugin/ratelimit.go` | Source token bucket with oldest-bucket eviction. |
| `plugin/secrets.go` | Secret key redaction and merge rules. |
| `plugin/bind.go` | `bind_to_source` to `BoundCIDRs`. |
| `plugin/path_pending.go` | Admin pending list and cancel. |
| `cmd/bao-approval-helper/main.go` | Helper CLI, checks, claims, SSH. |
| `cmd/bao-approval-helper/priv_linux.go` | Root command binding and fd exec. |
| `cmd/bao-approval-mcp/main.go` | MCP server, agents, handles, tools. |
| `cmd/bao-approval-mcp/executor.go` | Executor interface, catalog, Job template. |

## Current limits

- Pending state is in the memory of one node.
- The notification channel is the approver.
- Claims are information, not a control.
- The MCP proxy holds all enrollment tokens.
- The minion executor is a template only.
- The current MCP executor runs in the proxy process.
- The repository split is planned but not started.
