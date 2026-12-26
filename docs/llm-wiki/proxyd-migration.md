# proxyd migration decisions

This page records the changes behind the `proxyd` split and the reasons for them.

## What changed

- The OpenBao plugin repository moved to the `agent-proxyd` GitHub org.
- The repository name stays `openbao-plugin-auth-approval`.
- The plugin binary and plug-in name stay `openbao-plugin-auth-approval`.
- The new suite is `proxyd` in `agent-proxyd/proxyd`.
- The first service is `proxyd-cmd`, an approval-gated command proxy daemon.
- The worker name is `proxyd-minion`.
- The future general request service is `proxyd-request`.
- The MCP proxy migrated from `agent-proxyd/openbao-plugin-auth-approval` to `agent-proxyd/proxyd`.
- The new `proxyd` workspace is written in Rust with strict safety guardrails.
- The OpenBao plugin stays in Go because it uses the OpenBao Go SDK.
- The plugin remains MIT. `proxyd` uses AGPL-3.0-or-later with a CLA for a commercial option.
- One repository holds the `proxyd` workspace now. A service can move out later if a real boundary appears.
- The focused product scope is approval-gated command execution. Web search, arbitrary HTTP, and upstream MCP proxying wait for a future `proxyd-request` service.

## Why the plugin stays separate

The OpenBao plugin is a separate trust boundary.
It runs inside OpenBao and uses the OpenBao Go SDK.
It needs OpenBao storage, seal wrapping, auth mount paths, and plugin registration.
`proxyd-cmd` talks to it over HTTP only.
The plugin repo has no Kubernetes or executor dependency.
The plugin is optional for `proxyd`.
It can be used directly with the helper tools and NixOS module.
That keeps the plugin small and lets the proxy suite choose another provider.

## Why the org and suite names

`proxyd` was taken as a GitHub org.
`agent-proxyd` was free and keeps the agent context in the owner namespace.
The repo and product name stay short: `proxyd`.
Services use the `proxyd-*` family: `proxyd-cmd`, future `proxyd-request`, and `proxyd-minion`.
The plugin keeps its ecosystem-standard name.
`openbao-plugin-auth-approval` matches its auth plugin type, purpose, binary name, and OpenBao registration name.
Putting it under the org provides the suite association without a misleading `proxyd` prefix.

## Why Rust for proxyd

Rust gives a stronger compiler-enforced safety margin for an LLM-written security daemon.

- The handle state machine is typed. Unknown status values and invalid transitions are harder to write.
- Secret strings redact debug output and zeroize on drop.
- Config parsing rejects unknown fields.
- Ownership and `Send`/`Sync` help with shared handles, tokens, and async tasks.
- The workspace forbids unsafe code.
- Clippy denies `unwrap`, `expect`, panic, todo, and unimplemented in production code.
- The compiler catches many state and concurrency bugs before review and tests.

Go remains a good language for the plugin because OpenBao plugins use the Go SDK.
The HTTP boundary keeps the languages separate and avoids cross-language internals.

## Why focus on command execution

Command execution has a clear threat model.
The agent submits one typed command request.
The master holds tokens and credentials.
One short-lived minion runs one command.
The master bounds output, time, and cleanup.
The agent never sees a secret.

A general external request proxy has a wider surface.
Web search, arbitrary HTTP, and upstream MCP servers need separate allowlists, credential rules, network policies, and tests.
Putting them in `proxyd-cmd` too early would blur the threat model and the approval prompt.
A future `proxyd-request` service can reuse `proxyd-core` when that scope is real.

## Why one repository now

The master and minion share a security-critical protocol.
The core types, audit format, and credential handoff must change together.
One Rust workspace gives one test suite, one CI pipeline, and one context for LLM agents.
Separate repositories add version skew, duplicate CI, and cross-repo changes before there is an independent owner or release cycle.
Split a service later only if it needs a separate owner, release cadence, runtime, or trust boundary.

## License choice

The plugin stays MIT for simple use in the OpenBao ecosystem.
`proxyd` is AGPL-3.0-or-later.
The AGPL network clause fits a daemon that other agents and users reach over a network.
The CLA keeps the option for the owner to offer a commercial license and other terms.
The license must be set before the first external contribution.
After contributions arrive under AGPL without a CLA, relicensing needs contributor permission.

## Current status

- The new `agent-proxyd/proxyd` repository has the Rust workspace and the ported MCP proxy.
- The Rust port keeps the existing security tests for auth, paths, handles, rates, TLS, file modes, redirects, and cross-agent isolation.
- The plugin repository removed the old MCP proxy code and deployment manifests.
- The plugin repository still has the optional provider fixes #170, #171, #174, and #175.
- The next work is the provider-neutral core, a non-OpenBao provider path, the Job queue, the minion runtime, and the output audit policy.

See [proxyd-split-plan.md](proxyd-split-plan.md) for the detailed plan.
