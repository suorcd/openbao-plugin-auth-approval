# LLM wiki

This directory holds compact project context for LLM agents.
Read this page first.
When code and docs disagree, trust the code and update the docs.

## Repository scope

This repository contains the OpenBao approval plugin and its client tools.
The repository will split into two projects.
See [cmd-proxyd-split-plan.md](cmd-proxyd-split-plan.md) and issue #177.

- The OpenBao plugin project keeps the optional auth plugin, helpers, and NixOS module.
- The `cmd-proxyd` project owns the master, queue, minions, credential broker, provider interfaces, and MCP adapter.
- The OpenBao plugin is one optional approval and policy provider adapter. `cmd-proxyd` core must run without it.

## Pages

- [architecture.md](architecture.md): components, storage, deployment, and code map.
- [flows.md](flows.md): login, approval, review, poll, enrollment, scope, and notifier flows.
- [api-and-config.md](api-and-config.md): HTTP paths, config fields, MCP tools, and helper flags.
- [security.md](security.md): trust boundaries, controls, limits, and review rules.
- [diagrams.md](diagrams.md): Mermaid JS architecture and data flow diagrams.
- [cmd-proxyd-split-plan.md](cmd-proxyd-split-plan.md): target architecture and split plan.

## Source of truth

- Plugin code and tests: `plugin/`.
- Plugin binary: `cmd/openbao-plugin-auth-approval/`.
- Client helpers and tests: `cmd/bao-approval-helper/`.
- MCP proxy code and tests: `cmd/bao-approval-mcp/`.
- Deployment examples: `deploy/`.
- NixOS module: `nix/`.
- Threat model and limits: `SECURITY.md`.
- Build, release, and toolchain: `flake.nix`, `.goreleaser.yml`, `.github/workflows/`.

## Working rules

- Read `AGENTS.md` before a code change.
- Write the test first and record red and green evidence.
- Run `go build ./...`, `go vet ./...`, and `go test -race ./...`.
- Use Go 1.27.5 through the Nix dev shell.
- Keep provider names out of config handlers.
- Never return a secret value from a config read.
- Bound every map, list, and string from a caller.
- Use `Assisted-by: <agent> (<harness>, <model>)` at the end of each GitHub post.
