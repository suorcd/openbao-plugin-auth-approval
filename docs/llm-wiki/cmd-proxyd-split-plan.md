# cmd-proxyd split plan

This page records the plan in issue #177.
The first move is complete. The new repository `suorcd/cmd-proxyd` holds the former MCP proxy.

## Decisions

- The OpenBao plugin is optional. `cmd-proxyd` core must build and run without it.
- The OpenBao plugin is the first optional approval and policy provider adapter.
- OpenBao does not define the project name or the core provider contract.
- The `cmd-proxyd` core requires one approval and policy provider and one credential provider.
- A plugin-free deployment needs a non-OpenBao approval provider and a non-OpenBao credential provider.
- The new project is `cmd-proxyd`, an approval-gated command proxy daemon.
- MCP is one adapter. HTTP and CLI adapters can follow.
- Skills map to provider scopes and policies.
- `cmd-proxyd` owns command proxying, approval coordination, credential brokerage, queueing, execution, and audit.
- The master manages the queue and concurrency limits.
- The master creates one Job for each command.
- Each minion runs one command, returns a bounded result, and exits.
- The agent never sees a token or credential.
- The master logs requests, commands, decisions, and results. The output log policy is open.

## Naming

- Repository: `suorcd/cmd-proxyd`.
- Go module: `github.com/suorcd/cmd-proxyd`.
- Master binary and service: `cmd-proxyd`.
- Worker binary: `cmd-proxyd-minion`.
- Images: `cmd-proxyd` and `cmd-proxyd-minion-<skill>`.
- Future CLI: `cmd-proxyctl`.
- Use `cmd-proxyd` for the project. Do not use `gateway` as a synonym.

## Scope

`cmd-proxyd` provides these functions:

- Proxy typed command requests from client adapters.
- Coordinate approval with an approval and policy provider.
- Broker credentials for the minion. Never return a credential to the agent.
- Queue one bounded task for each approved command.
- Run one command in one one-shot minion.
- Return exit code, stdout, stderr, truncation flags, and failure reason.
- Log request, decision, credential issue, job, command, result, and cleanup events.
- Cancel work, enforce deadlines, and remove orphan Jobs and secrets.
- Expose status, history, metrics, health, and audit export.

The master holds the approved token and any target credential.
The minion gets one task and one short-lived credential for one command.
The master deletes the credential after the command.
The agent gets only the handle and the bounded result.

## Provider model

`cmd-proxyd` core uses two provider interfaces:

- The approval and policy provider returns a decision and a short-lived grant.
- The credential provider resolves or exchanges the grant for a target credential.

The OpenBao plugin is one optional approval and policy provider.
The OpenBao adapter maps agent records, scopes, claims, policies, and limits to the core contract.
The core must not import plugin code or require an OpenBao mount.
A plugin-free deployment needs another approval provider and another credential provider.
Examples are a config-backed local approval provider and OpenBao AppRole or OIDC auth.
The OpenBao plugin repository remains a separate optional integration and helper toolset.

## Output logging

The default log records metadata only.
The default log does not store raw stdout or stderr.
The default log can store a hash and a redacted preview.
A scope policy can enable encrypted output storage.
Encrypted output storage needs retention and access controls.
The exact redaction rules are an open decision.

## Initial state of cmd-proxyd

- The new repository starts with the former `cmd/bao-approval-mcp/` code under `cmd/cmd-proxyd/`.
- The Go module path is `github.com/suorcd/cmd-proxyd`.
- The current alpha master still speaks MCP only.
- Its executor interface has only `ReadSecret(token, path)`.
- Its default and only active executor is `inProcessExecutor`.
- `executor.go` has a minion Job manifest template and catalog types.
- No code creates Jobs, dispatches commands, collects results, or manages a pool.
- The agent does not get the token today, but the operation set is narrow.
- The master holds the issued token in memory.
- No provider-neutral core, credential broker, generic command queue, or output audit policy exists yet.

## Project 1: OpenBao plugin

Keep these parts in this repository as the optional OpenBao integration:

- `plugin/` and `cmd/openbao-plugin-auth-approval/`.
- Enrollment, scopes, policies, claims, notifiers, review page, callback, and poll API.
- `cmd/bao-approval-helper/` and the NixOS helper module.
- Plugin-specific tests, release workflow, and docs.

The MCP proxy code and MCP deployment manifests moved to `suorcd/cmd-proxyd`.
The plugin must not gain Kubernetes or executor dependencies.
The plugin is not a dependency of `cmd-proxyd` core.
The plugin is the policy source of truth for OpenBao tokens only.
In the OpenBao adapter, each skill is backed by one OpenBao scope.
The scope owns policies, claims, limits, and approval state for OpenBao.
`cmd-proxyd` must not add its own OpenBao skill permission list.

## Project 2: cmd-proxyd

The new repository has these parts or will add them:

- The `cmd-proxyd` master daemon and its provider interfaces.
- The provider-neutral approval and policy contract.
- The provider-neutral credential provider contract.
- The optional OpenBao approval and policy provider adapter.
- The OpenBao plugin client in the adapter.
- Thin frontend adapters. MCP is the first adapter.
- The generic `execute` tool and its typed operations.
- The master-managed queue and concurrency limits.
- The credential broker and credential redaction rules.
- The one-shot `cmd-proxyd-minion` runtime and images.
- Kubernetes Job and secret creation, result collection, timeout, cancellation, and cleanup.
- Request, command, decision, and result audit logs.
- The proxy and minion deployments, RBAC, NetworkPolicies, and images.
- `cmd-proxyd` architecture and data flow diagrams.
- At least one non-OpenBao approval provider and one non-OpenBao credential provider.

Keep the master and minion in one project at first.
They share the task protocol, images, and Job lifecycle.

## Contracts

- Define a provider-neutral approval and policy interface.
- Define a provider-neutral credential provider interface.
- Ship the OpenBao approval API adapter as one optional provider adapter.
- Define a versioned OpenBao approval API contract for that adapter.
- The core must run with a non-OpenBao provider.
- The core must refuse to start with no approval provider or no credential provider.
- Use HTTP and JSON between projects. Do not share Go internals.
- Define claim names, scope names, required claims, and token metadata.
- Define how a provider scope maps to one typed skill.
- Reject a scope that has no skill mapping.
- Reject a skill that does not match the provider scope.
- Define how `bind_to_source` works with pod addresses.
- The initial proxy must refuse a bound scope or use an operator CIDR rule.
- Define the task and result JSON format.
- Bound stdout, stderr, input, and wall-clock time.
- Define argument and output redaction rules.
- Define audit event names and fields. Never log a token or credential.

## Minion lifecycle

1. The master receives an approved request and typed task.
2. The master creates one short-lived secret for the task and credential.
3. The master creates one Kubernetes Job with a hard deadline, resource limits, and network policy.
4. The minion starts once and reads one task and one credential.
5. The minion runs one command without a shell unless the type requires one.
6. The minion writes a bounded result and exits.
7. The master collects the result or exit status.
8. The master logs the result metadata and applies the output policy.
9. The master deletes the secret and Job after result, failure, or deadline.
10. A failed job does not retry with a spent credential. A new approval is needed.

## Skills and provider scopes

- A provider scope defines who may request the operation, required claims, policy, TTL, and token uses.
- `cmd-proxyd` config maps one provider scope to one typed executor.
- In the OpenBao adapter, the provider scope is an OpenBao scope.
- The agent cannot choose an image, type, or scope outside its grants.
- The approver sees the typed operation, exact command arguments, path, and claims.
- `cmd-proxyd` refuses a scope with no executor and an executor with no scope grant.
- Skill definitions belong to the provider policy boundary, not to agent arguments.

## Migration steps

1. Fix open plugin bugs #170, #171, #174, and #175 in the optional plugin repository.
2. Write the provider-neutral approval, credential, and skill contracts and decision record.
3. Done: Create `suorcd/cmd-proxyd` and move the MCP proxy code, tests, manifests, and images.
4. Done: Move issues #172, #173, and #176 to `suorcd/cmd-proxyd`.
5. Done: Move the `cmd-proxyd` and minion diagrams to the new project. Plugin diagrams stay here.
6. Build the `cmd-proxyd` core with an in-process fake executor and contract tests.
7. Build the one-shot `cmd-proxyd-minion` runtime and typed operation images.
8. Build the master Job queue, secret lifecycle, result capture, and reconciler.
9. Build the optional OpenBao approval and policy provider adapter.
10. Build at least one non-OpenBao approval provider and credential provider.
11. Build the audit log and output policy controls.
12. Test with a fake Kubernetes API and then a live test cluster.
13. Release the new project.
14. Done: Remove `cmd/bao-approval-mcp` and MCP deployment docs from this repository.

## Open decisions

- Choose the first non-OpenBao approval provider and credential provider pair.
- Choose whether the OpenBao adapter is enabled by default.
- Choose whether a skill maps only by scope name or by an explicit scope field.
- Choose the minion result channel. Pod logs are simple but bounded.
- Decide whether `bind_to_source` gains an allowed-CIDR list in the plugin.
- Decide whether warm minions are ever needed. The first version uses one Job per command.
- Decide raw versus redacted output logging, retention, and encryption.
- Decide secret redaction rules for command arguments and output.
- Decide how credential types map to provider adapters.

The split is in progress.
