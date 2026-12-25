# cmd-proxyd split plan

This page records the plan in issue #177.
No split code has moved yet.

## Decisions

- The OpenBao plugin stays the policy source of truth.
- OpenBao is the first approval and policy provider. It does not define the project name.
- The new project is `cmd-proxyd`, an approval-gated command proxy daemon.
- MCP is one adapter. HTTP and CLI adapters can follow.
- Skills stay tied to provider scopes and policies.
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
- Coordinate approval with a provider. OpenBao is the first adapter.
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

## Output logging

The default log records metadata only.
The default log does not store raw stdout or stderr.
The default log can store a hash and a redacted preview.
A scope policy can enable encrypted output storage.
Encrypted output storage needs retention and access controls.
The exact redaction rules are an open decision.

## Current gap

- `cmd/bao-approval-mcp/` is a standalone MCP proxy.
- Its executor interface has only `ReadSecret(token, path)`.
- Its default and only active executor is `inProcessExecutor`.
- `executor.go` has a minion Job manifest template and catalog types.
- No code creates Jobs, dispatches commands, collects results, or manages a pool.
- The agent does not get the token today, but the operation set is narrow.
- The proxy process holds the issued token in memory.
- No credential broker, generic command queue, or output audit policy exists yet.

## Project 1: OpenBao plugin

Keep these parts in this repository:

- `plugin/` and `cmd/openbao-plugin-auth-approval/`.
- Enrollment, scopes, policies, claims, notifiers, review page, callback, and poll API.
- `cmd/bao-approval-helper/` and the NixOS helper module.
- Plugin-specific tests, release workflow, and docs.

The plugin must not gain Kubernetes or executor dependencies.
Each skill is backed by one OpenBao scope.
The scope owns policies, claims, limits, and approval state.
`cmd-proxyd` must not add its own skill permission list.

## Project 2: cmd-proxyd

Move or build these parts in a new repository:

- The `cmd-proxyd` master daemon and its provider adapters.
- The OpenBao approval and policy provider adapter.
- Thin frontend adapters. MCP is the first adapter.
- The generic `execute` tool and its typed operations.
- The master-managed queue and concurrency limits.
- The credential broker and credential redaction rules.
- The one-shot `cmd-proxyd-minion` runtime and images.
- Kubernetes Job and secret creation, result collection, timeout, cancellation, and cleanup.
- Request, command, decision, and result audit logs.
- The proxy and minion deployments, RBAC, NetworkPolicies, and images.
- `cmd-proxyd` architecture and data flow diagrams.

Keep the master and minion in one project at first.
They share the task protocol, images, and Job lifecycle.

## Contracts

- Define a provider-neutral approval and policy interface.
- Define a provider-neutral credential broker interface.
- Keep the OpenBao approval API adapter as the first provider adapter.
- Define a versioned OpenBao approval API contract.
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

## Skills tied to OpenBao

- An OpenBao scope defines who may request the operation, required claims, policy, TTL, and token uses.
- `cmd-proxyd` config maps one OpenBao scope to one typed executor.
- The agent cannot choose an image, type, or scope outside its grants.
- The approver sees the typed operation, exact command arguments, path, and claims.
- `cmd-proxyd` refuses a scope with no executor and an executor with no scope grant.
- Skill definitions belong to the OpenBao approval policy boundary, not to agent arguments.

## Migration steps

1. Fix open plugin bugs #170, #171, #174, and #175 in this repository first.
2. Write the versioned API contracts and decision record.
3. Create the new `cmd-proxyd` project and copy the MCP proxy code, tests, manifests, and images.
4. Move issues #172, #173, and #176 to the new project.
5. Split issue #158: plugin diagrams stay here, and `cmd-proxyd` and minion diagrams go to the new project.
6. Build the `cmd-proxyd` core with an in-process fake executor and contract tests.
7. Build the one-shot `cmd-proxyd-minion` runtime and typed operation images.
8. Build the master Job queue, secret lifecycle, result capture, and reconciler.
9. Build the approval and credential provider adapters.
10. Build the audit log and output policy controls.
11. Test with a fake Kubernetes API and then a live test cluster.
12. Release the new project.
13. Remove `cmd/bao-approval-mcp` and MCP deployment docs from this repository.

## Open decisions

- Choose whether a skill maps only by scope name or by an explicit scope field.
- Choose the minion result channel. Pod logs are simple but bounded.
- Decide whether `bind_to_source` gains an allowed-CIDR list in the plugin.
- Decide whether warm minions are ever needed. The first version uses one Job per command.
- Decide raw versus redacted output logging, retention, and encryption.
- Decide secret redaction rules for command arguments and output.
- Decide how credential types map to provider adapters.

This is a plan only. No split code has moved yet.
