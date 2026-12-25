# Gateway split plan

This page records the plan in issue #177.
No split code has moved yet.

## Decisions

- The OpenBao plugin stays the policy source of truth.
- Skills are tied to OpenBao scopes and policies.
- The new project is a generic approval execution gateway. MCP is one adapter.
- The master manages the queue and one Job per command.
- Each minion runs one command, returns a bounded result, and exits.
- The agent never sees a token.

## Current gap

- `cmd/bao-approval-mcp/` is a standalone MCP proxy.
- Its executor interface has only `ReadSecret(token, path)`.
- Its default and only active executor is `inProcessExecutor`.
- `executor.go` has a minion Job manifest template and catalog types.
- No code creates Jobs, dispatches commands, collects results, or manages a pool.
- The agent does not get the token today, but the operation set is narrow.
- The proxy process holds the issued token in memory.

## Project 1: OpenBao plugin

Keep these parts in this repository:

- `plugin/` and `cmd/openbao-plugin-auth-approval/`.
- Enrollment, scopes, policies, claims, notifiers, review page, callback, and poll API.
- `cmd/bao-approval-helper/` and the NixOS helper module.
- Plugin-specific tests, release workflow, and docs.

The plugin must not gain Kubernetes or executor dependencies.
Each skill is backed by one OpenBao scope.
The scope owns policies, claims, limits, and approval state.
The gateway must not add its own skill permission list.

## Project 2: approval execution gateway

Move or build these parts in a new repository:

- The master daemon and its HTTP client for the OpenBao approval API.
- Thin frontend adapters. MCP is the first adapter.
- The generic `execute` tool and its typed operations.
- The master-managed queue and concurrency limits.
- The one-shot minion runtime and images.
- Kubernetes Job and secret creation, result collection, timeout, cancellation, and cleanup.
- Gateway and minion deployments, RBAC, NetworkPolicies, and images.
- Gateway architecture and data flow diagrams.

Keep master and minion in one project first.
They share the task protocol, images, and Job lifecycle.

## Contract

- Define a versioned OpenBao approval API contract.
- Use HTTP and JSON between projects. Do not share Go internals.
- Define claim names, scope names, required claims, and token metadata.
- Reject a scope with no skill mapping.
- Reject a skill that does not match the OpenBao scope.
- Define how `bind_to_source` works with pod addresses.
- The initial gateway must refuse a bound scope or use an operator CIDR rule.
- Define the task and result JSON format.
- Bound stdout, stderr, input, and wall-clock time.

## Minion lifecycle

1. Master receives an approved handle and typed task.
2. Master creates one short-lived secret for the token and task.
3. Master creates one Kubernetes Job with a hard deadline, resource limits, and network policy.
4. The minion starts once and reads one task and one token.
5. The minion runs one command without a shell unless the type requires one.
6. The minion writes a bounded result and exits.
7. The master collects result or exit status.
8. The master deletes the secret and Job after result, failure, or deadline.
9. A failed job does not retry with a spent token. A new approval is needed.

## Skills tied to OpenBao

- OpenBao scope defines who may request the operation, required claims, policy, TTL, and token uses.
- Gateway config maps one OpenBao scope to one typed executor.
- The agent cannot choose an image, type, or scope outside its grants.
- The approver sees the typed operation, exact command arguments, path, and claims.
- The gateway refuses a scope with no executor and an executor with no scope grant.
- Skill definitions belong to the OpenBao approval policy boundary, not to agent arguments.

## Migration steps

1. Fix open plugin bugs #170, #171, #174, and #175 in this repository first.
2. Write the versioned API contract and decision record.
3. Create the new project and copy the MCP proxy code, tests, manifests, and images.
4. Move issues #172, #173, and #176 to the new project.
5. Split issue #158: plugin diagrams stay here, gateway and minion diagrams go to the new project.
6. Build the gateway core with an in-process fake executor and contract tests.
7. Build the one-shot minion runtime and typed operation images.
8. Build the master Job queue, secret lifecycle, result capture, and reconciler.
9. Test with a fake Kubernetes API and then a live test cluster.
10. Release the new project.
11. Remove `cmd/bao-approval-mcp` and MCP deployment docs from this repository.

## Open decisions

- Choose the new project name.
- Choose whether a skill maps only by scope name or by an explicit scope field.
- Choose the minion result channel. Pod logs are simple but bounded.
- Decide whether `bind_to_source` gains an allowed-CIDR list in the plugin.
- Decide whether warm minions are ever needed. The first version uses one Job per command.
