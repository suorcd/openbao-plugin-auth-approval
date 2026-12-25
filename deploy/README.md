# MCP proxy deployment

MCP is the Model Context Protocol.
`bao-approval-mcp` is a standalone MCP proxy.
It is not part of the plugin process.
Agents call tools over MCP.
The proxy requests human approval from OpenBao.
The proxy spends the approved token itself.
The agent never sees an enrollment token.
The agent never sees an issued token.

Run the proxy on the Nebula mesh only.
Never put it on the open web.
OpenBao also stays on the mesh only.

## Tools

- `request_approval` starts one approval request.
  Give a scope, a secret path, a reason, and optional claims.
  The proxy adds the path as a claim for the approver.
  The path must be under an allowed prefix of the scope.
  It returns a handle and a pending status.
- `poll_approval` polls one handle.
  One poll may be in flight for each handle.
  Status is pending, approved, denied, or expired.
- `read_secret` reads one secret path.
  Give an approved handle and the same path.
  The path must match the approved path for that handle.
  The path must be under an allowed prefix of the scope.
  It returns secret data only.

Each agent has its own bearer credential.
The proxy maps the credential to one enrolled agent.
Identity never comes from tool arguments.
Each agent has its own allowed scopes.
Each agent has a concurrency cap.
A handle expires at the approval timeout plus 5 minutes for collection.
The proxy then closes the handle and frees its slot.
Each agent has a rate limit.
The default rate is 6 requests each minute.
That matches the plugin agent rate bucket.
One agent cannot use another agent handle.

## Risk

The proxy holds each enrollment token.
A proxy compromise can impersonate each agent.
Each token still needs human approval.
Keep enrollment tokens in a Kubernetes secret.
Mount the secret at `/run/secrets` only.
Do not put a token in the config file.
Do not put a token in a Nix store path.
Use a network policy for agent pods only.
Use TLS or mTLS when the path needs it.
mTLS means both sides prove identity with certificates.

## Config

The config file holds no secret value.
It names secret files instead.
Credential hashes are hex SHA-256 values.
Hash one credential with `sha256sum` before use.

```json
{
  "listen": "0.0.0.0:8471",
  "bao_addr": "https://bao.mesh.example:8200",
  "mount": "auth/approval",
  "ca_cert_file": "/run/secrets/bao-approval-mcp/ca.pem",
  "allow_plain_http": true,
  "agents": [
    {
      "name": "bot-1",
      "credential_sha256": "REPLACE_WITH_HEX_SHA256",
      "enrollment_token_file": "/run/secrets/bao-approval-mcp/bot-1.token",
      "allowed_scopes": ["read"],
      "allowed_paths": {
        "read": ["secret/data/app"]
      },
      "max_concurrent": 2,
      "rate_per_minute": 6
    }
  ]
}
```

Optional fields set TLS for the proxy listener.
Set `tls_cert_file` and `tls_key_file` together.
Set `client_ca_file` to require client certificates.
Plain HTTP needs a mesh-only listener.
Plain HTTP also needs a network policy.
Plain HTTP on a non-loopback address needs `allow_plain_http` true.
A partial TLS config fails at start.

Each agent declares its allowed read paths.
`read_secret` refuses every path outside that list.
`auth`, `sys`, `identity`, and `cubbyhole` are always refused.
A scope with no entry refuses every read.
The proxy refuses a bad allowed path list at start.

Stdio mode serves one named local agent.
Use `-stdio-agent bot-1` for a local MCP client.
Local process access is the gate in stdio mode.

## Image

Build the OCI image from the flake.
OCI is the Open Container Initiative image format.

```fish
nix build .#bao-approval-mcp-image
docker load < result
```

Push the image to your own registry.
Pin the image digest in the deployment.
Edit `deploy/k3s/bao-approval-mcp.yaml` before use.
Create the config map and secret yourself.
The example sets pod fsGroup 65534 and secret mode 0440.
That mode lets uid 65534 read the token files.
This repository ships no secret value.

## Unverified

No live k3s cluster has run this proxy yet.
No real MCP client has tested interop yet.
Tests use a fake OpenBao server.
Treat the first live run as an alpha test.

## Master and minion target

The proxy is the master. It stays thin and long-lived.
It authenticates each agent. It submits approval.
The alpha executor runs in the master process.
The executor sits behind one interface in code.

The target executor spawns one minion per request.
A minion is a short-lived Kubernetes Job.
The scoped token rides in a short-lived secret mount.
The Job has a hard deadline and resource limits.
A network policy limits it to its target only.
It returns the result through the master.
It dies with the token and its filesystem.

Minions are typed. Known types are `ssh`, `kubectl`,
`git`, `kv-read`, and `priv-command`.
Each scope maps to exactly one type in config.
The master selects from an allowlisted catalog.
Catalog images must pin a sha256 digest.
The agent cannot choose an image or a type.
Each type has its own network policy example.
Each type has its own deadline and limits.

```json
"minions": {
  "namespace": "agents",
  "catalog": {
    "kv-read": {
      "image": "registry.example.invalid/minion-kv@sha256:REPLACE_ME",
      "deadline_seconds": 60,
      "cpu_limit": "100m",
      "memory_limit": "64Mi"
    }
  },
  "scope_types": { "read": "kv-read" }
}
```

Example manifests live in `deploy/k3s/minion`.
Master RBAC covers Jobs and secrets in one namespace.
RBAC is role-based access control in Kubernetes.
No live cluster has verified these manifests yet.
Minion Jobs are a hardening step before past-alpha.
