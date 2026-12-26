# Architecture and data flow diagrams

This page holds the Mermaid JS diagrams for the repository.
The target `cmd-proxyd` and minion view is planned. It is marked as planned.

## Component architecture

```mermaid
flowchart LR
  Agent[Agent or client] -->|login, callback, poll| OpenBao[OpenBao server]
  OpenBao --> Plugin[Approval auth plugin]
  Plugin --> Storage[(Sealed storage: config, agents, scopes)]
  Plugin --> Pending[(One-node pending memory)]
  Plugin --> Notifier[Notifier provider: ntfy or webhook]
  Notifier --> Approver[Approver]
  Approver -->|review page| Review[Review page]
  Approver -->|direct action| OpenBao
  OpenBao -->|approved token| Agent
  Helper[bao-approval-helper] -->|login, sign, creds| OpenBao
  MCP[bao-approval-mcp proxy] -->|login, poll| OpenBao
  MCP -->|approved token stays inside| MCP
  MCP -->|Audit log| Audit[(Proxy audit stream)]
  MinionTemplate[Minion Job template: planned executor] -.-> MCP
  CmdProxyd[cmd-proxyd master: planned] -.->|split target| MCP
  CmdProxydMinion[cmd-proxyd-minion: planned] -.-> CmdProxyd
```

## Login approval flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant P as Approval plugin
  participant S as Sealed storage
  participant N as Notifier
  participant H as Approver
  participant R as Review page
  participant O as OpenBao token store

  A->>P: login(agent_id, reason, claims, scope, async)
  P->>P: rate limit, config load, enrollment check
  P->>S: resolve agent and scope controls
  P->>N: Send sanitized approval request
  N-->>H: Prompt with verified facts and caller text
  alt Review page
    H->>R: GET review/<id>?view_token=...
    H->>P: callback(action, action_token, via=review)
  else Direct action
    H->>P: callback(action, action_token)
  end
  P->>P: verify action token and consume request
  P->>S: recheck all token controls
  alt Approved and valid
    P->>O: logical.Auth with policies, limits, claims
    O-->>A: approved token, denial, or timeout
  else Denied, expired, or changed
    P-->>A: denial, timeout, or refusal
  end
```

## Enrollment and scope resolution

```mermaid
flowchart TD
  Start[Login request] --> Token{agent_token present or require_enrollment?}
  Token -->|yes| Auth[Check agent record, token hash, disabled flag]
  Auth -->|fail| Generic[Return one general agent error]
  Auth -->|ok| Refund[Refund source token and use agent bucket]
  Token -->|no| Fold{Name matches enrolled name by case?}
  Fold -->|yes| Generic
  Fold -->|no| Self[Self-asserted flow]
  Refund --> Claims[Validate claims]
  Self --> Claims
  Claims --> Scope{scope provided?}
  Scope -->|yes| ScopeCheck[Check allowed_scopes, scope record, required claims]
  Scope -->|no| Ceiling[Ceiling = agent policies or mount policies]
  ScopeCheck --> ScopeCeiling[Ceiling = scope policies, TTL, max TTL, uses, bind, default policy]
  Ceiling --> Subset[Apply requested policy subset]
  ScopeCeiling --> Subset
  Subset --> Prompt[Build prompt and check 4096 byte cap]
```

## Async poll flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant P as Approval plugin
  participant W as Async watcher
  participant H as Approver

  A->>P: login(async=true, ...)
  P-->>A: request_id, poll_token, status=pending, expires_in_seconds
  P->>W: watch request expiry and shutdown
  H->>P: callback(action, action_token)
  P->>P: record decision under store lock
  loop Until pending or terminal
    A->>P: poll(request_id, poll_token)
    P-->>A: status
  end
  P->>P: recheck token controls on approved terminal state
  P-->>A: token one time on approved
  W->>P: signal terminal state or 5 minute grace removal
```

## Notifier provider flow

```mermaid
flowchart LR
  Config[Config write] --> Validate[Provider factory validates settings]
  Config --> Secrets[Secret redaction and merge rules]
  Secrets --> Store[(Sealed config storage)]
  Store -->|read| Redacted[Read view: non-secrets plus *_set booleans]
  Store --> Client[Outbound HTTP client: TLS 1.2, timeout, no redirects]
  Client --> Ntfy[ntfy provider: JSON message and actions]
  Client --> Webhook[webhook provider: JSON payload]
  Ntfy -->|prompt and capability actions| Approver[Approver]
  Webhook -->|prompt and callback bodies| Bridge[Bridge or chat]
```

## Deployment flow

```mermaid
flowchart TD
  Flake[Nix flake] --> PluginPkg[Plugin binary]
  Flake --> HelperPkg[Helper binary]
  Flake --> MCPPkg[MCP proxy binary and image]
  Flake --> Module[NixOS helper module]
  Module --> PrivCfg["/etc/bao-approval-helper/config.json mode 0400"]
  Module --> AgentCfg["/etc/bao-approval-helper/agent.json mode 0444"]
  Module --> Doas[doas rule for priv helper]
  MCPPkg --> K3s[Kubernetes Deployment and Service]
  K3s --> NetPol[NetworkPolicy: agent pods and OpenBao only]
  K3s --> Secret["Secret mount: fsGroup 65534, mode 0440"]
  K3s -.-> MinionTemplate["Minion Job template: planned one-shot executor"]
```

## Planned cmd-proxyd and one-shot minion flow

```mermaid
sequenceDiagram
  participant A as Agent
  participant C as Client adapter
  participant D as cmd-proxyd master
  participant P as Approval provider
  participant Q as Master task queue
  participant K as Kubernetes Job API
  participant M as cmd-proxyd-minion
  participant T as Target or OpenBao
  participant L as Audit log

  A->>C: execute(scope, typed operation, args)
  C->>D: submit request
  D->>L: log request metadata only
  D->>P: request approval
  P-->>D: decision and approved token in master only
  alt Approved
    D->>L: log decision and credential issue metadata
    D->>Q: enqueue one bounded task
    Q->>K: create one Job, one short-lived secret, one deadline
    K->>M: start one minion pod
    M->>M: read one task and one short-lived credential
    M->>T: run one command
    T-->>M: output and exit code
    M-->>D: bounded result through result channel
    D->>L: log command metadata, exit code, output policy
    D->>K: delete secret and Job after result or deadline
    D-->>C: bounded result only, never the token
    C-->>A: result
  else Denied or expired
    P-->>D: denial or expiry
    D->>L: log decision
    D-->>C: failure
    C-->>A: failure
  end
```

## Diagram notes

- The current executor runs inside the MCP proxy process.
- The minion Job manifest is a template only in the current tree.
- The `cmd-proxyd` flow is the planned architecture in issue #177.
- The OpenBao plugin is one optional approval and policy provider.
- The core needs one approval provider and one credential provider.
- The master holds approved tokens and target credentials.
- The minion gets one task and one short-lived credential.
- Output logging follows the scope policy. The default is metadata only.
- Pending state is memory of one node.
- Notifier and callback URLs require HTTPS except on loopback.
