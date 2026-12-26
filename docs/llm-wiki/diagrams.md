# Architecture and data flow diagrams

This page holds the Mermaid JS diagrams for the plugin repository.
The command proxy and minion diagrams live in `agent-proxyd/proxyd`.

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
  Flake --> Module[NixOS helper module]
  Module --> PrivCfg["/etc/bao-approval-helper/config.json mode 0400"]
  Module --> AgentCfg["/etc/bao-approval-helper/agent.json mode 0444"]
  Module --> Doas[doas rule for priv helper]
```

## Diagram notes

- The command proxy and minion diagrams are in `agent-proxyd/proxyd`.
- Pending state is memory of one node.
- Notifier and callback URLs require HTTPS except on loopback.
