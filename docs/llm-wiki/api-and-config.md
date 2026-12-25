# API and config

This page lists the public paths, fields, defaults, and limits.
Defaults and limits come from the current code.

## Plugin HTTP paths

| Path | Access | Operation |
| --- | --- | --- |
| `auth/<mount>/login` | Unauthenticated | Create an approval request. |
| `auth/<mount>/callback` | Unauthenticated | Record an approve or deny decision. |
| `auth/<mount>/review/<id>` | Unauthenticated | Read the HTML review page. |
| `auth/<mount>/poll` | Unauthenticated | Poll one async request. |
| `auth/<mount>/config` | Root or sudo | Read or write mount config. |
| `auth/<mount>/agents` | Root or sudo | List agents. |
| `auth/<mount>/agents/<name>` | Root or sudo | Read, write, or delete an agent. |
| `auth/<mount>/scopes` | Root or sudo | List scopes. |
| `auth/<mount>/scopes/<name>` | Root or sudo | Read, write, or delete a scope. |
| `auth/<mount>/pending` | Root or sudo | List live and terminal pending entries. |
| `auth/<mount>/pending/<id>` | Root or sudo | Cancel or delete a pending entry. |

Login accepts update and create operations.
Callback accepts update and create operations.
Poll accepts update and create operations and refuses GET.
Review accepts GET only.

## Mount config fields

| Field | Type | Default | Bound or rule |
| --- | --- | --- | --- |
| `token_policies` | string slice | empty | At most 32 names, each at most 128 bytes. |
| `token_ttl` | duration seconds | 300 | 0 to 86400. |
| `notifier_type` | string | `ntfy` | Must be registered. Empty means default. |
| `notifier_config` | map | empty | Merged on update. Provider factory validates keys. |
| `callback_base_url` | string | empty | HTTP or HTTPS host, no query or fragment; HTTPS off loopback. |
| `timeout_seconds` | duration seconds | 45 | 0 to 3600. |
| `max_pending` | integer | 16 | 0 to 10000. |
| `require_enrollment` | bool | false | Requires an agent token. |
| `require_review` | bool | false | Removes direct notification actions. |
| `bind_to_source` | bool | false | Sets `BoundCIDRs` to the source IP. |
| `ca_cert` | string | empty | Valid PEM bundle. |
| `tls_server_name` | string | empty | Outbound TLS server name override. |

Secrets are keys declared by a provider or keys ending in `_token`, `_password`, or `_secret`.
A read returns `*_set` booleans instead of secret values.
A write keeps an omitted secret.
`clear_<key>: true` removes a secret.
A changed URL clears stored secrets bound to the old URL.
`webhook_url` is also a secret key.

## Login fields

| Field | Type | Rule |
| --- | --- | --- |
| `agent_id` | string | Required. 1 to 64 ASCII letters, digits, dot, underscore, or hyphen. |
| `agent_token` | string | Checked when present or when enrollment is required. |
| `scope` | string | Scope profile name. Requires enrolled identity. |
| `requested_policies` | string slice | At most 32 entries. Each must be in the ceiling. |
| `requested_ttl` | duration seconds | Non-negative. Clamped by scope or mount TTL. |
| `claims` | map | At most 8 entries. Key `^[a-z0-9_]{1,32}$`. Value at most 512 printable ASCII bytes. |
| `async` | bool | Return request id and poll token at once. |
| `reason` | string | Caller text. Sanitized and limited to 256 characters. |

The total rendered prompt must be at most 4096 bytes.
A caller can never raise a limit past the mount or scope ceiling.

## Callback fields

| Field | Type | Rule |
| --- | --- | --- |
| `request_id` | string | Pending request identifier. |
| `action` | string | `approve` or `deny`. |
| `action_token` | string | Per-request capability token. |
| `via` | string | Set to `review` for the HTML form. |
| `ttl_seconds` | duration seconds | Reviewer can lower the lifetime only. |
| `force_single_use` | bool | Applies only when the scope sets no use limit. |

A bad token and an unknown id return the same error.
A bad token leaves the request alive.

## Poll fields and result

| Field | Type | Rule |
| --- | --- | --- |
| `request_id` | string | Async login request identifier. |
| `poll_token` | string | Per-request poll capability token. |

Status is `pending`, `approved`, `denied`, or `expired`.
An approved poll returns the token one time only.
An unknown id polls as `expired`.
Polling never extends the lifetime.

## Agent fields

| Field | Type | Rule |
| --- | --- | --- |
| `allowed_policies` | string slice | At most 32 names. |
| `allowed_scopes` | string slice | At most 32 names. |
| `enrollment_token` | string | Write-only. At least 16 characters. Omit to keep or generate. |
| `disabled` | bool | Disabled agents cannot log in. |
| `rotate_token` | bool | Generates a new token and returns it one time. |

A read returns `name`, `allowed_policies`, `allowed_scopes`, `disabled`, and `enrollment_token_set`.
Storage holds only a SHA-256 token hash.
An agent name that differs only in letter case from an enrolled name is refused.

## Scope fields

| Field | Type | Default | Rule |
| --- | --- | --- | --- |
| `title` | string | required | Cleaned text, at most 128 characters. |
| `description` | string | empty | Cleaned text, at most 512 characters. |
| `policies` | string slice | required | At most 32 policy names. |
| `default_ttl` | duration seconds | 300 | Must not exceed `max_ttl`. |
| `max_ttl` | duration seconds | 900 | At most 86400. |
| `token_num_uses` | int | 0 | 0 to 100. Zero means no limit. |
| `no_default_policy` | bool | false | Sets `NoDefaultPolicy` on issued tokens. |
| `bind_to_source` | bool | false | Sets `BoundCIDRs` to the source IP. |
| `required_claims` | string slice | empty | At most 8 valid claim keys. |

## Notifier config keys

`ntfy`:

- `ntfy_url` or `url`: required base URL.
- `ntfy_topic` or `topic`: required topic.
- `ntfy_token`: optional bearer secret.
- `ntfy_username` and `ntfy_password`: optional basic auth.
- `ntfy_priority`: 1 to 5, default 4.

`webhook`:

- `webhook_url`: required endpoint URL and secret key.
- `webhook_token`: optional bearer secret.

All notifier URLs require HTTPS except loopback IPs.
They reject a query or fragment.
The outbound client uses TLS 1.2 minimum and refuses redirects.

## MCP proxy config

| Field | Default | Rule |
| --- | --- | --- |
| `listen` | `127.0.0.1:8471` | Plain HTTP needs loopback or `allow_plain_http`. |
| `bao_addr` | required | HTTPS or loopback HTTP. |
| `mount` | `auth/approval` | OpenBao auth mount. |
| `ca_cert_file` | empty | Trusted regular file. |
| `tls_cert_file` and `tls_key_file` | empty | Must be set together. |
| `client_ca_file` | empty | Requires TLS cert and key. |
| `allow_plain_http` | false | Needed for non-loopback plain listener. |
| `agents` | required | At least one agent. |
| `minions` | empty | Catalog and scope type map for the template. |

Agent fields:

- `name`: required.
- `credential_sha256` or `credential_file`: required. One credential per agent.
- `enrollment_token_file`: required. Checked as a secret file.
- `allowed_scopes`: list of scope names.
- `allowed_paths`: map of scope to allowed path prefixes.
- `max_concurrent`: default 2.
- `rate_per_minute`: default 6.

Denied path roots are `auth`, `sys`, `identity`, and `cubbyhole`.

MCP tools:

- `request_approval`: required scope, path, reason; optional claims and TTL.
- `poll_approval`: required handle.
- `read_secret`: required handle and exact approved path.

## Helper config and flags

Helper config fields:

- `bao_addr`, `mount`, `agent_id`, `agent_token_file`, `ca_cert_file`.
- `allowed_users`, `priv_scope`.
- `kubectl_scope`, `kubernetes_role`, `kubernetes_namespace`.
- `ssh_scope`, `ssh_role`.

Flags:

- `-config`: fixed refused for root and `priv`; allowed for agent commands.
- `-scope`, `-role`, `-principal`, `-namespace`.
- Root and `priv` refuse override flags.

Fixed paths:

- `priv`: `/etc/bao-approval-helper/config.json`.
- agent commands: `/etc/bao-approval-helper/agent.json`.

## Token use limits

Each authenticated request uses one token use.
`auth/token/lookup-self` uses one use.
kubectl needs two uses because OpenBao refuses a leased secret on the last use.
The priv helper uses one use for `lookup-self`; SSH uses one use for `ssh/sign`.
A one-use token burns its use on lookup-self.
