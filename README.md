# OpenBao Approval Auth Plugin

This plugin issues OpenBao tokens after a human approves.
An agent requests a token.
A person gets a prompt with Approve and Deny actions.
Approval issues a short-lived token with mount policies.
Denial and timeout issue no token.

Read [SECURITY.md](SECURITY.md) before you deploy it.
Read the [LLM wiki](docs/llm-wiki/README.md) for compact architecture context.
See the [Mermaid JS diagrams](docs/llm-wiki/diagrams.md) for the current flows.
The `proxyd` command proxy suite and MCP adapter live in [agent-proxyd/proxyd](https://github.com/agent-proxyd/proxyd).
The alpha release has clear limits.
The first release is v0.0.1-alpha.0.
Without enrollment, `agent_id` is self-asserted.
Self-asserted means the caller chooses the value.
Self-asserted logins get the mount policies.
Enrolled logins get only their allowed policies.
OpenBao must run only on a private network.
A Nebula mesh is the intended network.
Never put OpenBao on the open web for this plugin.

The ntfy topic must require authentication.
An open topic lets any reader approve a login.
Use a dedicated publish-only user for the plugin.

## Flow

| Step | Actor | Action |
| --- | --- | --- |
| 1 | Agent | Calls `auth/approval/login` with `agent_id` and `reason`. |
| 2 | Plugin | Sends a prompt through the notifier. |
| 3 | Approver | Reads verified facts and unverified caller text. |
| 4 | Approver | Taps Approve or Deny in the notification. |
| 5 | Plugin | Checks the capability token on the callback. |
| 6 | Agent | Receives a token, a denial, or a timeout. |

The prompt shows verified facts first.
Verified facts are the mount and the policies.
Verified facts are the token lifetime and source address.
Caller text stays marked as unverified.

## Build

With Nix:

```shell
nix build
# The binary is at result/bin/openbao-plugin-auth-approval.
```

With Go:

```shell
go build -ldflags "-X main.version=v0.0.1-alpha.0" -o openbao-plugin-auth-approval ./cmd/openbao-plugin-auth-approval
```

A release tarball has the same binary name.
One example is `openbao-plugin-auth-approval_Linux_x86_64.tar.gz`.

## Register and enable

Extract the release tarball first.
The register hash covers the extracted binary.
It does not cover the tarball archive.
Release `checksums.txt` hashes each archive.
Release `checksums.txt.bundle` holds its signature and certificate.
Do not copy a hash from that file.
Compute the hash on the extracted binary.
Put the binary in the OpenBao plugin directory.
Do this on every OpenBao node.
Register the plugin with its version:

```shell
SHA256=$(sha256sum /etc/openbao/plugins/openbao-plugin-auth-approval | cut -d' ' -f1)
bao plugin register \
    -sha256="${SHA256}" \
    -command="openbao-plugin-auth-approval" \
    -version=v0.0.1-alpha.0 \
    auth openbao-plugin-auth-approval
```

Flags come before the positional arguments.
Enable the auth mount:

```shell
bao auth enable -path=approval openbao-plugin-auth-approval
```

## Configure

One ntfy example:

Write the config as one JSON file.
The provider settings map needs the JSON form.

```shell
cat > approval-config.json <<'EOF'
{
  "token_policies": ["readonly"],
  "token_ttl": 600,
  "notifier_type": "ntfy",
  "callback_base_url": "https://bao.mesh.example:8200",
  "timeout_seconds": 45,
  "max_pending": 16,
  "notifier_config": {
    "ntfy_url": "https://ntfy.mesh.example",
    "ntfy_topic": "approvals",
    "ntfy_token": "tk_replace_me"
  }
}
EOF
bao write auth/approval/config @approval-config.json
```

The ntfy topic needs authentication.
The token user needs publish access only.
The approver reads with a separate credential.

The approver phone needs mesh access too.
Keep Nebula connected on the phone.
Approve and deny buttons post to OpenBao.
That post goes to `callback_base_url` directly.
The phone must trust that host TLS certificate.
Install the mesh CA in the phone trust store.
Plugin `ca_cert` governs OpenBao to ntfy only.
It does not help the phone reach OpenBao.
On iOS, background action posts are unreliable.
Prefer the view action and the review page there.
Set `require_review=true` for iOS approvers.
Android action buttons post in the background.
A silent failure there means mesh or CA trouble.
Check both before you blame the plugin.

One webhook example:

```shell
cat > approval-config.json <<'EOF'
{
  "token_policies": ["readonly"],
  "token_ttl": 600,
  "notifier_type": "webhook",
  "callback_base_url": "https://bao.mesh.example:8200",
  "notifier_config": {
    "webhook_url": "https://bridge.mesh.example/approval",
    "webhook_token": "replace_me"
  }
}
EOF
bao write auth/approval/config @approval-config.json
```

The webhook receives the request as JSON.
Verified facts and caller text stay separate.
The approve and deny bodies carry capability tokens.
Treat the webhook body as secret.

Read the config back at any time:

```shell
bao read auth/approval/config
```

A read never returns a secret value.
It returns a `*_set` boolean value instead.

### Config reference

| Key | Meaning |
| --- | --- |
| `token_policies` | Policies on each issued token. |
| `token_ttl` | Token lifetime in seconds. Default 300. Maximum 86400. |
| `notifier_type` | Provider name. Default `ntfy`. |
| `notifier_config` | Opaque provider settings map. |
| `callback_base_url` | Base URL that reaches this OpenBao node. |
| `timeout_seconds` | Approval wait limit. Default 45. Maximum 3600. |
| `max_pending` | Pending request cap. Default 16. Maximum 10000. |
| `require_enrollment` | Require enrolled agent identity. Default false. |
| `require_review` | Disable direct notification actions. Default false. |
| `bind_to_source` | Bind issued tokens to the login source address. Default false. |
| `ca_cert` | Optional PEM CA bundle for notifier calls. |
| `tls_server_name` | Optional TLS server name for notifier calls. |

Writes merge into the stored config.
An omitted secret keeps its stored value.
Remove a secret with a clear flag.
One example is `"clear_ntfy_token": true` in `notifier_config`.
A provider switch is the one exception.
A write that changes `notifier_type` drops all old provider settings.
Old keys and old secrets do not stay in storage.
Supply the full new provider settings in the same write.
A write that changes a notifier URL drops the stored secrets for that notifier.
Supply the new secret in the same write, or after it.
`timeout_seconds` accepts an integer number of seconds.
It also accepts a duration string, for example `"2m"`.
`token_ttl` accepts the same two forms.

`callback_base_url`, `ntfy_url`, and `webhook_url` need HTTPS.
Plain HTTP is allowed only on a loopback IP address.

Provider keys for ntfy:

| Key | Meaning |
| --- | --- |
| `ntfy_url` | Server base URL. Required. |
| `ntfy_topic` | Topic name. Required. |
| `ntfy_token` | Bearer token. Secret. |
| `ntfy_username` | Basic auth user name. |
| `ntfy_password` | Basic auth password. Secret. |
| `ntfy_priority` | Priority from 1 to 5. Default 4. |

Provider keys for webhook:

| Key | Meaning |
| --- | --- |
| `webhook_url` | Endpoint URL. Required. Secret: reads return `webhook_url_set`. |
| `webhook_token` | Bearer token. Secret. Optional. |

## Log in

```shell
bao write auth/approval/login \
    agent_id=agent-1 \
    reason="read the deploy config"
```

The call waits for the approver decision.
The default wait limit is 45 seconds.
A longer wait needs a larger `timeout_seconds` value.
The client timeout must also allow the longer wait.
OpenBao stops a sync login after 90 seconds.
Use async mode when the wait can exceed 90 seconds.
Do not use a sync login for a wait above 90 seconds.
Approval returns a token with the mount policies.
The token is not renewable.

## Async login and poll

A held connection can hit a proxy or client timeout.
Use async mode when the approver may need more time.
Async mode works with a wait up to `timeout_seconds`.
That value can be at most 3600 seconds.
Set a larger `timeout_seconds` value for a longer wait.

```shell
bao write auth/approval/login \
    agent_id=bot-1 \
    agent_token="$AGENT_TOKEN" \
    async=true \
    reason="deploy the new build"
```

The reply has a `request_id` and a `poll_token`.
It has no token yet. Poll for the decision:

```shell
bao write auth/approval/poll \
    request_id="$REQUEST_ID" \
    poll_token="$POLL_TOKEN"
```

Poll returns `pending`, `approved`, `denied`, or `expired`.
An approved poll returns the token one time only.
Polling never extends the approval timeout.
The pending cap and rate limits apply unchanged.
Each source address has a cap of 4 pending requests.
Each enrolled agent has a cap of 8 pending requests.
A valid enrolled token uses an agent rate bucket.
Treat the poll token as a secret.
Only the requesting agent should hold it.

## Two privilege tiers with two mounts

Mount the plugin two times for two tiers.
Each mount has its own config and policies.

```shell
bao auth enable -path=approval-ro openbao-plugin-auth-approval
bao auth enable -path=approval-deploy openbao-plugin-auth-approval
```

Configure `auth/approval-ro/config` with read-only policies.
Configure `auth/approval-deploy/config` with deploy policies.
The approver sees the mount in each prompt.
Per-agent scoping is also available. See the next section.

## Enrolled agents

Enrollment binds one agent name to a secret token.
It also binds the name to allowed policies and scopes.
Agent administration needs a root token or sudo capability.
Scope administration needs the same capability.
A config write also needs a root token or sudo capability.
This example policy grants that capability.
It grants no other access.

```hcl
path "auth/approval/config" {
  capabilities = ["read", "update", "sudo"]
}

path "auth/approval/agents" {
  capabilities = ["list", "sudo"]
}

path "auth/approval/agents/*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}

path "auth/approval/scopes" {
  capabilities = ["list", "sudo"]
}

path "auth/approval/scopes/*" {
  capabilities = ["create", "read", "update", "delete", "list", "sudo"]
}

path "auth/approval/pending" {
  capabilities = ["list", "read", "sudo"]
}

path "auth/approval/pending/*" {
  capabilities = ["delete", "update", "sudo"]
}
```

Write the policy with a root token.
Then give the policy to the operator token only.
Never give this policy to an agent token.

```shell
bao policy write approval-admin approval-admin.hcl
```

```shell
bao write auth/approval/agents/bot-1 \
    allowed_policies=agent-readonly \
    allowed_scopes=deploy
```

The write returns a generated enrollment token one time.
Store that token in the agent secret store at once.
The plugin stores only a hash of the token.
A hash is a one-way digest of the token.
Supply `enrollment_token` to choose or rotate the token.
Set `rotate_token=true` to rotate on the server instead.
The write returns the fresh token one time.
The old token stops work at once.
An enrolled name always needs its token at login.
This rule holds with `require_enrollment=false` too.
Two agent names that differ only in letter case conflict.
The plugin refuses the second enrollment.
An update without a token keeps the current token.

Set `require_enrollment=true` in the mount config.
Then each login must present its enrollment token.

```shell
bao write auth/approval/login \
    agent_id=bot-1 \
    agent_token="$AGENT_TOKEN" \
    reason="read the deploy config"
```

The prompt shows the enrolled agent as a verified fact.
Approval issues the agent allowed policies.
It does not issue the mount policies for an enrolled agent.
OpenBao also attaches identity and group policies to the token.
Do not attach policies to the agent identity entity or its groups.
A presented token is always checked.
A bad token never falls back to the self-asserted flow.
With `require_enrollment=false`, a login with no token
keeps the self-asserted alpha flow.
A login may ask for fewer policies than its ceiling.
Add `requested_policies=agent-readonly` to the login.
Each entry must be in the ceiling for that login.
The ceiling is the scope policies for a scope login.
It is the agent allowlist for an enrolled login.
It is the mount policies for a self-asserted login.
A request outside the ceiling fails before notification.
The prompt shows the subset, not the full ceiling.
Omit the field to receive the full ceiling set.
Set `disabled=true` on an agent to stop its logins.
Delete the agent record to remove the enrollment.

## Scope profiles

A scope profile is a named preset.
It maps one friendly name to policies and limits.
Scope administration needs a root token or sudo capability.

```shell
bao write auth/approval/scopes/deploy \
    title="Production deploy" \
    description="Deploy to production hosts." \
    policies=deploy-prod \
    default_ttl=300 \
    max_ttl=900 \
    token_num_uses=2 \
    required_claims=target
```

Grant the scope in the agent `allowed_scopes` list.
The agent then requests the scope at login.

```shell
bao write auth/approval/login \
    agent_id=bot-1 \
    agent_token="$AGENT_TOKEN" \
    scope=deploy \
    requested_ttl=600 \
    claims='{"target":"web01"}' \
    reason="deploy the new build"
```

The `claims` map needs JSON in the bao CLI.
A scope login needs enrolled identity.
A scope outside `allowed_scopes` fails before notification.
A missing required claim also fails before notification.
The effective lifetime is the requested value, clamped.
Clamped means cut to `max_ttl` if the request is larger.
No requested value means `default_ttl` applies.
`token_num_uses` limits token uses. Zero means no limit.
Each authenticated request uses one use.
That includes `auth/token/lookup-self`.
A one-use token burns its use on a lookup-self check.
Budget uses for each call the helper must make.
Set two uses for kubectl because the credential lease needs one left.
The review page offers force single use only when no scope use limit is set.
Set `no_default_policy=true` to omit the default policy.
Set `bind_to_source=true` to bind tokens to the source address.
The mount or the scope can enable the binding.
The token then works only from that source IP address.
A command proxy token binds to the proxy address.
The prompt states that identity and group policies also apply.

## Structured claims

A claim is a named value in a login request.
Examples are a target host and a command digest.
A digest is a hash of the exact command bytes.
Send claims as a JSON map in the bao CLI.

```shell
bao write auth/approval/login \
    agent_id=bot-1 \
    agent_token="$AGENT_TOKEN" \
    scope=deploy \
    claims='{"target":"web01","command_sha256":"abc123"}' \
    reason="deploy the new build"
```

Limits: at most 8 claims.
Each key matches `^[a-z0-9_]{1,32}$`.
Each value is at most 512 bytes.
Values must contain only printable ASCII characters.
Printable ASCII means code points 0x20 to 0x7E.
The total prompt must be at most 4096 bytes.
A bad claims map fails before any notification.
The prompt and review page show each claim.
The webhook body carries a `claims` object.
Approval stamps claims into token metadata.
Each key gets a `claim_` prefix, for example `claim_target`.
A helper can read metadata with `auth/token/lookup-self`.
It can check `claim_command_sha256` against its own digest.
Lookup-self uses one token use.
A one-use token burns its use on that check.
Give such a helper at least two uses, or verify another way.

## Review page

Each notification carries a review URL.
The ntfy message opens it on tap.
It also has a Review action.
The webhook body has a `review_url` field.
The page shows verified facts in one card.
It shows caller text in a labeled unverified card.
Claims appear in a monospace box in an unverified card.
The page works only from mesh-joined devices.
OpenBao is never on the open web for this plugin.
The view token gates the page in constant time.
Opening the page changes no state.
But the live page embeds the action token in its form.
Any holder of the URL can fetch and submit that form.
So the review URL carries full approval authority.
That authority ends at decision or expiry.
It is short-lived and bound to one request.
Browser history and logs may keep the URL.
Treat the review URL as a secret until it expires.
Opening the page changes no state.
The form can lower the token lifetime.
It can also force a single-use token.
It can never raise a limit past the resolved scope.
Set `require_review=true` to disable direct actions.
Then the approver must open the review page to decide.

## Pending requests

An operator can list live pending requests.
The list needs a root token or sudo capability.
It shows agent id, age, and notifier type.
It never shows a capability token or a secret.

```shell
bao list auth/approval/pending
bao read auth/approval/pending
bao delete auth/approval/pending/<request-id>
```

`bao list` shows live request ids only.
`bao read` shows each request in full.
It also shows terminal async entries.
A terminal entry waits for poll collection.
Its id, state, and age appear in `terminal_keys`.
Delete a terminal entry by id to free its slot.
Delete cancels one live request.
The waiting login ends as denied.
An async login polls as denied after a cancel.
Pending state is in memory only.
A plugin reload cancels each waiting login.

## Providers

| Provider | Transport | Decision path |
| --- | --- | --- |
| `ntfy` | Push notification with action buttons | Buttons post to the callback URL. |
| `webhook` | JSON POST to a bridge endpoint | The bridge posts a body to the callback URL. |

A new provider is one file plus an `init()` registration.
The factory validates its own config keys.
Core config handlers name no provider.

## Client helpers

The `bao-approval-helper` binary ships in the flake.
It serves kubectl, privilege, and SSH flows.
Each run asks approval for one scoped token.
A NixOS module adds the doas gate for privilege.
See `nix/README.md` for config and the doas decision.

## Upgrade

Never overwrite an existing plugin catalog entry.
A checksum mismatch can lock a mount.
Recovery can need a full disable and re-enable.
Disable of a mount wipes its stored data.

Register each release as a distinct version.
Put the new binary on every node first.
Then register the new version:

```shell
SHA256=$(sha256sum /etc/openbao/plugins/openbao-plugin-auth-approval | cut -d' ' -f1)
bao plugin register \
    -sha256="${SHA256}" \
    -command="openbao-plugin-auth-approval" \
    -version=v0.0.1-alpha.1 \
    auth openbao-plugin-auth-approval
```

Tune the mount to the new version:

```shell
bao auth tune -plugin-version=v0.0.1-alpha.1 approval
```

Reload the plugin:

```shell
bao plugin reload -plugin=openbao-plugin-auth-approval
```

The mount runs the old version until the reload.
A reload cancels each waiting login.
Pending state lives in memory only.

Mount without a version uses catalog precedence.
Unversioned entries come first.
The highest semantic version comes next.
Built-in plugins come last.
Pin the version for predictable upgrades and rollback.

## Related plugin

The same author maintains a Nebula secrets plugin.
See [openbao-plugin-secrets-nebula](https://github.com/suorcd/openbao-plugin-secrets-nebula).
It manages Nebula CA and node certificates in OpenBao.

## License

MIT. See [LICENSE](LICENSE).
