# Security policy and threat model

Read this file before you deploy this plugin.
It states what the plugin protects.
It states what the plugin does not protect.
Read the [LLM wiki diagrams](docs/llm-wiki/diagrams.md) for the data flows.
Read the [LLM wiki security page](docs/llm-wiki/security.md) for the controls.

## Terms

- Agent: a program that requests a token.
- Approver: the person who approves or denies a request.
- Capability token: a secret value for one request only.
- Mount: one configured copy of this plugin.
- Notifier: code that sends a request to the approver.
- Pending request: a login request that waits for a decision.

## Design limits

Pending state lives in the memory of one node.
A reload, seal, or step-down cancels waiting requests.
The notification channel is the approver.
A reader of the channel can approve or deny a request.
Claims are information, not a control.
The approver sees caller values. A helper must enforce them.
The MCP proxy holds all enrollment tokens for its agents.
A proxy compromise can impersonate each agent.
The minion executor is a template only.
No live cluster has verified it.

## What a human decision gates

The plugin issues a token after a human approves.
The token has the mount policies.
The token has a short lifetime from mount config.
The token is not renewable.
A deny decision issues no token.
A timeout issues no token.

Without enrollment, the plugin does not verify identity.
Enrollment is opt-in in the alpha release.

## The login path has no authentication

Any host that can reach the listener can call login.
That host can trigger an approval prompt.
That host can assert any `agent_id` value.
Rate limits bound the prompt rate per source address.
A valid enrolled token uses the agent rate bucket instead.
A source address can hold at most 4 pending requests.
An enrolled agent can hold at most 8 pending requests.
A pending cap bounds the total waiting requests.
A refused login sends no notification.

Deploy OpenBao only on a private network.
A Nebula mesh is the intended network.
A WireGuard network or a LAN also works.
Never put this listener on the open web.

OpenBao has a `public_routes` listener option.
OpenBao has an `allowed_public_paths` mount option.
Both options need explicit operator opt-in.
This plugin assumes a private listener.
Wider exposure is an operator decision.
Wider exposure is never a default here.

## `agent_id` is self-asserted

Self-asserted means the caller chooses the value.
The `reason` text is also caller text.
The prompt marks both values as unverified.
The prompt shows server-verified facts separately.
Verified facts are the mount and the policies.
Verified facts are the token lifetime and source address.
The source address is the address that OpenBao reports.
It is the direct peer by default.
OpenBao can replace it with a forwarded address.
That happens when `x_forwarded_for_authorized_addrs` is set.
Use that setting only for trusted proxy addresses.

An approval is a human decision only.
It is not proof of who is asking.
Read the verified facts before you approve.
Treat caller text as a claim, not as evidence.

Enrollment changes this for one mount at a time.
Set `require_enrollment=true` to require agent identity.
The agent presents its enrollment token at login.
The plugin checks the token hash before any notification.
The prompt then shows the enrolled agent as verified.
Approval issues only that agent allowed policies.
An enrolled login gets an entity alias.
OpenBao also attaches entity and group policies to the token.
Do not attach policies to these entities.
The prompt states that identity and group policies also apply.
A presented token is always checked.
A bad token never falls back to the self-asserted flow.
A failed agent check uses one general error text.
Agent administration needs a root token or sudo capability.
Agent names that differ only in letter case conflict.
The plugin refuses the second enrollment.
The plugin stores only a hash of each enrollment token.

## One policy list per mount

Self-asserted logins on a mount get the mount policies.
Enrolled logins get only their allowed policies.
Use two mounts for two privilege tiers.
One example is a read-only mount.
One example is a deploy mount.

## The notification channel is a trust boundary

The notification carries the capability token.
Notifier and callback URLs need HTTPS except on loopback.
Any reader of the channel can approve or deny.
The channel must be authenticated or private.
An ntfy topic with open read access is not acceptable.
Use an authenticated ntfy topic.
Use a dedicated publish-only user for the plugin.
Give the approver a separate read credential.
Treat a webhook body as secret for the same reason.
Protect the webhook endpoint with a token or a private network.

## The capability token authorizes the decision

Each request gets a fresh 256-bit secret.
The approve and deny bodies carry a derived token.
The callback path checks the token in constant time.
A request id alone is never sufficient.
A wrong token returns the same error as an unknown id.
A wrong token leaves the request alive.
The real approver can still act after a bad attempt.
A valid decision consumes the request one time only.
A replay of the same body finds no request.
The token stays out of token metadata and responses.

## Bound source addresses

`bind_to_source=true` sets BoundCIDRs on each issued token.
Set it on the mount or on a scope.
The token then works only from that source IP address.
An IPv4 source gets a /32. An IPv6 source gets a /128.
The login fails if the source is not an IP address.
The MCP proxy token binds to the proxy address.
The proxy spends the token itself, so the binding works.

## Audit logs

The plugin writes one structured log line for each request.
It writes one line for each decision and each expiry.
Each line carries the event name and the request id.
A decision line carries the callback source address.
The plugin never logs a capability token or a claim value.

## Pending state lives in memory

Pending requests live in one plugin process.
The plugin forwards work from a performance standby node to the active node.
The pending state stays on the active node.
A reload cancels each waiting login.
A seal or a restart cancels each waiting login.
An HA step-down cancels each waiting login.
A client disconnect orphans the prompt.
The approver tap then finds no request.
Set `callback_base_url` to a node in the cluster.
A request to a standby node forwards to the active node.

## Config is secret

Mount config can carry notifier credentials.
Config storage is seal wrapped where the seal supports it.
Barrier encryption covers the storage in all cases.
A config read never returns a secret value.
It returns a `*_set` boolean value instead.
A config write needs a root token or the sudo capability.
A config write is equal to administrator access.
It sets the token policies and the notifier URL.
Treat config backups as secret material.
Treat the whole mount config as secret.

## Report a vulnerability

Use GitHub private vulnerability reporting for this repository.
It is enabled on the repository.
Do not open a public issue for a vulnerability.
Give steps that reproduce the problem.
Give the plugin version and the OpenBao version.
We reply on the private report thread.

## Scope profiles

A scope is an admin-defined preset of policies and limits.
Only an enrolled agent with the scope in `allowed_scopes`
can request it. The check runs before any notification.
The lifetime cap and use limit come from the scope.
The caller cannot raise either limit.
A scope can set `no_default_policy=true`.
That option omits the default policy from issued tokens.
Scope administration needs a root token or sudo capability.

## Review page

The review page is unauthenticated at the HTTP layer.
A per-request view token gates it in constant time.
The view token is distinct from the action token.
GET never mutates state. A scanner cannot approve.
But the live page embeds the action token in its form.
Any holder of a live review URL can fetch that form.
That holder can then approve or deny the request.
So a review URL carries full approval authority.
That authority ends at decision or expiry.
Treat the review URL as a secret until then.
All caller text is HTML-escaped by html/template.
The form posts the action token to the callback path.
Reviewer overrides can lower lifetime only.
Force single use applies only when the scope sets no use limit.
Exposure beyond the Nebula mesh needs operator opt-in.
Listener public routes and mount allowed public paths
are that explicit opt-in. Do not enable them by default.

## Structured claims

Claims are caller-supplied values.
Validation bounds them, but it does not prove them.
The plugin caps the total prompt size at 4096 bytes.
The human approves the exact claim values shown.
Token metadata then binds the token to those values.
A helper must still check the claim against its own input.
A digest claim only helps if the helper recomputes it.

## Async poll

OpenBao stops a sync login after 90 seconds.
Use async mode for a wait above 90 seconds.
The poll token is a per-request capability token.
It differs from the action and view tokens.
A wrong poll token collects nothing.
A terminal result collects one time only.
An unknown request polls as expired.
Polling never extends the pending lifetime.
Async entries count against the pending cap.
