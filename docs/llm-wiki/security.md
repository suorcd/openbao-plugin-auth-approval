# Security model

This page summarizes `SECURITY.md` and the code controls.

## Trust boundary

OpenBao runs on a private mesh or LAN.
Never expose OpenBao on the open web.
The login path has no authentication.
Any host on the mesh can call login.

`agent_id` is self-asserted without enrollment.
Do not trust `agent_id` as proof of identity.
Do not trust `reason` or claim text.
Show caller text as unverified in each prompt.
Show server-verified facts in a separate section.

An owner can join this trust boundary with enrollment.
Enrollment binds one name to one token hash and allowlists.
A presented token is always checked.
A failed check returns one general agent error.
Agent names that differ only in case conflict.
Enrollment tokens are stored only as hashes.

## Human decision gate

The token is issued only after a human approves.
A deny, timeout, shutdown, or invalid decision issues no token.
The token is not renewable.
A scope can set a lifetime ceiling, use limit, default policy option, and source binding.
Reviewer overrides can lower lifetime.
Force single use applies only when the scope sets no use limit.
Claims are information, not a control.
A helper must check the claim against its own input.

## Capability tokens

Each request has a fresh 256-bit secret.
Action, view, and poll tokens are HMAC-SHA256 values with different labels.
The raw secret stays in process memory.
The callback checks the action token in constant time.
The review page checks the view token in constant time.
The poll path checks the poll token in constant time.
A real decision consumes the request once.
A replay finds no request.
A bad callback token leaves the request alive.
An unknown id and a bad token return the same error.

## Pending state

Pending requests live in one active node.
A performance standby forwards to the active node.
A reload, seal, or HA step-down cancels waiting requests.
Pending caps: 16 total by default, 4 per source address, 8 per enrolled agent.
A source address and an enrolled agent can also be rate limited.
The source token bucket has burst 4 and refill 0.1 per second.
The bucket table has 4096 entries and evicts the oldest entry when full.
A valid enrolled login uses an agent bucket instead of the source bucket.
A refused login sends no notification.
A failed agent check returns one general error.

## Prompt and review safety

Caller text is sanitized before any notifier call.
Whitespace becomes one ASCII space.
Non-printable characters are removed.
Other non-ASCII printable characters are escaped.
`agent_id` is limited to 64 safe characters.
`reason` is limited to 256 characters.
Claims are limited to 8 entries, 512 bytes each, and printable ASCII.
The total prompt is limited to 4096 bytes.
The review page uses `html/template` escaping.
Confirmed or expired review pages show simple HTML status text.

## Notifier and URL safety

Notifier and callback URLs require HTTPS except on loopback IPs.
The outbound HTTP client uses TLS 1.2 minimum and a 10 second timeout.
The client refuses every redirect.
The cached client digest covers CA bundle and TLS server name.
A changed URL clears secrets bound to the old endpoint.
Config reads never return a secret value.
Secret confirmation uses `*_set` booleans.
Notifier errors return one general error to the caller; detail goes to the log.
The webhook body and ntfy actions carry capability tokens; treat them as secrets.

## Audit logs

The plugin writes one structured line for each request, decision, and expiry.
The line carries the event name, request id, and source address.
A decision line carries the action and the callback source address.
The plugin logs no capability token and no claim value.
Admin cancels log as decisions.
The MCP proxy writes JSON audit lines for auth, request, poll, and read events.
MCP audit logs never write a token, credential, reason, or claim value.

## Source and identity controls

`bind_to_source=true` sets `BoundCIDRs` to the login source IP as a `/32` or `/128`.
The mount or a scope can enable it.
The login fails if the source is not an IP.
A scope can set `NoDefaultPolicy` to omit the default policy.
Enrolled tokens can carry identity and group policies.
Do not attach policies to the entity or its groups.
The prompt states that identity and group policies also apply.

## Recheck before mint

Before the token mint, the plugin reloads current storage.
It checks policies, enrollment, scope, token lifetime, max lifetime, use limit, required claims, default policy option, and source binding.
Any change refuses the login.
This covers sync and async issuance.
Current open bug #170 tracks async reviewer overrides failing this check.

## Helper security

Root and priv use a fixed root-owned config path.
Root checks the config file, parent directory, token file, CA file, and command ownership.
A symlink gets owner and parent checks, not mode checks.
The priv helper opens the ELF before approval, hashes it, and execs by fd.
Scripts are refused by the priv helper.
`priv` verifies approved claims with `lookup-self` and rechecks the file hash.
`kubectl` validates role and namespace before the request.
`ssh` validates principal, target, and role.
SSH sends target, principal, command, role, and `target_enforced=false` claims.
The SSH target claim is not enforced by the certificate.
The SSH role and CA policy must limit principals and lifetime.
SSH key material stays in a private tmpfs directory and is removed on exit or signal.

## MCP proxy security

Each HTTP request needs a bearer credential.
Identity comes from the credential, never from arguments.
Credentials compare by SHA-256 in constant time.
Each agent has allowed scopes and allowed path prefixes.
`request_approval` requires one path in the allowlist and adds it as a claim.
`read_secret` requires the exact approved path.
One poll may be in flight for a handle.
Handles expire at approval timeout plus 5 minutes.
Expiry clears stored tokens and poll tokens.
The agent never receives the enrollment token or issued token.
The proxy config file and secret files have ownership and mode checks.
The HTTP server has read header, read, write, and idle timeouts.
The proxy rate limit applies to request, poll, and read calls.
The default rate is 6 per minute to match the plugin agent bucket.

## Design limits

- Pending state is in memory of one node.
- The notification channel is the approver.
- Claims are information, not a control.
- The proxy holds all enrollment tokens.
- The minion executor is a template only.
- A live k3s cluster has not verified the proxy or minion manifests.
- No real MCP client has verified interop.

## Open security review issues

- #158: Mermaid architecture and data flow docs.
- #170: async poll refuses reviewer overrides.
- #171: terminal async entries count toward pending caps.
- #172: malformed minion image digests pass config load.
- #173: minion Job labels are not validated.
- #174: notifier fallback clients follow redirects.
- #175: review page lacks cache and framing headers.
- #176: proxy handles expire only on the next tool call.
- #177: split plan for the `cmd-proxyd` command proxy.
