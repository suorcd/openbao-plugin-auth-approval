# Flows

This page describes the main request and data flows.

## Login and approval, synchronous

1. An agent sends `agent_id`, `reason`, optional `agent_token`, `scope`, `requested_policies`, `requested_ttl`, `claims`, and `async`.
2. The plugin checks the source rate limit.
3. The plugin loads mount config.
4. If enrollment is required or a token is present, the plugin checks the agent record and token hash.
5. A valid enrolled login refunds the source rate token and consumes an agent rate token.
6. A self-asserted login checks that the name is not an enrolled name, including letter case.
7. The plugin validates claims.
8. The plugin resolves the scope, required claims, token lifetime, use limit, default policy option, and source binding.
9. The plugin resolves the policy ceiling and optional requested subset.
10. The plugin builds a sanitized prompt and checks the prompt size.
11. The plugin builds the auth template and adds the request to the pending store.
12. The plugin sends the notification and logs one request event.
13. The approver approves or denies through a notification action or the review page.
14. The callback path checks the action capability token.
15. The plugin rechecks all token controls against current storage.
16. On approval, OpenBao gets the auth template with the reviewer overrides.
17. The plugin logs one decision event.
18. A timeout or shutdown logs one expiry event.
19. The sync path removes the pending entry before return.

## Review page flow

1. The notification carries a review URL with a view capability token.
2. GET renders the pending request and never changes state.
3. The page shows verified facts and caller text in separate cards.
4. Claims show in an unverified card.
5. The live page embeds the action token in one form.
6. The form posts to the callback path with `via=review`.
7. A reviewer may lower TTL and may force one use when the scope sets no use limit.
8. The callback returns a short confirmation page.

## Async poll flow

1. Login with `async=true` stores the request and returns `request_id`, `poll_token`, `status`, and `expires_in_seconds`.
2. A watcher records expiry or shutdown.
3. A callback records the decision under the store lock.
4. Poll with `request_id` and `poll_token` returns `pending`, `approved`, `denied`, or `expired`.
5. An approved poll rechecks token controls and returns the token one time.
6. Terminal entries wait up to 5 minutes for collection.
7. A terminal expired entry signals the watcher and logs one expiry line.

## Enrollment flow

1. An admin writes `agents/<name>` with `allowed_policies`, `allowed_scopes`, and an optional token.
2. A generated token is 32 random bytes in URL-safe base64.
3. A supplied token must have at least 16 characters.
4. Storage holds only a SHA-256 hash of the token.
5. A create checks for a name that differs only in letter case from an enrolled name.
6. A login with a token always checks the hash.
7. A bad token, disabled record, or unknown agent returns one general error.
8. Admin reads return `enrollment_token_set` and never return the token or hash.
9. Rotation returns the new token one time and stops the old token at once.

## Scope flow

1. An admin writes `scopes/<name>` with a title, policies, limits, and optional claims.
2. A scope login needs enrolled identity and an `allowed_scopes` grant.
3. Required claims must be present and non-empty.
4. Lifetime is clamped to `max_ttl`; zero request uses `default_ttl`.
5. The scope can set `token_num_uses`, `no_default_policy`, and `bind_to_source`.
6. Scope policies replace the agent allowlist for that login.
7. A requested policy subset must stay inside the resolved ceiling.
8. The prompt shows the resolved subset and scope facts.

## Issuance recheck

Before the token mint, the plugin reloads current storage and checks:

- The mount config still exists.
- An enrolled agent still exists, is enabled, and has the same token hash.
- A scope still exists and stays in the agent allowed scopes.
- Current permitted policies still contain every approved policy.
- Current token TTL, max TTL, use limit, default policy option, source binding, required claims, and enrollment rules match the approved template.

Any mismatch refuses the login.

## Notifier flow

1. Config write validates the selected provider with its factory.
2. The backend builds or reuses a cached outbound HTTP client from CA and TLS server name.
3. Secret keys stay write-only in storage.
4. Config read returns non-secret values and `*_set` booleans for secrets.
5. The notifier receives sanitized caller text and verified facts in separate fields.
6. `ntfy`, `webhook`, or both render the prompt without a secret value.
7. An outbound failure returns one general error to the caller and logs the detail.
8. A changed URL clears secrets bound to the old endpoint.

## MCP proxy flow

1. `/mcp` requires a bearer credential on each POST.
2. The proxy hashes the credential and maps it to one agent in constant time.
3. `request_approval` needs `scope`, `path`, and `reason`.
4. The proxy checks allowed scopes and path prefixes, adds the path as a claim, and checks the per-agent rate limit.
5. The proxy reserves a concurrency slot and logs in to the plugin with its file-held enrollment token.
6. The proxy stores the poll token and path in a handle; the agent gets only the handle.
7. `poll_approval` allows one poll in flight for each handle.
8. `read_secret` requires the exact approved path, an approved handle, and a live token.
9. The issued token and poll token stay inside the proxy.
10. Handles expire at `expiresAt`; expiry clears stored tokens and releases pending slots once.

## Helper flows

### kubectl

1. The helper validates role and namespace.
2. It logs in with role and namespace claims.
3. It posts to `kubernetes/creds/<role>` with the approved token.
4. It prints ExecCredential JSON to stdout.
5. Use two token uses because OpenBao refuses a lease on the last use.

### priv

1. Root reads only the fixed root-owned config.
2. The helper checks the invoking user against `allowed_users`.
3. It checks root ownership of the command path, target, and parent directories.
4. It opens the ELF before approval and hashes it.
5. It logs in with command digest, readable command, cwd, and host claims.
6. It checks metadata with `lookup-self`, rechecks the file hash, then execs by fd with a scrubbed environment.

### ssh

1. The helper validates principal, target, and signing role.
2. It creates one ephemeral ed25519 key in tmpfs.
3. It logs in with target, principal, command, `target_enforced=false`, and role claims.
4. It signs the key through `ssh/sign/<role>` with the approved token.
5. It runs ssh with the certificate, then removes the key material.
