# AGENTS.md

Read this file before you change this repository.

## Language

Write all text in ASD-STE100 Simplified Technical English.
Use STE as much as possible.
You may use necessary technical words.
Define each technical word at first use.
Use short sentences.
Use a maximum of 20 words in an instruction sentence.
Use a maximum of 25 words in a description sentence.
Give one instruction in each sentence.
Use the active voice.
Use one term for one concept.
Do not use synonyms for the same concept.
Apply these rules to code comments.
Apply these rules to commit messages.
Apply these rules to issues and pull requests.
Apply these rules to user documentation.

## Glossary

- OpenBao: a secrets manager. It issues tokens and controls access to secrets.
- Plugin: a separate program. OpenBao starts it and sends requests to it.
- Mount: one configured copy of a plugin. A mount has its own path and config.
- Agent: a program that requests a token. An agent is not a person.
- Notifier: code that sends an approval request to a person.
- Callback: a request that gives the approve or deny decision.
- Capability token: a secret value. It proves permission for one action only.
- Pending request: a login request that waits for a decision.
- Scope: a named set of policies, limits, and required claims.
- Claim: a named value in a request. An example is a target host name.

## Work order

Follow the roadmap in issue #23.
Do the issues in the roadmap order.
Do not start a later issue before its dependencies.
Version 0.1.0 has no enrolled agent identity.
Version 0.2.0 adds enrolled identity, scopes, and the review page.
Keep each pull request small.
Put one issue in each pull request.
State any exception in the pull request body.

## Trust boundary for version 0.1.0

OpenBao runs only on the Nebula mesh.
Never put OpenBao on the open web.
The login path has no authentication.
Any host on the mesh can send a login request.
The `agent_id` value is self-asserted in version 0.1.0.
Self-asserted means the caller chooses the value.
Do not trust `agent_id` as proof of identity.
Do not trust the `reason` text.
Show caller text as unverified in each prompt.
Show server-verified facts separately from caller text.
All approved logins on one mount get the mount policies.
Use two mounts for two policy tiers in version 0.1.0.

## Code rules

Write the new test first for each feature.
Run the new test.
Show that it fails before the code change.
This failing state is red.
Then write the code.
Run the test again.
Show that it passes after the code change.
This passing state is green.
Put red and green evidence in the pull request.
Give the test name.
Give a short summary of the failing output.
Give a short summary of the passing output.
State clearly if a test came after the code.
Do not claim red-first work that did not happen.
Write tests with each change.
Run `go build ./...` before you push.
Run `go vet ./...` before you push.
Run `go test -race ./...` before you push.
Keep provider names out of the config handlers.
Put provider settings in the opaque `notifier_config` map.
Never return a secret value from a config read.
Return a `*_set` boolean value instead.
Keep a stored secret if an update omits it.
Remove a secret only with an explicit clear flag.
Sanitize caller text before you send a notification.
Bound every map, list, and string from a caller.
Fail with an error response. Do not panic.

## GitHub rules

End every GitHub post with the AI trailer.
The trailer has exactly these two lines:

```text
---
Work done by AI. Harness: Muse. Model: Muse Spark 1.3.
```

Put the trailer in each pull request body.
Put the trailer in each issue comment.
Put the trailer in each review comment.
Check the trailer on GitHub after you post.
Do not merge your own pull request.
Wait for review by Archie.
Comment on the pull request itself.
State what you did in that comment.
State what you found in that comment.

## Commands for Archie

Archie uses the fish shell.
Write commands for Archie in fish syntax.
Do not write bash syntax for Archie.
