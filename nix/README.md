# Client helpers

The helper binary is `bao-approval-helper`.
It holds no ambient credential.
Each run asks a human to approve one scoped token.
It spends that token and exits.
Agent containers hold only an enrolled identity.

Subcommands:

- `kubectl` returns one ExecCredential for kubectl.
- `priv` runs one approved command as root.
- `ssh` signs one ephemeral SSH key and connects.

## doas decision

doas gates the privilege helper. sudo does not.
Neither tool can express a dynamically approved command.
The helper itself must ask for approval.
What doas gates is invocation of the helper.
One rule permits the agent user to run it as root.
No persist rule exists. Cached auth is the opposite
of per-command approval.
doas config is smaller and easier to audit than sudo.
sudo logging is richer. No concrete gap needs it yet.

There is no setuid wrapper.
A setuid binary would let any local user forge
`DOAS_USER` and defeat the helper allowlist.
doas runs the helper as root instead.
The priv enrollment token file stays root-only.

## Config

Two identities exist. Do not share one token.

The priv identity is root-only.
Its config is `/etc/bao-approval-helper/config.json`.
Its token file is root-only, mode 0400.
Enroll it with the priv scope only.
As root, the helper reads that fixed path only.
It refuses `-config` and `BAO_APPROVAL_CONFIG`.
It refuses scope and role override flags.
It checks root ownership of the config, its directory,
the token file, the CA file, and the command.
Group or world write access is a refusal.

The agent identity serves kubectl and ssh.
Its config is `/etc/bao-approval-helper/agent.json`.
Its token file is readable by the agent user.
Enroll it with the kubectl and ssh scopes only.
Never grant it the priv scope.
An agent user may pass `-config` for these two commands.
That is safe only because no root execution follows.
A token holder can request approval without the helper.
The human prompt is still the gate for each token.
Server-side Kubernetes and SSH roles must enforce
the namespace, principal, and lifetime limits.
Do not rely on client-side secrecy for that identity.

Each config file is JSON.
It names its enrollment token file.
It holds no secret value.
Never put a secret value in a config file.
The Nix store is world-readable.
A config source in the store stays readable there.
Mode 0400 on the `/etc` copy does not hide it.
The same rule applies to the agent config source.
Only names and paths belong in either config.
Deploy token files with a secrets tool.
Use sops-nix or agenix for each token file.
Put each token under `/run/secrets` at run time.
Point `agent_token_file` at that run-time path.
Never build a token file with `builtins.toJSON`.
Never commit a token file to a Nix expression.

NixOS installs `/etc` files through symlinks.
The helper follows each symlink with `os.Stat`.
It judges the target file, not the symlink.
A symlink to a root-owned safe file passes.
A symlink to a writable target is a refusal.
The parent directory gets the same check.

```json
{
  "bao_addr": "https://bao.mesh.example:8200",
  "mount": "auth/approval",
  "agent_id": "bot-1",
  "agent_token_file": "/run/secrets/bao-agent-token",
  "ca_cert_file": "/etc/ssl/mesh-ca.pem",
  "allowed_users": ["agent"],
  "priv_scope": "priv",
  "kubectl_scope": "k8s-deploy",
  "kubernetes_role": "deploy",
  "kubernetes_namespace": "prod",
  "ssh_scope": "ssh",
  "ssh_role": "agent"
}
```

`bao_addr` must use https.
Plain http works on loopback only.
OpenBao itself stays on the Nebula mesh.

## NixOS module

```nix
{
  imports = [ inputs.approval.nixosModules.default ];

  services.bao-approval-helper = {
    enable = true;
    agentUser = "agent";
    configFile = ./priv-config.json;
    agentConfigFile = ./agent-config.json;
  };
}
```

The module installs the helper package.
It adds doas rules for the agent user.
doas matches the command path literally.
The rules permit the system profile path.
They also permit the package store path.
Set `doas.enable = false` for kubectl and ssh only.
Then `agentUser` is not required.
It creates no setuid wrapper.
It installs the priv config at the fixed path.
That file is mode 0400 and root-owned.
It installs the agent config at its fixed path.
Deploy each token file with your secrets tool.
Keep the priv token root-only.
Keep the agent token readable by the agent user only.
The module warns about store-readable config sources.
Heed that warning before you add any field.

## kubectl

Use the helper as an exec credential plugin.

```yaml
users:
  - name: approved
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: bao-approval-helper
        args: ["kubectl"]
        interactiveMode: Never
```

Each kubectl call asks for approval.
Denial returns no credential and an error.
Nothing static sits on disk.
Standard output carries ExecCredential JSON only.
Errors and progress text go to standard error.
Never wrap the helper in a noisy shell script.
A stray line on standard output breaks kubectl.
`interactiveMode: Never` closes standard input.
Approval still works through the notification.
Give kubectl a timeout past the approval wait.
Set the scope `token_num_uses` to 2 for kubectl.
OpenBao refuses a leased secret on the last token use.
The credential request spends one use and leaves one use.
The review page does not offer force single use for this scope.
That path takes POST only, never GET.
Set `kubernetes_namespace` in the agent config.
Or pass `-namespace` on the command line.
Some roles require a namespace in the request.
The role and namespace ride as caller claims.
The scope policy needs update on that path.
Use `capabilities = ["update"]` for the creds path.

## Privilege helper

```shell
doas bao-approval-helper priv -- systemctl restart sshd
```

The helper checks the invoking user first.
A user outside `allowed_users` gets no prompt.
It resolves the executable to a canonical path.
It opens the executable before the approval wait.
Only ELF binaries run. Scripts are a refusal.
Execution uses the open file, not the path.
A path swap during the wait cannot change the code.
The helper rehashes the path after approval too.
It digests path, argv, user, host, and directory.
Approval claims carry the digest, the readable
command, the working directory, and the host.
The helper verifies each claim with lookup-self.
Lookup-self burns one token use by design.
Set the scope `token_num_uses` to 1 for that burn.
A digest mismatch refuses. Nothing executes.
The command runs with a scrubbed environment.
doas keeps no caller environment for the helper.
The helper sets a fixed `PATH` for the command.
That path is `/run/current-system/sw/bin:/usr/bin:/bin`.
It sets `HOME`, `USER`, and `LOGNAME` to root values.
Only `TERM` passes through from the caller.
`KUBECONFIG` and `SSH_AUTH_SOCK` do not pass.
Pass an absolute command path to be safe.
A bare name resolves through the scrubbed path.
Your shell path does not apply under doas.

Many NixOS commands are wrapper scripts.
A wrapper starts with `#!` and runs a real binary.
The helper refuses every non-ELF command.
That refusal is deliberate. Scripts can change.
Call the real ELF binary behind the wrapper.
Find it with `readlink -f` on the wrapper target.
Read the wrapper to learn its fixed arguments.
Pass those arguments to the real binary yourself.
Prefer packages built with `makeBinaryWrapper`.
Never approve a shell to reach a wrapper.
A shell approval approves every later command.

## Ephemeral SSH

```shell
bao-approval-helper ssh -principal agent web01
```

The helper makes one ed25519 keypair in tmpfs.
It validates the principal and the target first.
Approval claims carry the principal, target host, command, and role.
An empty command claim names `interactive shell`.
The prompt shows the role claim for the signing role.
The prompt shows `target_enforced = false` for the target claim.
The target claim is not enforced.
The certificate works on each host that trusts the CA.
The helper signs the key through the SSH engine.
The private key file has mode 0600.
The certificate file also has mode 0600.
Both files live in a private tmpfs directory.
It connects, then wipes all key material.
Put ssh flags before the target host.
Text after the target is a remote command.
Example: `ssh -principal agent web01 uptime`.
That text runs `uptime` on the remote host.
Set the scope `token_num_uses` to 1.
The one use spends at `ssh/sign/<role>`.

Set up the SSH CA role with care.
Set `key_type = "ca"` and a default issuer first.
Set `allow_user_certificates = true` on the role.
An empty `allowed_users` permits no users at all.
List the principals there, or use `"*"`.
Set `default_extensions` with `permit-pty`.
Without it, interactive logins get no terminal.
Example: `{"permit-pty": ""}` as the extensions map.

SSH roles cannot constrain a force-command value.
A bare token holder could sign a different
force-command after a human approves a login.
The prompt shows the principal, target, command, and role claims.
It also shows that the target claim is not enforced.
The SSH role must limit principals and lifetime.
Do not grant the agent identity any wider scope.

## Response wrapping

Response wrapping was evaluated for handoff.
The helper calls the API directly instead.
Wrapping adds a round trip and a second token.
That round trip complicates use budgeting.
No intermediate buffer holds a token here.
One process approves, spends, and exits.

## Honest limits

Unit tests cover digest binding, claim refusal,
ExecCredential rendering, denial, and key wipe.
A fake OpenBao server backs those tests.
No live NixOS host has run this module yet.
No live kubernetes or SSH engine has signed yet.
Treat the module as alpha, like the plugin.
