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
It adds one doas rule for the agent user.
It creates no setuid wrapper.
It installs the priv config at the fixed path.
That file is mode 0400 and root-owned.
It installs the agent config at its fixed path.
Deploy each token file with your secrets tool.
Keep the priv token root-only.
Keep the agent token readable by the agent user only.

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
Set the scope `token_num_uses` to 1.
The one use spends at `kubernetes/creds/<role>`.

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

## Ephemeral SSH

```shell
bao-approval-helper ssh -principal agent web01
```

The helper makes one ed25519 keypair in tmpfs.
It validates the principal and the target first.
Approval claims carry the principal and target host.
The helper signs the key through the SSH engine.
It connects, then wipes all key material.
Set the scope `token_num_uses` to 1.
The one use spends at `ssh/sign/<role>`.

SSH roles cannot constrain a force-command value.
A bare token holder could sign a different
force-command after a human approves a login.
The prompt shows the principal and target claims.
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
