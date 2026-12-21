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
The enrollment token file stays root-only.

## Config

The config file is root-owned JSON.
It names the enrollment token file.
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
    configFile = "/etc/bao-approval-helper/config.json";
  };
}
```

The module installs the helper package.
It adds one doas rule for the agent user.
It creates no setuid wrapper.
Deploy the config and token file with your
existing secrets tool. Keep both root-only.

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
It digests path, argv, user, host, and directory.
Approval claims carry that digest and the host.
The helper verifies both claims with lookup-self.
Lookup-self burns one token use by design.
Set the scope `token_num_uses` to 1 for that burn.
A digest mismatch refuses. Nothing executes.
The command runs with a scrubbed environment.

## Ephemeral SSH

```shell
bao-approval-helper ssh -principal agent web01
```

The helper makes one ed25519 keypair in tmpfs.
Approval claims carry the target host.
The helper signs the key through the SSH engine.
It connects, then wipes all key material.
Set the scope `token_num_uses` to 1.
The one use spends at `ssh/sign/<role>`.

SSH roles cannot constrain a force-command value.
Command binding holds only because this trusted
helper does the signing. A bare token holder could
sign a different force-command. Do not hand the
SSH scope token to untrusted code.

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
