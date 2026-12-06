# SSH through a bastion

[SSHepherd](../../README.md) / [Fleet recipes](../../README.md#fleet-recipes)

## Audit a private server

Your workstation can reach `edge.example.com`. Only that bastion can reach `10.0.2.1`. Add these entries to the existing `servers` list in your reviewed manifest. Keep the access grants for the database account.

```yaml
servers:
  - name: edge
    host: edge.example.com
    user: jump
    jump_only: true
  - name: db-1
    host: 10.0.2.1
    user: deploy
    via: edge
```

Record independently verified host keys for both `edge.example.com` and `10.0.2.1` in your workstation’s `known_hosts`. These examples use port 22. Have a credential for each account available locally, and enable TCP forwarding for the jump account to the database server.

```sh
sshepherd validate
sshepherd audit --server db-1
```

Audit connects as `jump` on the bastion, opens a tunnel and reads the keys for `deploy` on the database server. The report shows the SSH algorithms negotiated with each host. With `jump_only: true`, SSHepherd leaves the bastion’s own authorized keys under your existing management. [Bastion configuration](manifest.md#bastions-via)

## Pilot hybrid key exchange

Start with the audit above. Check the exchange on **each** hop. For example, this excerpt from a two-hop audit shows why checking only the bastion can miss a classical connection:

```text
web-01 (deploy@10.0.1.1:22 via edge)
  SSH key exchange with edge: mlkem768x25519-sha256 (hybrid), host key ssh-ed25519
  SSH key exchange with web-01: curve25519-sha256 (classical), host key ssh-ed25519
```

Try the strict exchange on this route before changing the manifest:

```sh
sshepherd audit --server db-1 --require-hybrid-kex
```

The flag applies to this audit only. The destination and each bastion must negotiate ML-KEM/X25519. To enforce the same policy on future audits and writes, add the following field to the existing `db-1` entry:

```yaml
    require_hybrid_kex: true
```

```sh
sshepherd validate
sshepherd audit --server db-1
```

**If both hops support the required exchange**, the audit authenticates through both and reports `mlkem768x25519-sha256 (hybrid)` for each. Review key drift separately.

**If an older bastion offers only classical exchange**, the first handshake fails and the audit cannot read the database account. If the bastion succeeds but the database offers only classical exchange, the report retains the successful bastion hop. Upgrade the incompatible endpoint and repeat the same read-only audit before expanding the pilot. Host pins still apply, and login-key rotation is a separate operation. [Hybrid SSH support](audit.md#hybrid-ssh)
