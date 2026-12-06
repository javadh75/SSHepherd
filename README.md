# SSHepherd

[![CI](https://github.com/javadh75/SSHepherd/actions/workflows/ci.yml/badge.svg)](https://github.com/javadh75/SSHepherd/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Manage SSH access across your servers from one YAML file. SSHepherd compares the keys installed on each account with the access you declared. You can see who is missing, spot an unfamiliar key, and review exactly what would change before applying it.

SSHepherd is a single binary that connects over SSH. It manages the configured account’s `authorized_keys` file on each server. The project is in early development.

## Try a read-only audit

Install with Go 1.27.4 or later, or use a [signed release binary or container](docs/guide/install.md).

```sh
go install github.com/javadh75/SSHepherd/cmd/sshepherd@latest
```

**1. Pick your servers.** In a new directory, create a starter manifest from your SSH client config. Open the file and keep the accounts you want to inspect. Have a login key ready in your SSH agent and a verified host key in `~/.ssh/known_hosts` for each host. For key files or bastions, see [connection requirements](docs/guide/install.md#requirements).

```sh
sshepherd import --servers-only -o sshepherd.yaml
```

**2. Review existing access.** Read the installed keys into a separate local file. Check the owners and grants in the diff before treating them as intended access. An unfamiliar key deserves review even if it already works.

```sh
sshepherd adopt --merge -o adopted.yaml
diff -u sshepherd.yaml adopted.yaml
```

**3. Audit your reviewed manifest.** Edit `adopted.yaml` to reflect who should have access. Validate it locally, audit the servers, then preview any changes. These commands leave remote files untouched.

```sh
sshepherd validate --config adopted.yaml
sshepherd audit --config adopted.yaml
sshepherd apply --config adopted.yaml --dry-run
```

For example, this account has one declared key and the audit found it installed:

```text
db-1 (deploy@10.0.2.1:22)
  ✓  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  → 1 authorized · 1 present · 0 missing · 0 unauthorized
```

When you are ready to write, `sshepherd apply --config adopted.yaml` shows the plan and asks for confirmation. Apply rewrites the managed file, so review every proposed removal. [Walkthrough](docs/guide/getting-started.md) · [Write safeguards and recovery](docs/guide/safety.md)

## Common tasks

### Give a teammate access to one server

Alice needs the existing `deploy` account on `web-1`. Append these entries to your manifest’s existing lists, replacing the sample public key with Alice’s verified key. Keep the existing operator grant.

```yaml
users:
  - name: alice
    keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIE5dw6ofRdfVqNUZsNMfszLjYqRtO43ol32D1uPybOU
access:
  - user: alice
    servers: [web-1]
```

```sh
sshepherd validate
sshepherd apply --server web-1 --dry-run
```

On a server that otherwise matches the manifest, look for a single addition. With the sample key, the plan row reads:

```text
  +  alice  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  add (authorized, missing)
```

### Revoke a lost laptop key

Alice has a laptop key and a separate backup key. Use a trusted copy of the lost laptop’s **public** key to identify its fingerprint. Confirm it differs from her backup, then preview revocation.

```sh
ssh-keygen -lf alice-laptop.pub
sshepherd revoke --key alice-laptop.pub --dry-run
```

Once the preview names the right key, run the revocation with a sweep:

```sh
sshepherd revoke --key alice-laptop.pub --sweep
```

This removes the lost key from its grants and checks the other managed accounts for copies. Alice’s backup retains its grants. A sweep hit exits `2`; review any unreachable accounts before declaring the key gone. [Revocation guide](docs/guide/revoke.md)

### More commands

| I want to… | Example |
| --- | --- |
| Check one server | [`sshepherd audit --server web-1`](docs/guide/audit.md) |
| Inspect drift in CI | [`sshepherd audit --json`](docs/guide/audit.md) |
| Preview offboarding Alice | [`sshepherd revoke alice --dry-run`](docs/guide/revoke.md) |
| Stage a replacement login key | [`sshepherd rotate alice --old old.pub --new new.pub --keep-old`](docs/guide/rotate.md) |

These examples use the default manifest, `sshepherd.yaml`. Add `--config adopted.yaml` to continue with the reviewed copy above.

## Fleet recipes

- [Check exposure to the OpenSSH password bypass and restricted-key tunnel advisories](docs/guide/audit.md#openssh-patch-inventory) with `sshepherd audit --patch-inventory patches.json`.
- [Audit a private server through a bastion](docs/guide/private-routes.md#audit-a-private-server).
- [Preserve Gitea’s forced-command keys alongside a team key](docs/guide/manifest.md#a-gitea-account).
- [Pilot hybrid SSH key exchange on one route](docs/guide/private-routes.md#pilot-hybrid-key-exchange).

## Documentation

- **Set up access** — [manifest examples and fields](docs/guide/manifest.md), [authentication and CI](docs/guide/authentication.md), [bastions](docs/guide/manifest.md#bastions-via).
- **Operate the fleet** — [commands and flags](docs/guide/commands.md), [monitoring exit codes](docs/guide/exit-codes.md), [safe writes and recovery](docs/guide/safety.md).
- **Use a hybrid SSH identity** — [log in with a private key file or an agent and verify the server’s host key](docs/guide/authentication.md).
- **Plan a post-quantum migration** — [audit negotiated SSH algorithms](docs/guide/audit.md#hybrid-ssh), then [rotate keys with a verified overlap](docs/guide/rotate.md#verified-operator-rotation).
- **Contribute** — [build, test and explore the source](docs/guide/development.md). SSHepherd uses the [Apache 2.0 license](LICENSE).
