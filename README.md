# SSHepherd

[![CI](https://github.com/javadh75/SSHepherd/actions/workflows/ci.yml/badge.svg)](https://github.com/javadh75/SSHepherd/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Manage SSH access across your servers from one YAML file. SSHepherd compares the keys installed on each account with the access you declared. You can see who is missing, spot an unfamiliar key, and review exactly what would change before applying it.

SSHepherd is a single binary that connects over SSH. It manages the configured account’s `authorized_keys` file on each server. The project is in early development.

## Try a read-only audit

Install with Go 1.27.3 or later, or use a [signed release binary or container](docs/guide/install.md).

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

| I want to… | Example |
| --- | --- |
| Check one server | [`sshepherd audit --server web-1`](docs/guide/audit.md) |
| Inspect drift in CI | [`sshepherd audit --json`](docs/guide/audit.md) |
| Preview offboarding Alice | [`sshepherd revoke alice --dry-run`](docs/guide/revoke.md) |
| Stage a replacement login key | [`sshepherd rotate alice --old old.pub --new new.pub --keep-old`](docs/guide/rotate.md) |

These examples use the default manifest, `sshepherd.yaml`. Add `--config adopted.yaml` to continue with the reviewed copy above.

## Documentation

- **Set up access** — [manifest examples and fields](docs/guide/manifest.md), [authentication and CI](docs/guide/authentication.md), [bastions](docs/guide/manifest.md#bastions-via).
- **Operate the fleet** — [commands and flags](docs/guide/commands.md), [monitoring exit codes](docs/guide/exit-codes.md), [safe writes and recovery](docs/guide/safety.md).
- **Plan a post-quantum migration** — [audit negotiated SSH algorithms](docs/guide/audit.md#hybrid-ssh), then [rotate keys with a verified overlap](docs/guide/rotate.md#verified-operator-rotation).
- **Contribute** — [build, test and explore the source](docs/guide/development.md). SSHepherd uses the [Apache 2.0 license](LICENSE).
