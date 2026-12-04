# Install

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

**From source** (Go 1.27.3+):

```console
$ go install github.com/javadh75/SSHepherd/cmd/sshepherd@latest
```

`go install github.com/javadh75/SSHepherd/cmd/sshepherd@vX.Y.Z` reports `vX.Y.Z` in
`sshepherd --version`. `make build` stamps `git describe --tags --always --dirty`
(for example `sshepherd 56713ff-dirty`). A plain `go build` inside a checkout reports
the Go VCS pseudo-version, for example
`sshepherd v0.0.0-20261108032608-56713ff9ffb0+dirty`.

**Release binaries** — each release attaches static binaries named
`sshepherd_vX.Y.Z_{linux,darwin}_{amd64,arm64}`, plus `SHA256SUMS` and its keyless
signature bundle `SHA256SUMS.sigstore.json`. Verify the checksums file, then the binary
(requires cosign v3.1.4 or newer, the `COSIGN_VERSION` in release.yml):

```console
$ cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "https://github.com/javadh75/SSHepherd/.github/workflows/release.yml@refs/tags/vX.Y.Z" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
$ sha256sum -c --ignore-missing SHA256SUMS
```

**Release signature inventory.** The release workflow signs the container image digest
and the binary checksum manifest through Sigstore. Verification trusts the named GitHub
Actions workflow identity, the OIDC issuer and Sigstore’s verification roots. These
are distinct from SSH login keys and fleet host pins. A migration of release signatures
must cover both the signing workflow and the published verification commands. SHA-256
checksums and SSH fingerprints continue to identify their respective artifacts and keys.

The darwin binaries are not notarized; after verifying the checksum and signature, run
`xattr -d com.apple.quarantine ./sshepherd_*_darwin_*`.

**Build locally** — produces a reproducible static binary at `bin/sshepherd`:

```console
$ make build
```

**Docker** — distroless image (~11 MB): the static binary, TLS roots and nothing else — no
shell, no `ssh`/`ssh-keygen`/`ssh-keyscan` (run those on your host). Non-root (UID 65532,
HOME `/home/nonroot`); sshepherd is PID 1 and handles Ctrl-C/SIGTERM itself (a second
signal exits at once):

```console
$ make docker
$ docker run --rm sshepherd:dev --version
```

To run against a fleet from the container, mount your manifest and `known_hosts`
and forward your SSH agent (or mount a key file and use `--identity` — see
[Container usage](authentication.md#container-usage)):

```console
$ docker run --rm \
    -v "$PWD/sshepherd.yaml:/work/sshepherd.yaml:ro" \
    -v "$HOME/.ssh/known_hosts:/work/known_hosts:ro" \
    -v "$SSH_AUTH_SOCK:/ssh-agent" -e SSH_AUTH_SOCK=/ssh-agent \
    -w /work sshepherd:dev audit --known-hosts /work/known_hosts
```

## Requirements

SSHepherd deliberately has a narrow, strict connection posture:

- **Credentials:** an SSH agent (`SSH_AUTH_SOCK`) holding the key(s) that log into
  the fleet, and/or private key files passed with `--identity` (headless runs: CI,
  cron, containers). Without `--identity` the agent is required, exactly as before;
  see [Authentication](authentication.md#authentication).
- **A populated `known_hosts`** (default `~/.ssh/known_hosts`). Host-key checking is
  **strict, with no TOFU**: an unknown host is an error, not a prompt.
- **Reachability.** Each server is dialed directly, or through the bastions its `via:`
  names (at most 3 deep, see [Bastions](manifest.md#bastions-via)). Each hop is its own SSH
  connection with strict `known_hosts`, so every bastion and every server behind one
  needs its own recorded key. A private host's key must be recorded under the address
  the manifest uses (`10.0.1.5`, not the bastion's view of a hostname), verified out of
  band: on its console, or with the scan the `host_key_unknown` hint prints, which runs
  on the bastion (`ssh -p 22 jump@bastion.example.com ssh-keyscan … | ssh-keygen -lf -`).
  If a bastion's user or host could be read as an ssh option or needs quoting (for
  example a leading `-`), the hint gives no local ssh command. It names the scan to run
  on that bastion instead (`on bastion "bastion-eu": ssh-keyscan … | ssh-keygen -lf -`).
- **For `apply`, a POSIX userland on each server:** `/bin/sh` plus `id`, `ls`,
  `mkdir`, `dirname`, `cat`, `head`, `wc`, `mv`, `rm` and `cksum` (all present in
  busybox, coreutils and BSD userlands). Every remote command runs as
  `exec /bin/sh -c '…'`, so accounts whose login shell is fish, csh or tcsh work too.
  Accounts that cannot run that command are not supported: a restricted shell
  (`rbash` forbids `/` in command names), or a `ForceCommand`/`command=` wrapper that
  only allows specific commands.
- **For every read (`audit`, `adopt`, and the plan of `apply`, `revoke` and `rotate`):**
  `id`, `ls` and `dirname` under `/bin/sh` on each server, for the posture probe. A
  server where the probe fails is reported unreachable (`error_kind: remote`, or `timeout` when its session never opens; exit `1`),
  never graded clean.
