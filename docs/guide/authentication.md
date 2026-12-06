# Authentication

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

`audit`, `adopt`, `apply`, `revoke` and `rotate` load keys from two sources, like
`ssh -i` (`revoke` and `rotate` write through `apply`'s pipeline, so everything said
about `apply` below holds for them too):

1. **`--identity` key files**, in flag order;
2. **the SSH agent** at `SSH_AUTH_SOCK`, in the agent's own order (certificates
   included).

A key in both is loaded once. Loading a key does not mean every server is offered it:
see [Key offering](#key-offering). With at least one `--identity`, a missing, empty or
broken agent is not an error (a set-but-broken `SSH_AUTH_SOCK` logs one warning and
the run continues with the key files). With no `--identity`, the agent is required
and behaves as before — except that `apply` with only agent certificates is now
refused up front (below). Each loaded key is logged once:
`identity loaded path=KEY fp=SHA256:…`.

**Certificates are offered, never counted.** Agent-held certificates still log in,
but they never count as a key you hold for `apply`'s self-lockout guard or its
post-write login probe (a certificate logs in through a `cert-authority` line the
guard cannot prove survives). A `KEY-cert.pub` next to an `--identity` key is not
loaded (`certificate KEY-cert.pub not used; authenticating with the plain key`).
`apply` with only certificates is refused before anything is read.

**Hybrid keys.** For a server configured to accept your OpenSSH ML-DSA-44/Ed25519 login key, pass the private file directly or load it into an OpenSSH 10.6+ agent. The manifest setting `manage_hybrid_keys: true` controls authorized-key file management. Host identity is verified separately against your `known_hosts`.

```sh
sshepherd audit --server web-1 --identity ~/.ssh/id_mldsa44_ed25519
```

**Host CA trust.** Use `@cert-authority` for the key that signs host certificates. The certificate must include the requested hostname as a principal. A host presenting a plain key needs its own matching plain-key pin. If a host starts presenting a CA key directly, investigate the host configuration and key custody before changing any pins.

**Passphrases.** An encrypted key is unlocked by the first source that applies:

1. its `--identity-passphrase PATH=FILE` mapping — a wrong passphrase there is an
   error (exit 3), never a fall-through;
2. `--identity-passphrase-file FILE` — a shared default: if it does not unlock this
   key, resolution continues;
3. a prompt on the controlling terminal (`/dev/tty`, three attempts, like `ssh`);
4. otherwise exit 3: `PATH is encrypted and no passphrase source is available (use --identity-passphrase-file or --identity-passphrase PATH=FILE)`.

There is **no passphrase environment variable and no passphrase flag value** (both
leak through `/proc/<pid>/environ`, `ps`, shell history or core dumps). Files, secret
mounts, `/dev/fd/N` and `<(...)` work. Every passphrase file is read exactly once per
run (a pipe can be read only once), exactly one trailing newline (`\n` or `\r\n`) is
stripped, and a file that is then empty is an error, never an empty passphrase.
Passphrases, passphrase-file contents and key bytes never appear in a log line, an
error or a report. They are wiped from memory when loading finishes — best effort
only: Go cannot guarantee no copies remain, and bcrypt intermediates are not zeroed.

**Prompting and headless runs.** A prompt is shown only when `/dev/tty` opens,
stdin is a terminal, and SSHepherd is the terminal's foreground process. Anything
else — `docker run -t`, a pty-allocating CI executor, `sshepherd … &` — is headless
and fails fast with the no-passphrase-source error instead of hanging. The prompt
and its `waiting for passphrase for KEY on the terminal` line go to the terminal,
never stdout (`audit --json` stays clean), and appear even under `-q`. `--yes` does
not disable prompting. Ctrl-C at the prompt restores the terminal and exits `3`
without connecting anywhere. Ctrl-Z at the prompt stops SSHepherd like any other program
(your shell takes the terminal back in its own mode), and after `fg` echo is turned off again
and the prompt is printed again, so a passphrase typed after you resume is not shown. Ctrl-Z
keeps working after the prompt, and a Ctrl-Z the shell set to be ignored stays ignored.

**Order of operations.** Flags are validated first, then the manifest; an empty
fleet (or no targeted server) returns before any key file is read; then
`known_hosts` is loaded; only then are key files read (and maybe prompted for). A
manifest typo or a bad `--known-hosts` therefore never costs you a passphrase.

**Key-file rules.**

- **Permissions**, as OpenSSH checks them: a regular file you own must not be
  readable by group or others — `permissions 0644 for FILE are too open (chmod 600 FILE)`.
  A regular file owned by another user (e.g. a root-owned secret mount) is accepted.
  Pipes, sockets and character devices (`/dev/fd/N`, `<(...)`, `/dev/stdin`) are
  exempt: their mode bits do not describe a file at rest. The same rule applies to
  passphrase files.
- **Unreadable** files name the mismatch:
  `cannot read key file FILE as uid N (owner M, mode 0600) — see README 'Container usage'`.
- **Size caps:** key files 64 KiB, passphrase files 4 KiB.
- **Paths are matched lexically:** `~/` expands from `$HOME`, relative paths resolve
  against the working directory, then `filepath.Clean` — no symlink resolution, case
  sensitive. An `--identity-passphrase` PATH must name an `--identity` exactly as
  cleaned (the error lists the cleaned paths); the same PATH twice is an error; a
  path given twice to `--identity` is used once. Two paths holding the same key keep
  the first (an info line names the dropped one).
- **The fingerprint is always the decrypted key's.** A sibling `KEY.pub` (legacy PEM)
  or the embedded public key (OpenSSH format) only labels the prompt; if it
  disagrees with the private key, the key is refused.

**Supported formats.** OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`), unencrypted
or `aes256-ctr`/`aes256-cbc` with bcrypt (at most 2048 rounds), and legacy PEM RSA /
EC (optionally encrypted) and unencrypted PKCS#8. Refused before any prompt, with a
conversion hint:

| Format | Hint |
| ------ | ---- |
| PuTTY `.ppk` | `puttygen KEY -O private-openssh -o NEWFILE` |
| encrypted PKCS#8, other ciphers (e.g. `chacha20-poly1305`, `aes256-gcm`), multi-key files | `ssh-keygen -p -f KEY` |
| bcrypt rounds above 2048 | `ssh-keygen -p -a 100 -f KEY` |
| DSA (`ssh-dss`) | generate a new key (`ssh-dss` is disabled by default in OpenSSH) |
| hardware keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-…`) | use them through `ssh-agent` |

**The agent-only-survivor warning.** With `--identity` given, a server whose
surviving keys are all agent keys gets a plan warning — the run passes the guard on
a credential the next agent-less run will not have:

```console
web-2 (deploy@10.0.0.2:22)
  +  alice  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  add (authorized, missing)
  note: the audited file is absent yet login succeeded — sshd may consult
        another key source; creating the file is purely additive
  warning: only SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4 (agent) keeps access; none of your --identity keys survives — a run without this agent will be locked out
  → 1 key desired · 1 add · 0 remove · 0 rewrite
```

Guard refusals list every key you hold with its source:

```console
web-1 (deploy@10.0.0.1:22)  REFUSED: none of the 2 keys you hold (identity files + agent) would remain in web-1's authorized_keys — applying would lock this session out (held: SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o (/home/ci/.ssh/ci_old), SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4 (agent)). Add one of your keys to the manifest (or grant its user this server); rotating an --identity key? pass the new key with another --identity, so the guard and the post-write login probe can use it
```

**Headless key rotation.** Run `rotate` with both keys: the write logs in with the
old key, the guard sees the new key survive, and the post-write probe (which offers
the surviving keys in the order every later run offers them) proves the new key logs
in. Then commit and push the
manifest; a later run needs only the new key.

```console
$ sshepherd rotate ci --operator --old ~/.ssh/ci_old.pub --new ~/.ssh/ci_new.pub \
    --yes --identity ~/.ssh/ci_old --identity ~/.ssh/ci_new
$ git commit -am "rotate the ci key" && git push
$ sshepherd audit --identity ~/.ssh/ci_new
```

If you replaced `ci_old` with `ci_new` in the manifest by hand, the same two
`--identity` flags work with plain `apply`:

```console
$ sshepherd apply --yes --identity ~/.ssh/ci_old --identity ~/.ssh/ci_new
```

### CI recipes

The shell recipes unset `SSH_AUTH_SOCK` and the container recipes mount no agent, so
a stray or forwarded agent can never satisfy the guard for a credential CI lacks.

**GitOps PR check** — no fleet access needed. `--strict` fails on host-key gaps too, so commit a known_hosts file for the job:

```yaml
- name: validate the manifest
  run: sshepherd validate --strict --known-hosts ci/known_hosts --config sshepherd.yaml
```

**GitHub Actions** (bash — `<(...)` needs bash or zsh, not POSIX `sh`; `env -u PW`
keeps the secret out of SSHepherd's own environment):

```yaml
- name: apply
  shell: bash
  env:
    PW: ${{ secrets.SSHEPHERD_KEY_PASSPHRASE }}
  run: |
    unset SSH_AUTH_SOCK
    env -u PW sshepherd apply --yes --identity "$HOME/.ssh/ci" \
      --identity-passphrase-file <(printf %s "$PW")
```

**GitLab CI** — a `type: file` variable is a path to a file holding the secret:

```yaml
apply:
  script:
    - unset SSH_AUTH_SOCK
    - sshepherd apply --yes --identity "$SSHEPHERD_KEY" --identity-passphrase-file "$SSHEPHERD_KEY_PASSPHRASE"
```

**Kubernetes CronJob** — key and passphrase from a secret volume:

```yaml
containers:
  - name: sshepherd
    # Pin the digest you verified with `cosign verify` (see Releases), never
    # :latest, for an unattended `apply --yes`.
    image: ghcr.io/javadh75/sshepherd:<version>@sha256:<digest>
    args: ["apply", "--yes", "--identity", "/secrets/ci",
           "--identity-passphrase-file", "/secrets/ci.pass",
           "--config", "/config/sshepherd.yaml", "--known-hosts", "/config/known_hosts"]
    securityContext:
      runAsNonRoot: true
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities: {drop: ["ALL"]}
      seccompProfile: {type: RuntimeDefault}
    volumeMounts:
      - {name: secrets, mountPath: /secrets, readOnly: true}
      - {name: config, mountPath: /config, readOnly: true}
securityContext:
  fsGroup: 65532
volumes:
  - name: secrets
    secret: {secretName: sshepherd-ci, defaultMode: 0440}
  - name: config
    configMap: {name: sshepherd-config}   # sshepherd.yaml and known_hosts
```

Get the digest with `docker buildx imagetools inspect ghcr.io/javadh75/sshepherd:<version> --format '{{.Manifest.Digest}}'`,
then verify it as shown under Releases. `apply` writes nothing to the local
filesystem, so `readOnlyRootFilesystem` is safe here; `revoke`/`rotate` edit the
manifest, so mount it from a writable volume for those.

**`docker run`** — bind-mount the files (or use a tmpfs); a host-side `<(...)` file
descriptor is not passed into the container:

```console
$ docker run --rm --user "$(id -u)" \
    -v "$PWD/sshepherd.yaml:/work/sshepherd.yaml:ro" \
    -v "$HOME/.ssh/known_hosts:/work/known_hosts:ro" \
    -v "$HOME/.ssh/ci:/work/ci:ro" -v "$HOME/.ssh/ci.pass:/work/ci.pass:ro" \
    -w /work sshepherd:dev apply --yes --known-hosts /work/known_hosts \
    --identity /work/ci --identity-passphrase-file /work/ci.pass
```

### Container usage

The image runs as uid 65532. A mounted key (or passphrase file) must be either
**owned by the container's uid with mode 0600** — run with `--user` matching the
file's owner, or set Kubernetes `runAsUser` to it — or **owned by root and readable
through group or other bits** — Kubernetes `fsGroup: 65532` with a secret
`defaultMode: 0440`. A file owned by the container uid but group/other-readable is
refused (`permissions … are too open`); a file the uid cannot read at all fails with
`cannot read key file FILE as uid 65532 (owner M, mode …)`.

SIGKILL cannot be handled, so give a write time to finish: `docker stop -t 150`, or Kubernetes `terminationGracePeriodSeconds: 150`, more than the 2-minute session budget.

### Key offering

Each server is offered only the keys the manifest grants there, so a managed server never learns the rest of your keys. A held key that matches through a certificate's key or its CA counts as granted.

`revoke` and `rotate`, including their `--sweep`, offer the keys granted before the edit first, then the keys granted after it: a server that has not been written yet still holds the old keys. A sweep that cannot log in to a server reports it unreachable (exit `1`) and logs each distinct hint once, on stderr.

If you hold none of the keys granted on a server (normal right after `import --servers-only`), every loaded key is offered with one warning. Before any connection, a run warns once when no loaded key is granted on any target server and silences the per-server line. The fallback is about what you **hold**, not what the server has installed: a key granted and held but not yet installed (a new VM with only its cloud-init key, or a key changed by hand in the manifest) fails with `auth`, and the report's hint names `--offer-all-keys`. There is no automatic retry, because that would hand every held key to any server that refuses the granted ones. Bootstrap: `sshepherd apply --server NAME --offer-all-keys`.
