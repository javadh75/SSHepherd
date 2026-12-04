# Adopt an existing fleet

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

### 1. Get a manifest

Bootstrap from the fleet you already run, into one manifest. `adopt` reads the
servers from a manifest, so list them first — `import --servers-only` takes them from
your SSH client config — then let `adopt --merge` write a copy of that file with every
key actually installed on them added, review the difference, and keep the copy:

```console
$ sshepherd import --servers-only -o sshepherd.yaml         # servers from ~/.ssh/config
$ sshepherd adopt --merge -o adopted.yaml                   # sshepherd.yaml plus every installed key
$ diff -u sshepherd.yaml adopted.yaml                       # review what adopt added
$ mv adopted.yaml sshepherd.yaml
```

`adopt --merge` keeps the manifest's text (comments intact) and appends the
discovered users and grants under a dated marker; it never modifies its input. Without a manifest, every command
says so and points here:
`no manifest at sshepherd.yaml — create one with 'sshepherd import --servers-only -o sshepherd.yaml', or pass --config PATH`.

Or bootstrap users too from your local SSH client config — `import` resolves each
concrete `Host` to the host/port/user `ssh` would use and derives users from the
`.pub` files next to each `IdentityFile`:

```console
$ sshepherd import ~/.ssh/config -o sshepherd.yaml
```

Both commands only ever *emit* a manifest — review it before you trust it.

### 2. See the drift

```console
$ sshepherd audit
```

Read-only. Nothing is written to any server.

### 3. Converge the fleet

```console
$ sshepherd apply --dry-run   # preview the plan
$ sshepherd apply             # plan, confirm once, then write
```

```console
$ sshepherd apply
db-1 (deploy@10.0.0.9:22)  REFUSED: 1 key installed but manifest grants none — refusing to wipe

web-1 (deploy@10.0.0.1:22)
  +  bob                       SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY  ssh-ed25519  add (authorized, missing)
  -  (unknown) "stray@laptop"  SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo  ssh-ed25519  remove (unauthorized)
  ~  alice (alice@work)        SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  rewrite comment: "alice@old" → "alice@work"
  ~  (formatting)                                                                               normalize: removing 1 non-key line (comments/blank)
  → 2 keys desired · 1 add · 1 remove · 1 rewrite

web-2 (deploy@10.0.0.2:22)  converged (no changes)

web-3 (deploy@10.0.0.3:22)  ERROR [dial]: dial tcp 10.0.0.3:22: connect: connection refused
  hint: check the host, port, and firewall; a host reachable only through a bastion needs via: in the manifest

apply 1 of 4 servers? [y/N]
```

Without a TTY and without `--yes`, `apply` refuses rather than assuming consent —
so a CI job that forgot `--yes` fails instead of writing unattended.

### 4. Offboard someone

```console
$ sshepherd revoke alice                              # edit the manifest and push it to every affected server
$ git commit -am "offboard alice" && git push         # publish the edit
$ sshepherd audit                                     # the command the run prints; exits 2 while a revoked key is still installed
```

Running `revoke` with its apply phase (not `--no-apply`) is what stops an older copy
of the manifest from re-granting alice: every affected server learns the new serial.

`revoke` removes the user and every `access:` entry naming them, keeps the
manifest's comments, and writes only the servers whose rendered `authorized_keys`
changes. See [`sshepherd revoke`](revoke.md#sshepherd-revoke) and
[`sshepherd rotate`](rotate.md#sshepherd-rotate).
