# `sshepherd rotate`

[SSHepherd](../../README.md) / [Command reference](commands.md)

Replaces one of a user's keys in place and pushes the swap the same way: the old key
is dead fleet-wide in the same run — unless `--keep-old` (below).

```console
$ sshepherd rotate deploy --old SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o --new ~/.ssh/deploy_2027.pub
```

<a id="verified-operator-rotation"></a>

**Verified operator rotation.** Start with `--keep-old`. Once both keys are in
the manifest and installed, rerun rotate with `--finish-overlap`, using the same
`--old`, `--new`, and `--operator` when applicable. Make the replacement
credential available locally. Each destination must accept a login with that key
alone, run the probe command, and, on a managed bastion, forward to its dependents.
Bastions visited on the way to a target use their normal credentials. A failed
preflight keeps the manifest and every server’s old key. After these checks,
SSHepherd checks the replacement login again on each changed server after writing,
with the usual guarded write and recovery rules. A successful preflight JSON row
includes `verified_replacement` with the exact fingerprint. `--no-apply` is
incompatible with this proof.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--old KEY` | — | Key to rotate out: a `SHA256:` fingerprint, a public-key line, or a `.pub` file path |
| `--new KEY` | — | Replacement public-key line or `.pub` file path. With `--finish-overlap`, its declared fingerprint also works. |
| `--keep-old` | off | Install the replacement alongside the old key and retain the old line’s restrictions and expiry. |
| `--finish-overlap` | off | Verify a fresh login with the preinstalled replacement key alone on every affected server before retiring the old key. Also verifies during `--dry-run`. |
| `--operator` | off | Confirm that the user is protected (`operator: true` or `protected: true`); the flag is kept |
| `--no-apply` | off | Edit and save the manifest after confirmation; contact no server |
| `--reason` | none | Free text recorded with the old key's `revoked:` entry (`rotated out` when not given; printed by every tool; at most 256 bytes) |
| `--sweep` | off | After the writes, read every other server and report any that still has a key this run revoked (read-only; exit `2` when one is found; skipped with `--dry-run` and `--no-apply`) |
| `--config` | `sshepherd.yaml` | Path to the manifest |
| `--known-hosts` | `~/.ssh/known_hosts` | `known_hosts` path (strict checking) |
| `--parallel` | `32` | Max concurrent server connections |
| `--offer-all-keys` | off | Offer every loaded key to every server (default: only the keys the manifest grants there). |
| `--dry-run` | off | Plan and report only; never write (the manifest is not changed) |
| `--yes` | off | Skip the confirmation prompt (automation) |
| `--json` | off | Emit the plan and outcome as machine-readable JSON on stdout (needs `--dry-run` or `--yes`) |
| `--identity PATH` | none | Private key file to authenticate with, in addition to `ssh-agent` (repeatable); `~/` expands from `$HOME` |
| `--identity-passphrase-file FILE` | none | Default passphrase file for any encrypted `--identity` key |
| `--identity-passphrase PATH=FILE` | none | Passphrase file for one `--identity` key (repeatable); split at the **first** `=` — a key path containing `=` is unsupported |

- Exactly one `--old` and one `--new`; a repeated flag is refused
  (`rotate takes exactly one --old (got 2)`), never resolved to the last value.
- `--old` must belong to `USER`; `--new` must not already be in the manifest and
  must differ from `--old`.
- The new line replaces the old at the same position. The old line's **options**
  (`from=`, `command=`, `restrict`, …) carry over; options written on `--new` are
  refused (`rotate keeps the old line's options; edit them in the manifest`).
- The **comment** is the new key's, else the old line's inline comment.
- A carried-over `expiry-time=` that has already passed is refused before any edit
  (the new key would be rejected by sshd); a future one is named in the header.
- Plain `rotate` records the old key in `revoked:` (`reason` is `--reason`, or
  `rotated out` when not given); `--keep-old` records nothing — the finishing
  `revoke --key OLD` does — but bumps `serial:` all the same.
- Confirmation, saving, `--dry-run`, `--no-apply`, protected users and the `check every server: sshepherd audit` line work
  exactly as for `revoke` (no check line under `--keep-old`: nothing is removed).
- `--sweep` works as in [`revoke`'s post-revoke sweep](revoke.md#sshepherd-revoke): it looks for
  the rotated-out key on every other server; `--keep-old` revokes nothing, so it has
  nothing to look for. `--sweep` does not read a `jump_only` server; it prints
  `not swept: NAME (jump only)` (JSON `sweep.jump_only`) and the line does not change
  the exit code. A leaver's key on a jump-only account is outside every check: remove
  it there by hand.
- `rotate` refuses, exit `3`, to save a manifest that would keep a revoked-key or
  revoked-access conflict (a restriction conflict does not stop the save; see
  [Per-grant restrictions](manifest.md#per-grant-restrictions)) — in particular `--new` of a revoked key
  (`refusing to write the manifest — it would keep 1 policy conflict: key SHA256:n6ApDjw082BN1aZBgDkRXVuzv6lUdwKcxFRTkT4l+XU of user "dave" is revoked (2026-11-08, dave): remove it from users, or delete the revoked: entry to un-revoke it deliberately`).
- A save that would **add** a weak key (DSA, or RSA under 2048 bits) is refused, exit `3`, with nothing saved or written. Any other save goes through while the manifest still holds a weak key: an unrelated edit is never blocked, and a weak key's own `rotate` or `revoke --key` always saves. A server that still grants a weak key after the edit is refused in the push (exit `1`), and the edit is saved anyway.
- Under `--json` the document carries the same `edit` section as `revoke`'s, with a
  `rotate` entry (`user`, `fingerprint`, `new_fingerprint`, `keeps_expiry` when
  an `expiry-time=` carries over, and `keep_old` (always present on `rotate` entries;
  `false` for a plain rotation)); the rotated-out key's `remove` entry names its
  `former_owner`.

```console
manifest edit: rotate deploy key SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o → SHA256:LA4QoSmstGCy/UHfdU3jKjnPz56pQzud9OmslMh3g8w (keeps expiry-time="20270101") — 5 servers affected
```

**Recipe: rotate a key.**

```console
$ ssh-keygen -t ed25519 -f ~/.ssh/deploy_2027
$ sshepherd rotate deploy --old SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o --new ~/.ssh/deploy_2027.pub --dry-run
$ sshepherd rotate deploy --old SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o --new ~/.ssh/deploy_2027.pub
$ git commit -am "rotate the deploy key" && git push
$ sshepherd audit
```

**Overlap (`--keep-old`).** For a key held by running systems (CI deploy keys,
automation) that cannot all switch at once: the new key is added right after the old
one instead of replacing it. It carries the old line's options, `expiry-time=`
included (a passed one is refused, as for a plain rotation), and the header says
`keeps the old key`. Nothing marks the overlap: the manifest simply lists both keys,
`audit` sees both as granted and `apply` keeps both — so the save reminder warns that
an apply from a copy without the edit removes the new key. The run ends (text mode
only; never under `--json` or `--dry-run`, nor when nothing was saved) with the exact
command that finishes the overlap once every client uses the new key. For a protected
user with affected servers, the hint uses `rotate --finish-overlap` with both fingerprints
and `--operator`. Other users and users with no affected servers get `revoke --key OLD`.
The hint includes any custom configuration, known-hosts and identity paths. It reads
`overlap started — …` when every affected server holds both keys,
`overlap incomplete — N servers do not have the new key yet …` after a partial run,
`overlap recorded, not pushed — …` under `--no-apply`, and
`new key recorded — USER has no grants yet …` when no server is affected.
`--keep-old` again on the same old key adds another key; a plain `--old OLD` during
an overlap replaces the old key.

**Grant options and restriction conflicts.** Grant `options:` are not part of the key line, so
`rotate` and `rotate --keep-old` leave them untouched: the new key is restricted on each server
exactly as the old one was. `rotate` still saves over a restriction conflict (see
[Per-grant restrictions](manifest.md#per-grant-restrictions)); its apply phase refuses the servers the
conflict names (exit `1`).

```console
manifest edit: rotate bob key SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o → SHA256:LA4QoSmstGCy/UHfdU3jKjnPz56pQzud9OmslMh3g8w (keeps the old key; keeps expiry-time="20270101") — 3 servers affected
```

A `--no-apply` overlap, as printed:

```console
manifest edit: rotate deploy key SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o → SHA256:LA4QoSmstGCy/UHfdU3jKjnPz56pQzud9OmslMh3g8w (keeps the old key; keeps expiry-time="20270101") — 2 servers affected
manifest sshepherd.yaml updated — commit and push it: an apply from a copy without this edit removes the new key — clients that already switched would be locked out
no servers contacted — 2 affected servers still carry the old keys; run 'sshepherd apply --server web-1 --server web-2' to push
overlap recorded, not pushed — run the apply hint above, then, once every client uses the new key, finish with: sshepherd revoke --key SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o
```

**Recipe: overlap a deploy key.**

```console
$ ssh-keygen -t ed25519 -f ~/.ssh/deploy_2027
$ sshepherd rotate deploy --old SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o --new ~/.ssh/deploy_2027.pub --keep-old
$ git commit -am "deploy key: start the 2027 overlap" && git push
$ # … switch every client to ~/.ssh/deploy_2027 …
$ sshepherd revoke --key SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o
$ git commit -am "deploy key: end the overlap" && git push
```

**Rotating the key you log in with.** Pass the new private key with `--identity`, so
the lockout guard sees it survive and the post-write login probe proves it — headless
too:

```console
$ sshepherd rotate ci --operator --old ~/.ssh/ci_old.pub --new ~/.ssh/ci_new.pub \
    --yes --identity ~/.ssh/ci_old --identity ~/.ssh/ci_new
$ git commit -am "rotate the ci key" && git push
$ sshepherd audit --identity ~/.ssh/ci_new
```
