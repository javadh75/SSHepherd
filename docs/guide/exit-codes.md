# Exit codes

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

With `audit --patch-inventory FILE`, any affected assessment raises the exit to 2 and unknown raises it to at least 1. A malformed or unreadable inventory is a tool error (3). [Inventory format](audit.md#openssh-patch-inventory)

Monitoring-style, one table shared by `audit`, `apply`, `revoke` and `rotate`
(`adopt`, `import` and `validate` use `0`, `1` and `3` as their own footers below say):

| Code | `audit` | `apply` | `revoke` / `rotate` |
| ---- | ------- | ------- | ------------------- |
| `0` | Compliant (a header serial below the manifest's is not drift; lines a `preserve:` rule keeps are not drift) | Converged — nothing to do, including a header-only write applied, a newer-serial server with an equal body (with a note), and a server the manifest grants nothing that holds only kept lines | Converged (with `--sweep`: no revoked key found); a repeated `revoke` whose targets were already revoked (with `--sweep`: no revoked key found); or `--no-apply` saved the edit without pushing it (run the `apply` hint it prints) |
| `1` | Drift or unreachable servers — compliance not proven; a server serial ahead of the manifest; a key installed where its access was revoked; a posture finding short of world-writable (`symlink`, `foreign_owner`, `group_writable`); a failed or malformed posture probe (`error_kind: remote`; `timeout` when its session never opens); `host_key_type_unrecorded`, now only when every recorded type is unsupported; an invalid certificate from a vouched CA (`host_key`), unless its CA or key is `@revoked`; an unrecorded bastion host key (no alert); a bastion that refuses the forward | Pending changes (including a header-only write under `--dry-run`), refused servers (a newer manifest's serial, a policy conflict, a granted weak key, a restriction conflict, a no-grant server whose `authorized_keys2` holds keys, a header-only write the guard refuses), failed or unreachable servers, a write whose login check could not prove access (`unproven`), other than the host-key alarms in row `2`; a changed or `@revoked` bastion host key, or a changed bastion host key type, in phase 1 or at the login check | Not converged, unproven, as for `apply`; `--sweep` could not read a server or prove the removal |
| `2` | **Critical**: a missing operator or protected key, or such a key present but unable to log in (`cert_only`, `expired`, `ignored`), a host key that **changed**, a host key type that changed, a host key `@revoked` in `known_hosts`, or a host certificate whose CA or key is `@revoked` (possible impersonation), on the server or on a bastion it goes through (one bastion counts once, however many servers sit behind it), a world-writable managed path, a revoked key still installed, a policy conflict (including a granted weak key or a restriction conflict), a forged header serial | **Lockout not restored** (`lockout_unrestored`: after a rejected login check the restore of `authorized_keys` failed or `authorized_keys2` could not be moved back, a restore over a dropped connection could not be retried, or the reconnect after the upload started was refused); a **rollback that put back a key on the manifest's `revoked:` list** (`failed`); the post-write login check **stopped at a changed or `@revoked` host key, or a changed host key type (`host_key_type_changed`)** of the server itself (`unproven`; a bastion's is `1`) | As for `apply`, or `--sweep` found a revoked key still installed |
| `3` | Tool error — bad flags, unloadable manifest, failed preflight, an `--identity` key that cannot be read, is refused, or has no passphrase source, interrupted | Tool error — as for `audit`, interrupted before any write, a manifest that changed since it was read, a failed serial save | Tool error — as for `audit`, a run refused before anything is saved (unknown user (never revoked), an unknown or ungranted `--from-server`, a protected target without `--operator`, a manifest the edits cannot handle or that is not a regular file, a manifest that would keep a revoked-key or revoked-access conflict (a restriction conflict never stops a revoke or rotate save; its servers are refused in the apply phase, exit `1`), a concurrent save). `3` for saving commands additionally covers a save that would **add** a DSA or RSA<2048 key; unrelated saves and a weak key's own `rotate`/`revoke --key` always save |

`adopt` and `import --merge` also exit `3` when the save would add a restriction conflict on a (user, server) pair the manifest did not have; a clash already there does not stop the save.

With `--json`, `audit`, `apply`, `revoke`, `rotate` and `validate` write their report as their own sections say. `adopt` writes one on exit `0` and `1`, with `emitted` saying whether a manifest was produced, and on exit `3` only for `--partial` with no server read. `import` writes one only on exit `0`.

A tag or group problem (an unknown `@tag` or group, a malformed tag or group name, a selector in `except:` or in a tombstone's `servers:`, an entry with both or neither of `user:` and `group:`) is a manifest load error, so it is exit `3` on every command. A blocked grant, the `wildcard_root`, `empty_group` and `operator_grant_redundant` warnings change no exit code, except that `validate --strict` exits `1`.

Likewise a bad `preserve:` rule, or `preserve:` on a `jump_only` server, is a load error: exit `3` on every command.

A bad grant `options:` entry (an option sshd rejects, one that widens access, `cert-authority` or `principals=`, a repeated once-only clause, or a name already on a key line the entry reaches) is a load error: exit `3` on every command.

`--help` shows this summary. `audit --help`:

```console
Exit codes:
  0  compliant (a header serial below the manifest's is not drift)
  1  drift or unreachable servers (compliance not proven), including a server
     written by a newer manifest serial and a key installed where its access
     was revoked; also an unknown assessment in an enabled patch inventory
  2  critical: a missing operator or protected key or one that cannot log
     in, a changed or @revoked host key or a changed host key type, a
     world-writable managed path, a revoked key still installed, a forged
     header serial, a policy conflict, or an affected patch assessment
  3  tool error: bad flags, unloadable manifest, failed preflight, interrupted
```

`apply`, `revoke` and `rotate --help`:

```console
Exit codes:
  0  converged: nothing left to do (a header-only update applied, or a server
     a newer manifest wrote whose keys already match); a revoke whose targets
     were already revoked; or, with revoke/rotate --no-apply, the edit is
     saved but not pushed (run the apply hint it prints)
  1  pending changes, unreachable, refused or failed servers (a newer
     manifest's serial, a policy conflict), a write whose login check could
     not prove access (unproven), or a declined prompt; with --sweep, a server
     the sweep could not read
  2  a human must act now: a lockout not restored (the restore of
     authorized_keys or authorized_keys2 after a rejected login check failed,
     or the reconnect after the upload started was refused), a rollback that
     put back a key on the revoked: list, a changed or @revoked host key or a
     changed host key type at the post-write login check (the server's own; a
     bastion's is 1), or revoke/rotate --sweep found a revoked key still
     installed
  3  tool error: bad flags, unloadable manifest, failed preflight, a manifest
     that would keep a revoked-key or revoked-access conflict or add a weak
     key, a failed serial save, or refused before anything was saved or
     written
```

`adopt --help`:

```console
Exit codes:
  0  manifest emitted
  1  a server could not be fully read and --partial was not given (nothing
     emitted), or --partial could not read some servers (the partial manifest
     is emitted)
  3  tool error: bad flags, unloadable manifest, failed preflight, an existing
     --output without --force, an in-place save refused, a manifest that
     would keep a revoked-key or revoked-access conflict, or add a weak key
     or a restriction conflict, --partial with no server read, interrupted
```

`import --help`:

```console
Exit codes:
  0  manifest emitted
  3  tool error: bad flags, unreadable ssh config or --merge manifest, an
     existing --output without --force, an in-place save refused, a --merge
     manifest that would keep a revoked-key or revoked-access conflict, or
     add a weak key or a restriction conflict
```

`validate --help`:

```console
Exit codes:
  0  valid (warnings may be present)
  1  valid, with warnings, under --strict
  3  invalid, a policy conflict, or a tool error: bad flags, unreadable
     manifest, a bad --known-hosts file
```
