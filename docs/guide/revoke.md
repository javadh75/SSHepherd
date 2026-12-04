# `sshepherd revoke`

[SSHepherd](../../README.md) / [Command reference](commands.md)

Removes users, keys, or a user's access to named servers from the manifest — comments
preserved — and pushes the edit through `apply`'s pipeline (plan → confirm → guarded
write → verify → login probe), restricted to the servers whose rendered
`authorized_keys` changes.

```console
$ sshepherd revoke alice                       # offboard: alice and every access entry naming her
$ sshepherd revoke bob --from-server db-1      # bob loses db-1 only; his keys and other grants stay
$ sshepherd revoke --key ~/lost-laptop.pub     # one key: a fingerprint, a key line, or a .pub path
$ sshepherd revoke --key SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4
```

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--key KEY` | none | Key to revoke: a `SHA256:` fingerprint, a public-key line, or a `.pub` file path (repeatable) |
| `--from-server NAME` | none | Remove the users' access to this server only (repeatable); the users and their keys stay |
| `--operator` | off | Confirm that a target is, or belongs to, a protected user (`operator: true` or `protected: true`) |
| `--no-apply` | off | Edit and save the manifest after confirmation; contact no server |
| `--reason` | none | Free text recorded with each `revoked:` entry this run adds (printed by every tool; at most 256 bytes) |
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

**Users or keys, not both.** `revoke USER...` deletes each user, every `access:` entry whose `user:` is that user, and the user from every group's `members:` (a group left empty stays and warns) (unknown users are listed and nothing happens).
The edit header counts the groups: `manifest edit: remove user bob (1 key, 0 access grants, 1 group) — 2 servers affected`.
`revoke NAME` looks NAME up in the manifest first, so users called `tunnel` or
`Alice Smith` are revoked by name. Only an unknown name that looks like a key or
fingerprint gets `NAME looks like a key — did you mean --key?`.
Re-running a revoke for a user already revoked prints a note and exits `0` —
`bob was already revoked (2026-11-08); run 'sshepherd apply' to converge any server that still has the key`
(the hint carries your own non-default flags); with several users, the already-revoked
ones get the note and the rest are revoked as usual. With `--sweep`, a repeat also sweeps
for the recorded keys on every server and exits `2` if one is still installed. A name
that was never revoked
still exits `3` with `not in the manifest (already revoked?)`.
`revoke --key KEY...` removes each key line from its owner; a user left with no keys
stays with `keys: []`. A `KEY` is a `SHA256:` fingerprint (pasted `ssh-keygen -lf`
output works, only in its own shape, `BITS SHA256:… COMMENT (TYPE)`; a key line whose
comment contains a `SHA256:` fingerprint is read as that key line, not as the
fingerprint), a public-key line (quote it), or a path to a `.pub` file holding
exactly one key. MD5 fingerprints, certificates (`*-cert.pub`) and private keys are
refused with the fix; an error never quotes a file's contents. `revoke --key` of a key
no user has records it
(`manifest edit: record revoked key SHA256:n6ApDjw082BN1aZBgDkRXVuzv6lUdwKcxFRTkT4l+XU (no user has it; no server is written) — no servers affected`)
instead of failing; repeating it prints
`SHA256:n6ApDjw082BN1aZBgDkRXVuzv6lUdwKcxFRTkT4l+XU was already revoked (2026-11-08)` and exits `0`.

**Revocation memory.** Every revoke that saves records what it removed in `revoked:` —
`revoke USER` one key entry per key, `revoke --key` one per key (labelled with its
owner), `revoke USER --from-server NAME` one access entry naming the servers none of that user's own `except:` lists remembers (a selector's new `except:` already remembers its server; a group's `except:` does not count, because it stops applying when the member leaves the group) — and bumps
`serial:` once. `revoke` refuses to save a manifest that would keep a revoked-key or
revoked-access conflict (a restriction conflict does not stop the save; see
[Per-grant restrictions](manifest.md#per-grant-restrictions)), exit `3`, nothing saved —
`refusing to write the manifest — it would keep 1 policy conflict: key SHA256:n6ApDjw082BN1aZBgDkRXVuzv6lUdwKcxFRTkT4l+XU of user "dave" is revoked (2026-11-08, dave): remove it from users, or delete the revoked: entry to un-revoke it deliberately`;
`revoke --key` of the conflicting key is the fix.

A save that would **add** a weak key (DSA, or RSA under 2048 bits) is refused, exit `3`, with nothing saved or written. Any other save goes through while the manifest still holds a weak key: an unrelated edit is never blocked, and a weak key's own `rotate` or `revoke --key` always saves. A server that still grants a weak key after the edit is refused in the push (exit `1`), and the edit is saved anyway.

**One server, not the whole user (`--from-server`).** `revoke USER... --from-server NAME...`
takes the named servers away from each user and changes nothing else — the user
entry, its keys and its other grants stay. (Unlike `apply --server`, which only
restricts which servers a run touches, `revoke --from-server` edits the grants.) An
explicit `servers:` list loses every occurrence of the server, and an entry left
empty is deleted (its comment moves on, as for a removed user). A selector entry (`servers: ["*"]`, or one with an `@tag`) gets each server it still reaches appended to `except:` — created right after `servers:` when absent. A server the entry also names loses that item too. A wildcard keeps covering servers added later, so a wildcard that would then cover no current server is deleted, with a warning that later servers are no longer granted automatically. An `@tag` entry left with no name and nothing but excepted members is deleted the same way, without that warning, because a tag promises no future server. When a trim deletes an entry with an `except:`, every server that `except:` remembered also gets an access tombstone, because the deleted `except:` was the only record; the entry carries this run's date. Refused with exit `3` and nothing edited: `--from-server`
with `--key` (access is per user), or on an operator user (`x is an operator: --from-server cannot trim it; remove the user with 'sshepherd revoke x --operator', or edit its access by hand`), `--from-server` with `*` or an `@tag` (use `revoke USER`), any user × server pair a group grant reaches, whether or not a direct grant exists too (a direct trim would leave the access): `bob's access to web-1 comes from group web-team; remove the user from the group, trim the group's grant, or add revoked: [{user: bob, servers: [web-1], date: 2026-11-09}] to block only this member`; an
unknown server, and any user × server pair the user has no access to — every problem
is listed in one message. A protected non-operator can be trimmed with `--operator`, following the same rules: a literal server gets a tombstone, a selector grant gets `except:`. Only the trimmed servers are contacted, and there is no
`check every server:` line (no key is removed). The edit
header says how many other servers each user keeps; `revoke USER` without `--from-server`
removes every grant. A trimmed entry keeps its grant `options:` on what remains (an added
`except:` goes right after `servers:`).

**Restriction conflicts.** `revoke` still saves over a restriction conflict (see
[Per-grant restrictions](manifest.md#per-grant-restrictions)); its apply phase refuses the servers the
conflict names (exit `1`).

The third way out blocks that one member and leaves the group alone. If the user also holds a direct grant of the server, that tombstone is a policy conflict until you remove the direct grant too. A pair a tombstone already blocks reads as already revoked, exit `0`.

```console
manifest edit: remove alice's access to web-1 (1 access entry changed); alice keeps access to 3 other servers — 1 server affected
```

```console
manifest edit: remove bob's access to web-1, db-1 (2 access entries changed, 1 removed, 1 server excepted) — 2 servers affected
```

```console
manifest edit: remove alice's access to web-1 (1 access entry removed)
manifest edit: remove bob's access to web-1 (1 access entry changed, 1 server excepted)
manifest edit: 2 changes — 1 server affected
warning: alice's wildcard grant is removed — it would cover no current server; servers added later are no longer granted to alice automatically
note: alice has no access left — 'sshepherd revoke alice' removes the user
warning: web-1 would have no granted keys — apply never empties a server, so the keys of alice, bob stay installed there; grant another user (or an operator) on web-1 first, or remove the key by hand
```

**The edit header** heads the plan:

```console
manifest edit: remove user alice (2 keys, 3 access grants) — 3 servers affected
warning: db-1 would have no granted keys — apply never empties a server, so alice's key stays installed there; grant another user (or an operator) on db-1 first, or remove the key by hand
```

```console
manifest edit: remove key SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY from bob — 2 servers affected
note: bob has no keys left — 'sshepherd revoke bob' removes the user
```

**Scope.** Only servers whose rendered file changes are contacted, and on those the
full render also converges any other drift (shown in the plan). A revoked key still
installed on a server that never granted it is drift `revoke` does not reach — every
run that removes a key and does not sweep ends with `check every server: sshepherd audit`
(your own non-default flags included), which exits `2` while a revoked key is still
installed anywhere. An affected server whose keys already match gets a header-only update
carrying the new serial, so an older copy of the manifest is refused there too.

**Confirmation.** `revoke` always asks — even when every affected server already
matches, since the manifest edit is itself a change — or needs `--yes`. The prompt
names what will happen (all forms, from the golden test):

```console
save manifest edit and write 2 of 3 affected servers? [y/N]
save manifest edit (no servers need a write)? [y/N]
save manifest edit (no servers need a write)? [y/N]
save manifest edit? [y/N]
OPERATOR ops-bot: save manifest edit and write 1 of 4 affected servers? [y/N]
OPERATORS ops-bot, ci: save manifest edit? [y/N]
save manifest edit and write 1 of 1 affected server? [y/N]
```

Declining exits `1` with `aborted; manifest not changed, nothing written`. When no
affected server can converge (every one refused), nothing is saved and the run
exits `1` without a prompt. `--dry-run` saves nothing and exits exactly as
`apply --dry-run` would. After the save the run prints
`manifest PATH updated — commit and push it: an apply from a copy without this edit is refused on the servers this run writes (serial 2)`
(under `--no-apply` the note is `servers learn serial 1 only when an apply writes them; until then a copy without this edit can re-grant there`);
servers left unconverged (failed,
refused for a fixable reason, unreachable, interrupted) are named in a ready-made
`sshepherd apply --server …` command. Follow-up hints repeat the run's own
`--config`, `--known-hosts`, `--identity*` (paths only) and `--offer-all-keys` flags, so they can be
pasted as is; `--no-apply` hints leave out servers that would be emptied.

**`--no-apply`** shows the header, asks, saves, and contacts nothing; it refuses
`--identity*`, `--known-hosts`, `--parallel` and `--offer-all-keys` (they would be silently unused).
`--dry-run --no-apply` prints the header (and the `check every server:` line when a
key is removed).

**Post-revoke sweep.** With `--sweep`, after the writes revoke reads every other
server (the run's own known_hosts, keys and `--parallel`; also
`~/.ssh/authorized_keys2` where the managed path is the default) and reports any that
still holds a key this run revoked:

```console
REVOKED KEY STILL INSTALLED: bob SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4 on web-2 — run 'sshepherd apply --server web-2'
swept 1 of 2 servers: 1 still has a revoked key, 0 unreachable
```

A server the manifest leaves empty gets
`REVOKED KEY STILL INSTALLED: bob SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4 on db-9 — remove it by hand or grant another user there first`,
and a copy in `authorized_keys2` is named as
`REVOKED KEY STILL INSTALLED (authorized_keys2): bob SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4 on web-2`.
The sweep only reads. It is skipped under `--dry-run` and `--no-apply`, which print
the audit command instead. It exits `2` when a revoked key is found and `1` when a
server could not be read or could not prove the removal
(`cannot prove removal on web-3 (unreachable)`,
`cannot prove removal on db-7 (authorized_keys2 unreadable)`). A repeated revoke whose
every target was already revoked sweeps too, for the keys already recorded. A server
whose `authorized_keys` has a line the parser refuses cannot prove the removal:
`cannot prove removal on db-2 (authorized_keys has unparseable lines)`, exit `1`. A
Ctrl-C reaching the sweep keeps the report: unread servers show
`cannot prove removal on db-2 (sweep interrupted)`, are not counted in `swept N of M`,
and the run exits `1` (or `2` if a key was found), never `3`. `--sweep` does not read a
`jump_only` server; it prints `not swept: NAME (jump only)` (JSON `sweep.jump_only`)
and the line does not change the exit code. A leaver's key on a jump-only account is
outside every check: remove it there by hand. On a run that contacts no
server for its edit (an unowned `--key`), the sweep's known_hosts and credentials check
runs before the save, so a failure exits `3` with nothing saved. Under `--json` the
document gains a `sweep` object (from the golden fixture), and `edit.check_command`
is absent:

```json
  "sweep": {
    "checked": 2,
    "still_installed": [
      {
        "server": "db-2",
        "fingerprint": "SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY",
        "user": "bob",
        "file": "authorized_keys2"
      }
    ],
    "unreachable": [
      "db-3"
    ],
    "unprovable": []
  }
```

**JSON.** Under `--json` (see [`apply`](apply.md#sshepherd-apply)) the document adds an
`edit` section — `saved` (the manifest was written: `false` under `--dry-run` and
when nothing could land), `edits` (one per change, fields by `kind`:
`remove-user` (with `groups` when the user was in a group), `remove-key`, `rotate` (with `keep_old`), `remove-access`
(`access_servers`, `entries_changed`, `entries_removed`, `servers_excepted`,
`wildcards_removed`, `no_grants_left`)), `affected`, `operators` (fleet-wide operator targets), `protected` (other acknowledged targets; omitted when none) and `emptied` — and a
removed key the edited manifest no longer owns carries `former_owner`. `--no-apply`
prints the edit section with `servers: []`. `revoke --no-apply --json` still needs
`--yes` (or `--dry-run`). The shape, from the revoke golden fixture (`former_owner`
on removed keys, and `db-1` named in `emptied` because the revoke would leave it
with no granted keys):

```json
{
  "schema": 1,
  "command": "revoke",
  "dry_run": false,
  "edit": {
    "saved": true,
    "edits": [
      {
        "kind": "remove-user",
        "user": "alice",
        "keys": 1,
        "grants": 1
      }
    ],
    "affected": 1,
    "operators": [],
    "emptied": [
      {
        "server": "db-1",
        "users": [
          "carol"
        ],
        "keys": 1
      }
    ],
    "revoked": []
  },
  "summary": {
    "servers": 1,
    "skipped": 0,
    "converged": 0,
    "applied": 0,
    "pending": 1,
    "failed": 0,
    "refused": 0,
    "unreachable": 0,
    "unproven": 0,
    "lockout_unrestored": 0,
    "exit_code": 1
  },
  "servers": [
    {
      "name": "web-1",
      "host": "10.0.0.1",
      "port": 22,
      "user": "deploy",
      "class": "change",
      "outcome": "pending",
      "error": null,
      "changes": {
        "add": [
          {
            "owner": "bob",
            "fingerprint": "SHA256:LA4QoSmstGCy/UHfdU3jKjnPz56pQzud9OmslMh3g8w",
            "type": "ssh-ed25519",
            "comment": "bob"
          }
        ],
        "remove": [
          {
            "owner": null,
            "former_owner": "alice",
            "fingerprint": "SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4",
            "type": "ssh-ed25519",
            "comment": "alice@work"
          },
          {
            "owner": null,
            "former_owner": "bob",
            "fingerprint": "SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY",
            "type": "ssh-ed25519",
            "comment": "bob"
          },
          {
            "owner": null,
            "fingerprint": "SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo",
            "type": "ssh-ed25519",
            "comment": "stray"
          }
        ],
        "rewrite": [],
        "normalize": {
          "reorder": false,
          "non_key_lines": 0,
          "duplicates": 0,
          "duplicate_options_differ": false,
          "whitespace": false
        }
      },
      "file_absent": false,
      "authorized_keys2_present": false,
      "disables_authorized_keys2": false,
      "notes": {}
    }
  ]
}
```

**Protected users.** A target that is, or belongs to, an `operator: true` or `protected: true` user refuses the
whole command until you pass `--operator` (and `--operator` with no protected target
is refused too); `--yes` never substitutes for it. With it, the header carries an
`OPERATOR:` line for a fleet-wide operator and a `PROTECTED:` line for anyone else, the
prompt is prefixed `OPERATOR NAME: ` (`OPERATORS A, B: ` for several), or `PROTECTED A, B: `
when any target is not a fleet-wide operator, and revoking an operator's last key also clears its
`operator:` flag (`protected:` needs no key and stays). The lockout guard still applies on top.

Removing a protected key through an `except:` prints a warning in the plan, because the guard judges only this run's keys: `removes protected key of "ci" (its except: excludes this server)`. In `--json` it is `notes.protected_removals`. Key objects carry `protected: true` beside `operator: true`.

**Limitations.**

- **A server is never emptied.** If the revoked user was a server's only grantee,
  the header warns (`would have no granted keys`), that server is refused, and the
  key stays installed — grant another user (or an operator) there first, or remove
  the key by hand.
- **Anchors, aliases and merge keys.** A manifest using YAML anchors/aliases, merge
  keys (`<<:`) (or null list entries) cannot be edited faithfully:
  `cannot edit PATH: … — edit the manifest by hand and run 'sshepherd apply'`.
  A merge key is refused because the edit could not see the merged fields:
  `revoke --from-server` on an entry whose `except:` comes through `<<:` would write a
  second `except:` that replaces it. For a manifest at `CFG`:
  `cannot edit CFG: manifest contains a YAML merge key "<<" (line 13); comment-preserving edits do not support them — edit the manifest by hand and run 'sshepherd apply --config CFG'`.
  As with anchors, `validate` reports it as
  `revoke, rotate and --merge cannot edit this manifest: …` and `apply` still runs
  without bumping the serial.
- **Fidelity.** Comments are preserved: a removed entry's comment moves to the next
  entry (or the section's end); a removed key line's own comment goes with it. Blank
  lines and quoting may normalize — review the `git diff` before you commit.

**Recipe: offboard someone.**

```console
$ sshepherd revoke alice --dry-run
$ sshepherd revoke alice
$ git commit -am "offboard alice" && git push
$ sshepherd audit
```

**Recipe: a lost laptop.**

```console
$ sshepherd revoke --key ~/keys/alice-laptop.pub
$ git commit -am "revoke alice's laptop key" && git push
$ sshepherd audit
```

**Recipe: take one server away.**

```console
$ sshepherd revoke bob --from-server db-1 --dry-run
$ sshepherd revoke bob --from-server db-1
$ git commit -am "bob: no more db-1" && git push
```
