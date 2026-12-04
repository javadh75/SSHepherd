# `sshepherd apply`

[SSHepherd](../../README.md) / [Command reference](commands.md)

The write path. Makes each targeted server's `authorized_keys` equal the manifest's
rendered desired state.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--config` | `sshepherd.yaml` | Path to the manifest |
| `--known-hosts` | `~/.ssh/known_hosts` | `known_hosts` path (strict checking) |
| `--parallel` | `32` | Max concurrent server connections; at most 4 writes at a time through one bastion (each holds 2 of its 8 connections) |
| `--offer-all-keys` | off | Offer every loaded key to every server (default: only the keys the manifest grants there). |
| `--server` | all | Restrict the run to this server (repeatable; canary rollout) |
| `--dry-run` | off | Plan and report only; never write |
| `--yes` | off | Skip the confirmation prompt (automation) |
| `--json` | off | Emit the plan and outcome as machine-readable JSON on stdout (needs `--dry-run` or `--yes`) |
| `--identity PATH` | none | Private key file to authenticate with, in addition to `ssh-agent` (repeatable); `~/` expands from `$HOME` |
| `--identity-passphrase-file FILE` | none | Default passphrase file for any encrypted `--identity` key |
| `--identity-passphrase PATH=FILE` | none | Passphrase file for one `--identity` key (repeatable); split at the **first** `=` — a key path containing `=` is unsupported |

`--dry-run` and `--yes` are mutually exclusive. `--yes` skips only the `[y/N]`
confirmation: an encrypted `--identity` key may still prompt for its passphrase on
the terminal (see [Authentication](authentication.md#authentication)).

**JSON.** `--json` prints one indented JSON document on stdout at the end of the run
(`"schema": 1`; `command` names the kind — `apply`, `revoke` or `rotate`) and never
the text report; logs stay on stderr. It needs `--dry-run` or `--yes` — a script
cannot answer the prompt — otherwise the run exits `3` before the manifest is read:
`--json needs --dry-run or --yes (a script cannot answer the confirmation prompt)`.
A document is written exactly when the run exits `0`, `1` or `2` (`2`: a lockout not restored, a rollback that put back a key on the `revoked:` list, a changed or `@revoked` host key or a changed host key type of the server itself at the login check (a bastion's is `1`), or a `--sweep` hit) (including an interrupt
after the plan, where unstarted servers are `pending` with `"error_kind":
"canceled"`); exit-`3` tool errors print no document. A write that fails after the
plan carries `error_kind` when the transport classified the failure (for example
`host_key_changed` when the host key changed between plan and write, `auth`,
`timeout`); refusals and verify failures carry none. Each server carries its
`class` (`converged`, `change`, `refused`, `unreachable`, `jump_only` with `outcome: null`), its `outcome` (`applied`,
`refused`, `failed`, `pending` for a `change` server, `unproven` (written and verified, login not proven; its `error_kind` is the last login failure's, and one of `host_key_changed`, `host_key_revoked`, `host_key_type_changed` means exit 2, unless `via_failed` names the bastion it came from (exit 1)), `lockout_unrestored`, `null` otherwise — always
`pending` under `--dry-run`), its `error`, and its `changes` (`add`, `remove`,
`rewrite` with `loosens` naming dropped restrictive options verbatim and `widens`
naming the relaxing options it adds (`[]` when none), `normalize`).
Comments and options are sanitized (control and Unicode format characters
removed), so they may not byte-match the server line.
Treat an unknown `outcome` value as not converged. `summary` also counts `unproven` and `lockout_unrestored`. A `failed` server, or a `lockout_unrestored` server whose `authorized_keys` was restored but whose `authorized_keys2` could not be moved back, names each removed key its rollback put back in `error`, and `restored_revoked_keys` lists those on the `revoked:` list (omitted when empty). `warnings` lists per-server warnings (omitted when empty), today the `--identity` headless-proof warning.
A dry run over a mixed fleet:

```json
{
  "schema": 1,
  "command": "apply",
  "dry_run": true,
  "edit": null,
  "summary": {
    "servers": 4,
    "skipped": 0,
    "converged": 1,
    "applied": 0,
    "pending": 1,
    "failed": 0,
    "refused": 1,
    "unreachable": 1,
    "unproven": 0,
    "lockout_unrestored": 0,
    "exit_code": 1
  },
  "servers": [
    {
      "name": "db-1",
      "host": "10.0.0.9",
      "port": 22,
      "user": "deploy",
      "class": "refused",
      "outcome": null,
      "error": "1 key installed but manifest grants none — refusing to wipe",
      "changes": {
        "add": [],
        "remove": [],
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
    },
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
            "fingerprint": "SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY",
            "type": "ssh-ed25519",
            "comment": "bob"
          }
        ],
        "remove": [
          {
            "owner": null,
            "fingerprint": "SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo",
            "type": "ssh-ed25519",
            "comment": "stray@laptop"
          }
        ],
        "rewrite": [
          {
            "owner": "alice",
            "fingerprint": "SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4",
            "type": "ssh-ed25519",
            "comment_change": {
              "from": "alice@old",
              "to": "alice@work"
            },
            "loosens": [],
            "widens": []
          }
        ],
        "normalize": {
          "reorder": false,
          "non_key_lines": 1,
          "duplicates": 0,
          "duplicate_options_differ": false,
          "whitespace": false
        }
      },
      "file_absent": false,
      "authorized_keys2_present": false,
      "disables_authorized_keys2": false,
      "notes": {}
    },
    {
      "name": "web-2",
      "host": "10.0.0.2",
      "port": 22,
      "user": "deploy",
      "class": "converged",
      "outcome": null,
      "error": null,
      "changes": {
        "add": [],
        "remove": [],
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
    },
    {
      "name": "web-3",
      "host": "10.0.0.3",
      "port": 22,
      "user": "deploy",
      "class": "unreachable",
      "outcome": null,
      "error": "dial tcp 10.0.0.3:22: connect: connection refused",
      "error_kind": "dial",
      "hint": "check the host, port, and firewall; a host reachable only through a bastion needs via: in the manifest",
      "changes": {
        "add": [],
        "remove": [],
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

Each server may carry a `serial` object (`header`, null for no serial; `manifest`; `writes`, null when nothing is written; `case`: `forged`, `newer_converged`, `newer_removal_only`, `newer_refused`, `equal`, `header_only` or `older`) and `notes.serial`; `serial` is omitted when no row applied or when both serials are 0. The document may carry top-level `policy_conflicts`, `manifest_warnings` and `serial_bump` (`from`, `to`, null when the manifest cannot be saved; `saved`; `warning`), each omitted when empty; the schema stays 1. For `revoke` and `rotate`, `edit` adds `revoked` (always present, `[]` when none), `serial` (only when the edit was saved), `already_revoked` and `check_command`, and a new edit kind `record-key` records a key no user holds.

```
      "serial": {
        "header": 6,
        "manifest": 7,
        "writes": 7,
        "case": "header_only"
      }
```

```
      {
        "kind": "record-key",
        "user": "",
        "fingerprint": "SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo"
      }
```

Optional fields, present only when they apply: `servers[].hint` (the remediation for
an unreachable or failed server; `error` never contains it) and
`changes.remove[].options` (on-server options of a key neither the manifest nor the
pre-edit manifest owns), `servers[].via` (the server's `via:` bastion),
`servers[].via_failed` (the bastion a hop failure stopped at, on an `unreachable`
server or an `unproven` login check) and `summary.jump_only` (the count of `jump_only`
servers, omitted when none). A server whose login check failed at its bastion, from
`internal/apply/testdata/json_via_failed.golden.json`:

```
      "name": "web-2",
      "host": "10.0.1.6",
      "port": 22,
      "user": "deploy",
      "via": "bastion-eu",
      "class": "change",
      "outcome": "unproven",
      "error": "written and verified, but the login check could not reach the server after 4 attempts (login check: via bastion-eu: connection refused) — kept the new file; run sshepherd audit to confirm",
      "error_kind": "dial",
      "via_failed": "bastion-eu",
```

See `internal/apply/testdata/json_*.golden.json` for every shape.

Rewrite rows show what changes on a key line, and a rewrite that **drops a
restrictive option** (`from=`, `command=`, `restrict`, `no-agent-forwarding`,
`no-port-forwarding`, `no-pty`, `no-user-rc`, `no-X11-forwarding`, `touch-required`,
`verify-required`, `expiry-time=`, the last `permitopen=`/`permitlisten=` (dropping one while others
stay narrows the union and is not flagged), `cert-authority`, `principals=`, or any
on-server option that makes sshd ignore the line today (an unknown option such as
`no-ptty`, a bad value, a repeated `command=`/`from=`/`principals=`): rewriting a
dead line into a live one is the widest change) or
**adds a relaxing option** (`no-touch-required` always, and `pty`,
`port-forwarding`, `agent-forwarding`, `X11-forwarding`, `user-rc` when both lines
carry `restrict`, and a further `permitopen=`/`permitlisten=` next to the server's
(sshd allows the union of all of them)) is painted red and followed by a warning — highlighted, not
refused. Dropping `no-touch-required` tightens access and is not flagged:

```console
web-1 (deploy@10.0.0.1:22)
  ~  alice (alice@work)  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  rewrite options: "from=\"10.0.0.5\",command=\"/usr/bin/pg_dump-wrapper\"" → (none)
  ~  (formatting)                                                                         normalize: removing 1 duplicate key line (some carry options different from the first copy)
  -  (authorized_keys2)                                                                   disable ~/.ssh/authorized_keys2 → ~/.ssh/authorized_keys2.sshepherd.disabled (unmanaged; sshd would keep accepting its keys)
  warning: the rewrite of alice (alice@work)'s key drops restrictive option(s) "from=\"10.0.0.5\"", "command=\"/usr/bin/pg_dump-wrapper\"" — the manifest line grants more than the server does today
  → 3 keys desired · 0 add · 0 remove · 1 rewrite
```

A rewrite that adds a relaxing option is flagged the same way:

```console
web-1 (deploy@10.0.0.1:22)
  ~  alice (alice@work)  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  rewrite options: (none) → "no-touch-required"
  warning: the rewrite of alice (alice@work)'s key adds relaxing option(s) "no-touch-required" — the manifest line grants more than the server does today
  → 2 keys desired · 0 add · 0 remove · 1 rewrite
```

After the writes, a summary reports each server's outcome:

```console
a: applied · verified
b: NOT STARTED: interrupted before the write started
c: FAILED: lockout prevented — restored previous file (post-write login offering only the surviving keys you hold failed: ssh: unable to authenticate)
Summary: 1/3 servers converged (1 applied) · 1 pending · 1 failed  → exit 1
```

A write whose login check never got past authentication is kept and reported `UNPROVEN`:

```console
web-1: applied · verified
web-2: UNPROVEN: written and verified, but the login check could not reach the server after 4 attempts (dial tcp 10.0.0.2:22: i/o timeout) — kept the new file; run sshepherd audit to confirm
  hint: check the host, port, and firewall; a host reachable only through a bastion needs via: in the manifest
Summary: 1/2 servers converged (1 applied) · 1 unproven  → exit 1
```

A rejected login check whose restore failed needs a human now:

```console
web-1: applied · verified
web-2: UNPROVEN: written and verified, but the login check could not offer the surviving keys you hold after 2 attempts (none of the 1 surviving keys is offered (agent locked, or keys removed since the plan)) — kept the new file; unlock the agent or re-add the key, then run sshepherd audit to confirm
web-3: LOCKOUT — NOT RESTORED: post-write login offering only the surviving keys you hold failed (ssh: unable to authenticate) AND restoring the previous file failed (restore on web-3 failed (exit 1): mv: denied) — the previous version is at ~/.ssh/authorized_keys.sshepherd.bak; repair it over a session that is still open
Summary: 1/3 servers converged (1 applied) · 1 unproven · 1 lockout not restored  → exit 2
```

A rollback names the keys it put back and marks those on the `revoked:` list:

```console
a: applied · verified
b: applied · verified
web-1: FAILED: lockout prevented — restored previous file (post-write login offering only the surviving keys you hold failed: ssh: unable to authenticate); it still grants alice (SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4, on the revoked: list) and bob (SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY), which the manifest removed — fix the surviving key and re-run
Summary: 2/3 servers converged (2 applied) · 1 failed  → exit 2
```

**Ctrl-C / SIGTERM** during the writes stops new servers from starting; servers
already being written finish their write, verify and login probe (bounded by a
2-minute session budget), and a notice says so (`interrupt: finishing 2 in-flight writes (write, verify, login check — up to 2m); a second Ctrl-C abandons their login check and rollback`). Unstarted servers show `NOT STARTED` and count as pending
(exit 1). A second Ctrl-C kills the process immediately. An interrupt before any
write starts — during `apply`'s planning or at its `[y/N]` prompt — writes nothing
and exits `3`. In `audit` and `adopt`, an interrupt at any point closes in-flight
connections, even to a server that has stopped answering, and exits `3` without rendering a report or writing a manifest (servers cut
short are never passed off as unreachable).

**Weak keys.** A server that grants a weak key (DSA, RSA under 2048 bits) is refused and the rest of the plan proceeds, exit 1, except a write that grants nothing and removes at least one key: it cannot install or widen the weak key, so it proceeds. A server already holding exactly its keys stays refused until the weak key is gone. A refusal for a weak key never stops `revoke` or `rotate` from saving their edit.

**Per-grant restrictions.** A grant's `options:` are rendered after the key line's options on
that grant's servers only (see [Per-grant restrictions](manifest.md#per-grant-restrictions)). For example,
`alice`'s key line carries `no-agent-forwarding` and her grant on `web-1` adds
`from="10.0.0.0/8"` and `no-pty`:

```text
# Managed by SSHepherd. Manual edits will be overwritten by 'sshepherd apply'.
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c op
no-agent-forwarding,from="10.0.0.0/8",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIE5dw6ofRdfVqNUZsNMfszLjYqRtO43ol32D1uPybOU alice
from="10.0.0.0/8",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO1JKMYo0cLG6ukDOJBZlWEpWSc6XGP5NjbBRhSshzfR bob
```

The loosening highlight, the lockout guard's restrictive-options warning, the forwarding guard
on a managed bastion and the key offer order all see the rendered options. Lines a `preserve:`
rule keeps are never restricted. A server a restriction conflict names is refused with the
conflict text and the rest of the plan proceeds, exit `1`:

```console
web-1 (deploy@10.0.0.1:22)  REFUSED: user "alice": server "web-1" is granted by access[0] with [no-pty] and by access[1] with no options; a key gets one set of restrictions on a server: make them match, or move one grant to a separate user
```

A refusal for a restriction conflict never stops `revoke` or `rotate` from saving their edit;
their apply phase refuses those servers (exit `1`).

**Bastions.** Writes run in levels: a server before the bastions it is reached
through, deepest bastion last, each level finished before the next, so a bad bastion
write cannot strand its dependents' writes. A managed bastion must keep forwarding:
the plan refuses a write unless the key the bastion login will use, the first
surviving key you hold in offer order, may forward to every dependent
(`no-port-forwarding` or `restrict` not followed by a later `port-forwarding` on the
same line, since sshd applies a line's options in order, or a `permitopen=` that
misses one). A later key that may forward does not help, because sshd stops at the
first key that verifies. The post-write login check on a bastion also opens a forward
to every dependent; a refused forward restores the file. A `jump_only`
bastion is listed as `jump only` and never written, guarded or probed. A login check
that fails at a bastion proves nothing about the server: the file is kept
(`unproven`, exit 1), never restored. A `jump_only` bastion in the plan:

```console
bastion-eu (jump@bastion.example.com:22)  jump only (never read or written)

web-1 (deploy@10.0.1.5:22 via bastion-eu)
  +  op  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  add (authorized, missing)
  → 1 key desired · 1 add · 0 remove · 0 rewrite

web-2 (deploy@10.0.1.6:22 via bastion-eu)
  +  op  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  add (authorized, missing)
  → 1 key desired · 1 add · 0 remove · 0 rewrite

Summary: 0/3 servers converged · 2 pending · 1 jump only  → exit 1
```

A managed bastion write that would stop forwarding:

```console
bastion-eu (jump@bastion.example.com:22)  REFUSED: none of the surviving keys you hold may forward through bastion-eu (no-port-forwarding, restrict or permitopen=); this write would cut off web-1 and 1 more

web-1 (deploy@10.0.1.5:22 via bastion-eu)
  +  op  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  add (authorized, missing)
  → 1 key desired · 1 add · 0 remove · 0 rewrite

web-2 (deploy@10.0.1.6:22 via bastion-eu)
  +  op  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  add (authorized, missing)
  → 1 key desired · 1 add · 0 remove · 0 rewrite

Summary: 0/3 servers converged · 2 pending · 1 refused  → exit 1
```

**Co-managed accounts.** On a server with [`preserve:`](manifest.md#co-managed-accounts-preserve)
rules, the plan never lists a kept line as a removal; it adds
`note: N externally managed lines kept` on a write and on a converged server. A
`# Preserved by SSHepherd (externally managed):` marker left with no kept line under it
is removed as its own row, `(preserve:) remove the empty externally-managed section`. A
server the manifest grants nothing that holds only kept lines is converged, never
written; with any other unauthorized key, an unparseable line or a non-empty
`authorized_keys2` it is still refused. A write that adds the marker the file lacks shows
it as its own row, `(preserve:) add the externally-managed section marker`; on the first
apply after adding `preserve:` to a server whose tool lines are already there it is the
only row (`gitea-3` below). From
`internal/apply/testdata/plan_preserved.golden`:

```console
bare (git@10.0.4.4:22)  converged (no changes)
  note: 1 externally managed line kept

empty (git@10.0.4.3:22)
  ~  (preserve:)      remove the empty externally-managed section
  → 1 key desired · 0 add · 0 remove · 0 rewrite

gitea (git@10.0.4.1:22)
  -  (unknown) "stray@laptop"  SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo  ssh-ed25519  remove (unauthorized)
  ~  (preserve:)                                                                                add the externally-managed section marker
  note: 1 externally managed line kept
  → 1 key desired · 0 add · 1 remove · 0 rewrite

gitea-3 (git@10.0.4.6:22)
  ~  (preserve:)      add the externally-managed section marker
  note: 1 externally managed line kept
  → 1 key desired · 0 add · 0 remove · 0 rewrite
```

`--json` carries the count as `external_kept` (on `converged` and `change` servers only),
the empty section as `changes.normalize.empty_external_section`, and a marker the write
adds as `changes.normalize.external_section` (like the other `changes`, also on a server
the guard refuses); all are additive and omitted when empty. From
`internal/apply/testdata/json_preserved.golden.json`:

```
      "notes": {},
      "external_kept": 1
```

```
        "normalize": {
          "reorder": false,
          "non_key_lines": 0,
          "duplicates": 0,
          "duplicate_options_differ": false,
          "whitespace": false,
          "empty_external_section": true
        }
```

`gitea-3`:

```
        "normalize": {
          "reorder": false,
          "non_key_lines": 0,
          "duplicates": 0,
          "duplicate_options_differ": false,
          "whitespace": false,
          "external_section": true
        }
```

**Serial bump.** A confirmed apply that removes a key from a server whose header serial
is not below the manifest's bumps `serial:` once, saving it under the manifest lock
after the prompt and before the first write:

```console
manifest serial: 0 → 1 (saved; this apply removes keys)
```

`--dry-run` prints `would bump serial: 0 → 1 (this apply removes keys)`. A piped
`--config` (or one the comment-preserving editor cannot save, e.g. with YAML anchors)
cannot be saved and warns `removing keys without a serial bump: an older copy could re-grant them` —
under `--dry-run` too — and the write proceeds. A failed save exits `3` with nothing
written and, under `--json`, no document. A run that sees any server written by a newer
manifest (refused, converged with the `written by newer manifest serial S` note, or a
removal-only write that keeps S) never bumps: that server proves this copy is stale, and
lifting it would let the next apply from it re-grant what the newer manifest revoked.
`--dry-run` prints no would-bump line in that case. A forged header is not evidence.
`--json` reports the bump as `serial_bump`:

```json
  "serial_bump": {
    "from": 7,
    "to": 8,
    "saved": true
  }
```
