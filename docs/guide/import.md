# `sshepherd import [ssh-config-path]`

[SSHepherd](../../README.md) / [Command reference](commands.md)

Convert an OpenSSH client config (default `~/.ssh/config`) into a starter manifest.
`users:` and `access:` are derived from each host's `IdentityFile` — or ssh's default
identities — by reading the matching `.pub` files **on this machine**. Private keys
are never read. Run it where you actually `ssh` from.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-o, --output` | stdout | Write the manifest to this file |
| `--force` | off | Allow `--output` to overwrite an existing file |
| `--servers-only` | off | Emit servers only; skip identity resolution |
| `--operator-key PATH` | — | Key file whose owner becomes an operator (repeatable) |
| `--merge FILE` | — | Merge into `FILE`: preserve its text and append what is new |
| `--json` | off | Machine-readable report on stdout (schema 1); the manifest goes to `-o`, or into the report's `manifest` field |

`--json` replaces the manifest on stdout with one report (schema 1), and changes nothing else: logs stay on stderr and the manifest bytes match a plain run exactly. With `-o` the manifest goes to the file and the report has `output`; without it the report has `manifest`, so `sshepherd import --json | jq -j .manifest` prints what a plain run prints. A manifest that is not UTF-8 (a `--merge` with nothing to add returns a UTF-16 file's bytes unchanged) cannot go into a JSON string, so without `-o` the run exits `3` and writes no report; with `-o` the file gets the bytes unchanged. Exit `0` writes a report; exit `3` writes none, only a message on stderr. `new_servers`, `new_users` and `extensions` list what the output adds (`new_servers[].via` names the bastion a mapped `ProxyJump` puts the server behind; omitted when empty, additive, schema 1), and `summary` counts what the ssh config yielded. `notes` are steady-state findings and are not counted in `summary.warnings`. `warnings` has the kinds `revoked_pub_skipped`, `revoked_access_skipped`, `ssh_config`, `identity`, `unsafe_host`, `collapsed_target`, `proxy_not_mapped`, `merge_conflict`, `wildcard_grant`, `revocation_memory_dropped` and `manifest_settings_dropped`; ignore kinds you do not know.

```json
{
  "schema": 1,
  "command": "import",
  "mode": "merge",
  "output": {
    "path": "fleet.yaml",
    "written": true
  },
  "summary": {
    "hosts": 3,
    "users": 5,
    "grants": 7,
    "conflicts": 3,
    "warnings": 5,
    "exit_code": 0
  },
  "new_servers": [
    {
      "name": "app-1",
      "host": "10.0.0.5",
      "port": 2200,
      "user": "deploy"
    }
  ],
  "new_users": [
    {
      "name": "javad-carol",
      "fingerprint": "SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE",
      "type": "ssh-ed25519",
      "servers": [
        "app-1"
      ]
    },
    {
      "name": "alice-2",
      "fingerprint": "SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo",
      "type": "ssh-ed25519",
      "servers": [
        "app-1"
      ]
    }
  ],
  "extensions": [
    {
      "user": "alice",
      "servers": [
        "app-1"
      ]
    }
  ],
  "warnings": [
    {
      "kind": "merge_conflict",
      "server": "db-1",
      "message": "server \"db-1\" in the ssh config differs from the manifest (host/port/user) — manifest kept"
    },
    {
      "kind": "merge_conflict",
      "fingerprint": "SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4",
      "user": "alice",
      "message": "key SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4 from the ssh config belongs to manifest user \"alice\" — extending their access"
    },
    {
      "kind": "merge_conflict",
      "server": "db-1",
      "user": "javad-carol",
      "message": "access for \"javad-carol\" to \"db-1\" dropped: the server conflicts with the manifest"
    },
    {
      "kind": "merge_conflict",
      "user": "javad-doomed",
      "message": "user \"javad-doomed\" not added: its only server \"db-1\" conflicts with the manifest"
    },
    {
      "kind": "merge_conflict",
      "user": "alice-2",
      "message": "user name \"alice\" already taken, using \"alice-2\" for the incoming key"
    }
  ],
  "notes": [
    "server \"web-1\" already in the manifest — identical, skipped",
    "key SHA256:vxu9sT7+WkqIPG3kOwohja2DmYBjKw903FLEcS+Xb6o from the ssh config belongs to manifest user \"bob\" — already covered"
  ]
}
```

`--merge` is strictly additive: only genuinely new entries are appended, the
existing manifest wins every conflict (with a loud warning), and re-running with no
new input is a byte-identical no-op. A `.pub` whose key is revoked is skipped, and a
revoked (user, server) pair is never re-extended:
`key SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo from ~/.ssh/id_old.pub is REVOKED (2026-11-08, alice) — not imported`.
A `--merge` manifest that would keep a revoked-key or revoked-access conflict is refused
(exit 3; see [Validation rules](manifest.md#validation-rules)); a restriction conflict does not stop the
save unless the merge adds it (see [Per-grant restrictions](manifest.md#per-grant-restrictions)):
`refusing to write the manifest — it would add 1 restriction conflict: user "deploy": server "web-3" is granted by access[0] with [no-pty] and by access[1] with no options; a key gets one set of restrictions on a server: make them match, or move one grant to a separate user`.
`import` never writes grant `options:` itself; a merge carries the existing ones.

A weak `.pub` identity (DSA, RSA under 2048 bits) is skipped with a warning, in plain `import` and under `--merge`. `--operator-key` naming a weak key is an error (exit 3).

How the ssh config is read — matching OpenSSH (`ssh -G`):

- A trailing `# comment` after arguments (`Host web1 # prod`) is ignored.
- `Include` keeps the enclosing context: settings after an `Include` belong to the
  block that was current before it, a `Match` at the end of an included file does
  not swallow later lines, and `Host` blocks inside a file included from a `Host`
  block apply only to aliases that block also matches (others are skipped with a
  warning).
- An `Include` that would re-read a file already being read (directly or through a
  symlink) is skipped with `Include cycle: <file> is already being read, skipping`.
  import reads at most 1024 included files and skips any included file over 1 MiB.
  OpenSSH itself has no cycle check and fails at depth 16.
- `HostName` expands `%h` (the alias) and `%%`; any other token skips the host with
  a warning.
- `IdentityFile` expands `%d`, `%u`, `%%`, `%n` (alias), `%h` (resolved HostName),
  `%r` (remote user) and `%p` (port, default 22); `--operator-key` paths support only
  `%d`, `%u` and `%%`. An `IdentityFile` may name the `.pub` itself (agent-held keys
  such as 1Password, Secretive or a YubiKey); the user name drops the `.pub`.

What gets skipped or merged, always with a warning on stderr:

- A host whose alias, HostName or User contains whitespace or control characters (e.g. a quoted `Host "web 1"`), or whose alias starts with `@` (reserved for tag selectors) — it could never be a valid server entry.
- A `.pub` whose comment has tabs or control/format characters (an error for
  `--operator-key`).
- **One entry per remote file.** When several aliases resolve to the same host
  (case-insensitive), port, user and `authorized_keys` file — e.g.
  `Host web1 web1.example.com` — the first in config order is kept and the rest are
  skipped; access derived through a skipped alias is granted on the kept one. Under
  `--merge`, an alias whose target is already a manifest server is skipped the same
  way, its access goes to that server, and it counts toward "conflicts skipped".
- A `ProxyJump` chain becomes `via:` (`ProxyJump a,b` puts the target behind `b` and
  `b` behind `a`) when every hop is an imported host or a manifest server — by alias,
  or by host, port and user — an explicit `user@`/`:port` on a hop matches that server,
  the route is at most 3 deep, and no hop would need two different parents. Anything
  else (`ProxyCommand`, an `ssh://` hop, a hop that is no server) is left direct and
  warned, kind `proxy_not_mapped`:
  `host "X": <Proxy> not mapped to via: (<reason>) — dialed directly; add via: by hand`.
  `import` never sets `jump_only:`: add it by hand to a bastion SSHepherd must not
  manage (see [Bastions](manifest.md#bastions-via)). Under `--merge` the manifest wins: only new
  servers get `via:`, a hop whose alias names a manifest server that the ssh config
  describes as another machine (host, port or user differ) is not mapped, and a key
  used on a `jump_only` server adds no access there (a note says so).
- **One entry and one route per address.** Two hosts at one address reached by
  different routes may be different machines: the later one is skipped with a warning
  and its access is not moved.

For example, `bastion` direct, `inner` with `ProxyJump bastion`, and `web` with
`ProxyJump bastion,inner` give, with `import --servers-only` (`SSHCONFIG` is the
ssh-config path, as typed):

```yaml
# generated by sshepherd import from SSHCONFIG — review before use
users: []
servers:
  - name: bastion
    host: bastion.example.com
    user: jump
  - name: inner
    host: 10.0.0.9
    user: ops
    via: bastion
  - name: web
    host: 10.0.1.5
    user: deploy
    via: inner
access: []
```

**Output files** (`-o`, shared with `adopt`): written mode `0600`, fsynced, and
published without ever clobbering an existing file unless `--force` is given.
When `-o` names the manifest the run read (`adopt --config`, `adopt --merge`,
`import --merge FILE`; symlinks followed, however the path is spelled: relative or
absolute, or a case variant on a case-insensitive filesystem), it is an in-place update. Without
`--force` it is refused with
`PATH is the manifest this run read; pass --force to update it in place`. With
`--force` it is saved exactly as `revoke` saves: under the manifest lock, keeping
the file's mode and owner, and refused with
`manifest PATH changed since it was read; re-run` (exit 3) if anything changed the
file meanwhile, so a concurrent revoke is never undone. Identical output writes
nothing. A second hard link to the manifest, under another name, is refused
(`PATH is a hard link to the manifest M; pass the manifest's own path`). A
different existing file overwritten with `--force` is still a new file (mode
`0600`). A fresh `import -o FILE --force` without `--merge` over a manifest holding
revocation memory warns
`FILE holds revocation memory (serial N, M revoked: entries) that this fresh import drops: a revoked key could be re-granted; keep it with --merge FILE`
and proceeds. It also warns, one line per kind of setting, when FILE holds
manifest-only settings an ssh config cannot reproduce: `operator: true` and
`protected: true` users the fresh output does not mark (users are matched by key, and a
user stays marked only when every one of its keys is marked in the fresh output, so
`--operator-key` re-marks an operator once it names each of the operator's keys), `groups:`, server `authorized_keys_file:`
overrides, server `tags:`, `via:` routes the fresh output does not reproduce,
`jump_only: true` servers and `preserve:` rules. Each line names what is lost and ends
with `--merge FILE`. For example (real output,
`import ssh_config --servers-only -o sshepherd.yaml --force`):

```console
warn: sshepherd.yaml holds authorized_keys_file: overrides on servers (gitea) that this fresh import drops: where they stay, apply and audit would use ~/.ssh/authorized_keys; keep them with --merge sshepherd.yaml
warn: sshepherd.yaml holds preserve: rules on servers (gitea) that this fresh import drops: where they stay, apply would remove the lines they keep; keep them with --merge sshepherd.yaml
```

A server the fresh output does not list at all is named `NAME [not in this import]`:
its setting is lost along with the server, and apply does not touch it. The warning
does not cover hand-written `access:` entries or `except:` carve-outs. The run still
exits 0. These lines, and the revocation-memory line, are printed only after FILE has
been replaced, so a run whose write is refused (no `--force`, or a symlinked `-o`)
prints none of them.
`--force` refuses a symlinked output path
(`<path> is a symlink; refusing to replace it — pass the link's target path instead`).
On filesystems without hard links (exFAT, some SMB/FUSE mounts) the no-`--force`
write falls back to an exclusive create: it still refuses an existing file, but is
not atomic for readers.
