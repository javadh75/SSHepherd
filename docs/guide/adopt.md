# `sshepherd adopt`

[SSHepherd](../../README.md) / [Command reference](commands.md)

Connect to every server in the manifest (same SSH path as `audit`), read the actual
`authorized_keys`, and emit a complete new manifest in which every installed key is
accounted for: keys of known users found beyond their grants **extend** that user's
access; unknown keys become **new users** with access to exactly the servers where
they were found. The input file is never modified unless `-o` names it (with
`--force`; see Output files).

Unknown keys are granted the servers where they were found, by name — never `["*"]`,
which would also grant servers added later. A key the manifest's `revoked:` list
remembers is skipped with a warning
(`key SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE on web-2 is REVOKED (2026-11-08, alice) — not adopted; run 'sshepherd apply --server web-2' to remove it`),
and so is a known key on a server whose access was revoked; adopt's exit code is
unchanged. Adopt keeps `serial:` and `revoked:` in both modes (regenerate and
`--merge`), and refuses (exit 3) to write a manifest that would keep a revoked-key or
revoked-access conflict (see [Validation rules](manifest.md#validation-rules)). A restriction conflict
already in the manifest does not stop the save, and adopt cannot add one: it adds no server,
and the access it extends reaches only servers where the user had no grant (see
[Per-grant restrictions](manifest.md#per-grant-restrictions)). Adopt never writes grant `options:` itself;
a regenerate or `--merge` carries the existing ones.

A weak on-server key (DSA, RSA under 2048 bits) is skipped with a warning in both modes and never granted to more servers; audit keeps showing it as `UNAUTHORIZED`.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--config` | `sshepherd.yaml` | Path to the manifest |
| `--known-hosts` | `~/.ssh/known_hosts` | `known_hosts` path (strict checking) |
| `--parallel` | `32` | Max concurrent server reads |
| `--offer-all-keys` | off | Offer every loaded key to every server (default: only the keys the manifest grants there). |
| `-o, --output` | stdout | Write the manifest to this file |
| `--force` | off | Allow `--output` to overwrite an existing file |
| `--partial` | off | Proceed even if some servers cannot be read |
| `--merge` | off | Merge into `--config`: preserve its text and append what is new |
| `--json` | off | Machine-readable report on stdout (schema 1); the manifest goes to `-o`, or into the report's `manifest` field |
| `--identity PATH` | none | Private key file to authenticate with, in addition to `ssh-agent` (repeatable); `~/` expands from `$HOME` |
| `--identity-passphrase-file FILE` | none | Default passphrase file for any encrypted `--identity` key |
| `--identity-passphrase PATH=FILE` | none | Passphrase file for one `--identity` key (repeatable); split at the **first** `=` — a key path containing `=` is unsupported |

`--json` replaces the manifest on stdout with one report (schema 1), and changes nothing else: logs stay on stderr and the manifest bytes match a plain run exactly. With `-o` the manifest goes to the file and the report has `output` (`written` is `false` when an in-place update changed nothing). Without `-o` the report has `manifest`, so `sshepherd adopt --json | jq -j .manifest` prints what a plain run prints. A manifest that is not UTF-8 (a `--merge` with nothing to adopt returns a UTF-16 file's bytes unchanged) cannot go into a JSON string, so without `-o` the run exits `3` and writes no report; with `-o` the file gets the bytes unchanged. A report with `"emitted": false` has neither.

Exit `0` and `1` always write a report. `emitted` is `true` under `--partial` and `false` when unreadable servers stopped the run. Exit `3` writes none, only a message on stderr, with one exception: `--partial` with no server read writes a report with `"emitted": false`. `unreadable` lists servers that could not be read, each with `error_kind`; `line_issues` lists lines adopt could not use on a server it did read, and `summary.partly_read` counts those servers. `warnings` has the kinds `revoked_key_skipped`, `revoked_access_skipped`, `except_skipped`, `key_differs`, `comment_dropped` and `weak_key_skipped`; ignore kinds you do not know.

```json
{
  "schema": 1,
  "command": "adopt",
  "mode": "merge",
  "emitted": true,
  "output": {
    "path": "fleet.yaml",
    "written": true
  },
  "summary": {
    "servers": 12,
    "read": 11,
    "partly_read": 1,
    "new_users": 1,
    "extensions": 1,
    "warnings": 1,
    "exit_code": 1
  },
  "new_users": [
    {
      "name": "u-laptop",
      "fingerprint": "SHA256:fpLaptop",
      "type": "ssh-ed25519",
      "found_on": [
        "web-1"
      ]
    }
  ],
  "extensions": [
    {
      "user": "bob",
      "servers": [
        "db-1"
      ]
    }
  ],
  "unreadable": [
    {
      "server": "db-3",
      "error_kind": "dial",
      "detail": "dial 10.0.0.3:22: connection refused",
      "hint": "check the host, port, and firewall"
    }
  ],
  "line_issues": [
    {
      "server": "web-9",
      "detail": "line 3: invalid key"
    }
  ],
  "warnings": [
    {
      "kind": "revoked_key_skipped",
      "server": "web-2",
      "fingerprint": "SHA256:fpOld",
      "user": "alice",
      "date": "2026-11-08",
      "message": "key SHA256:fpOld on web-2 is REVOKED (2026-11-08, alice) — not adopted; run 'sshepherd apply --server web-2' to remove it"
    }
  ]
}
```

Any unreadable server aborts the run unless `--partial` is set — adopting a
half-read fleet would silently drop real access. Each unreadable server gets its
own `server <name>: …` line; a connection failure's remediation follows as a
`hint:` line, printed once however many servers share it (`warn:` under
`--partial`, `error:` in strict mode, so it survives `-q`).

Once the fleet has been read, adopt logs `read X of N servers`. When some servers
went unread under `--partial`, it logs this as a warning
(`read 1 of 2 servers — access on the others is NOT in the output`), writes the
partial manifest with a
`# WARNING: server NAME unreadable — its access is NOT represented` line for each
gap, and exits 1 so scripts notice the result is incomplete. A server whose only
problems are lines adopt cannot use (lines sshd ignores, or unparseable lines) counts
as read and is not called unreadable. Its other keys are adopted, and adopt exits 0.
The read count is logged as a warning
(`read 1 of 1 server — 1 server partly read: keys on lines adopt could not use are NOT in the output`),
and the manifest marks the server with
`# WARNING: server NAME partly read — keys on lines adopt could not use are NOT represented`.
When
`--partial` could read no server at all, adopt refuses before rendering, writes
no manifest to stdout or `-o` (under `--json`, stdout gets a report with
`"emitted": false`), and exits 3 with
`read 0 of N servers — nothing could be adopted; fix the errors above`.

`jump_only` servers are not read: they are not part of `read X of N` and are never
unreadable; the generated manifest keeps them.

An on-server key whose comment has tabs or control/format characters is adopted
**without** its comment (options + type + key are kept), with the warning
`key <fp> on <server>: comment contains control or format characters — adopted without its comment`.
Comment-less keys are named `adopted-key-<n>` from the first free `n`, so
`adopt --merge` re-runs continue the numbering (`adopted-key-2`, not
`adopted-key-1-2`). A line whose type token does not match its key material counts
as unparseable.

A found key line that sshd would ignore (an unknown option such as `no-ptty`, an
unquoted value such as `from=1.2.3.4`, a flag that has a value, a malformed
`expiry-time` such as `expiry-time="2027"`, or a repeated
`command=`/`from=`/`principals=` clause) is not access. sshd skips such a line and
keeps reading, so if a later line of the same key is valid, the key still logs in,
and adopt takes it from that line (in either line order). Only when sshd ignores
every line of a key does adopt report it like an unparseable line and not adopt it
(`sshd ignores this line: …`, or `sshd ignores each of its 2 lines; the first: …`).
Strict mode aborts with exit 1, and `--partial` skips the key and keeps the server's
other keys:

```console
error: server web-1: key SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE: sshd ignores this line: option "no-ptty" is not a recognized authorized_keys option
error: 1 server could not be fully read — nothing written; fix the errors above or re-run with --partial
```

An unknown key whose line logs in but has control or format characters inside an
option value (sshd accepts these; the manifest does not store them) is reported the
same way, as
`key <fp>: this line logs in, but the manifest cannot hold it: option "…" contains control or format characters — not adopted`.
A known user's key on such a line still extends that user's access, because the
manifest keeps the user's own line.
