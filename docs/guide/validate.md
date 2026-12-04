# `sshepherd validate`

[SSHepherd](../../README.md) / [Command reference](commands.md)

Check the manifest offline. It never opens a socket and never reads a key. It parses and validates the manifest, reports policy conflicts, says whether `revoke`, `rotate` and `--merge` can edit it, and, when a known_hosts file loads, warns about each server with no recorded host key.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--config` | `sshepherd.yaml` | Path to the manifest (`/dev/stdin` and a pipe work) |
| `--known-hosts` | `~/.ssh/known_hosts` | `known_hosts` path. With the default path a missing file is a warning (it fails `--strict`). A file given explicitly that is missing or bad, or a default file that exists but cannot be loaded, exits `3` |
| `--strict` | off | Exit `1` when the manifest is valid but has warnings |
| `--json` | off | Machine-readable result on stdout (schema 1) |

A valid manifest prints one line on stdout, e.g. `manifest OK: 1 user, 1 server, 1 grant (0 warnings)`. A policy conflict prints `manifest has 1 policy conflict: MESSAGE` on stderr and exits `3`. A weak key granted on a server is a policy conflict; an ungranted one is a warning. A [restriction conflict](manifest.md#per-grant-restrictions) between two grants is a policy conflict too: exit `3`, `valid: false`, listed in `policy_conflicts` with kind `restriction_conflict`, `user` and `servers` (no `fingerprint`).

`--json` writes one document. It is written on exit `3` too, when the manifest is invalid or has a policy conflict, with `valid: false`, and when the default known_hosts exists but cannot be loaded (`valid: true`, the reason in `errors`). An unreadable manifest, a bad flag or a bad `--known-hosts` file given explicitly writes no document. `import` and `adopt` are the opposite: they write a document on almost no exit `3`, only `adopt --partial` with no server read does. A run that fails only under `--strict` has `valid: true` and exit `1`. `manifest_warnings` adds the kinds `manifest_not_editable`, `known_hosts_missing` and `host_key_not_recorded`; ignore kinds you do not know. `host_keys_checked` is `false` when no known_hosts file loaded.

```json
{
  "schema": 1,
  "valid": true,
  "summary": {
    "users": 1,
    "servers": 1,
    "grants": 1,
    "warnings": 1,
    "exit_code": 0
  },
  "host_keys_checked": true,
  "errors": [],
  "manifest_warnings": [
    {
      "kind": "host_key_not_recorded",
      "server": "web-1",
      "message": "server \"web-1\": no host key recorded for 10.0.1.5:22 in ~/.ssh/known_hosts"
    }
  ]
}
```

An invalid manifest:

```json
{
  "schema": 1,
  "valid": false,
  "summary": {
    "users": 0,
    "servers": 0,
    "grants": 0,
    "warnings": 0,
    "exit_code": 3
  },
  "host_keys_checked": false,
  "errors": [
    "access for \"alice\": unknown server \"web-9\""
  ]
}
```
