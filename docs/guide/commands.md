# Commands

[SSHepherd](../../README.md) / Command reference

Reports go to **stdout**; logs, warnings, and the confirmation prompt go to **stderr** —
so `sshepherd apply > plan.txt` captures exactly the report.

| Command | Use it to |
| --- | --- |
| [import](import.md) | Create a manifest from an OpenSSH client configuration. |
| [adopt](adopt.md) | Bring installed public keys into a manifest for review. |
| [validate](validate.md) | Check a manifest locally for schema and policy errors. |
| [audit](audit.md) | Compare declared access with installed keys. |
| [apply](apply.md) | Preview or apply the changes needed to converge. |
| [revoke](revoke.md) | Remove access or revoke a key across affected servers. |
| [rotate](rotate.md) | Replace a key or stage and verify an overlap. |

### Global flags

These work on every command.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-v, --verbose` | off | Debug logging (per-SSH-stage detail); cannot be combined with `--quiet` |
| `-q, --quiet` | off | Log errors only |
| `--color` | `auto` | Colorize output: `auto`, `always`, or `never` |

### Top-level flags

These work only on `sshepherd` itself, before any command name (`sshepherd --version`,
not `sshepherd audit --version`).

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--version` | off | Print the version and exit |
