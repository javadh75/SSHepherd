# The manifest

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

One YAML file — by default `sshepherd.yaml` — with three sections, plus the optional
`serial:`, `groups:` and `revoked:` (see [Groups](#groups) and [Revoked keys](#revoked-keys)). Unknown fields
are **rejected**, so a typo like `commment:` fails loudly instead of being silently
ignored. The file must be a **single YAML document**: a `---` separator (even a
trailing empty one) or concatenated files fail with
`manifest contains multiple YAML documents`.

```yaml
serial: 7                               # optional; absent = 0. Integer 0..9007199254740991
users:
  - name: alice
    description: platform team          # documentation only, never sent to a server
    comment: alice@corp                 # written as the key comment by apply
    keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... alice@laptop

  - name: ops-root
    operator: true                      # fleet-wide, protected key (see below)
    keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...

  - name: ci
    protected: true                     # protected where granted, no implicit grant (see below)
    keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...

groups:                                 # optional, see Groups
  - name: web-team
    description: docs only
    members: [alice]

servers:
  - name: web-1
    description: frontend
    host: 10.0.0.1
    port: 22                            # optional, defaults to 22
    user: deploy
    authorized_keys_file: /etc/ssh/keys/deploy   # optional override, see below
    require_hybrid_kex: true             # optional: require hybrid exchange on every hop to web-1
    manage_hybrid_keys: true             # optional: manage OpenSSH hybrid login keys on web-1
    tags: [prod, web]                   # optional, see Tags and selectors

  - name: ci
    host: ci.internal
    port: 2222
    user: git

access:
  - user: alice
    servers: [web-1, ci]

  - user: bob
    servers: ["*"]                      # every server, including ones added later
    except: [ci]                        # … minus these

  - group: web-team                     # exactly one of user: / group:
    servers: ["@web"]

revoked:                                # optional; revoke/rotate append; deleting an entry = deliberate un-revoke
  - fingerprint: SHA256:abc…            # key entry: this key may never be listed again
    user: carol                         # optional label: the former owner; need not exist
    date: 2026-11-08                    # YYYY-MM-DD, required
    reason: offboarded                  # optional free text
  - user: bob                           # access entry: no fingerprint
    servers: [db-1]                     # bob is never re-granted db-1
    date: 2026-11-08
```

### Operator users

`operator: true` makes a user **protected** (below) and grants **every** server implicitly, with no
`access:` entry needed.

- `import --operator-key <key-file>` marks a key's owner as an operator at import time.
- An operator's own `servers: ["*"]` entry replaces the implicit grant, so its `except:` takes
  effect: `servers: ["*"], except: [legacy-1]` keeps the operator's key off `legacy-1`. A group's
  `*` entry does not count. **Before this, an operator's own `except:` was ignored, so a manifest
  that already has one narrows when you upgrade.**
- An operator with an `@tag` or literal entry stays fleet-wide, and the entry warns, kind
  `operator_grant_redundant`: `operator "x": this access entry adds nothing; operator: true still grants every server`.
  To limit an operator's scope, drop `operator: true` and use `protected: true`.

A weak operator key freezes every grant on every server it renders on: apply refuses each one until
`rotate` replaces it. Removals still land.

### Protected users

`protected: true` protects a user's keys **only where its `access:` entries grant them**. It grants
nothing by itself, and a protected user with no keys is valid: it has nothing to protect.

- `audit` renders a missing protected key as **CRITICAL** (exit code 2) on a server it is granted,
  because that is the drift class that threatens your ability to reach the fleet. A protected key
  that is not granted on a server is not missing there.
- `apply` writes protected keys **first** in every rendered file, in `users:` order, then the other
  granted keys in `access:` order.
- `revoke` and `rotate` refuse a protected target until you pass `--operator`, whether or not it holds
  a grant. `revoke --from-server` may trim a protected non-operator with `--operator`; an operator
  stays refused.

The flag lives in the manifest, so only `revoke` and `rotate` can check it. A hand edit that deletes
the user is an ordinary key removal to `apply`, and only the lockout guard stands in its way.

### Wildcard access

`servers: ["*"]` grants every server currently in the manifest *and* every server
added later, minus anything listed in `except:`. Use it for people (or automation)
whose access should not need updating each time the fleet grows.

A non-operator `servers: ["*"]` entry that reaches a server whose `user` is `root` warns
once per entry, kind `wildcard_root`:
`access for "alice": servers ["*"] includes the root account on web-1 and 3 more; list the servers or use an @tag that excludes root accounts`
(with one root account, `on web-1;`). An `@tag` reaching root does not warn. A warning never
changes an exit code, except that `validate --strict` exits `1`.

A group entry with `servers: ["*"]` warns the same way, naming the group, whoever its members are:
`access for group "web-team": servers ["*"] includes the root account on web-1 and 3 more; list the servers or use an @tag that excludes root accounts`.

### Tags and selectors

```yaml
servers:
  - name: web-1
    host: 10.0.1.5
    user: deploy
    tags: [prod, web]
access:
  - user: carol
    servers: ["@prod", db-1]   # selectors and names mix (union)
    except: [web-3]            # valid with "*" or any "@tag"
```

A tag matches `^[a-z0-9][a-z0-9._-]{0,62}$`, and a tag may not repeat on a server. In an
`access:` entry, `@tag` reaches every server carrying the tag, in manifest order, and
mixes with server names as a union. `except:` removes names from what the selectors reach; it
needs `*` or at least one `@tag`, and each name must be a known server. A name may not be in
both `servers:` and `except:`. An `@tag` matching no server is an error, like an unknown
server name: `access for "carol": unknown tag "@prd"`. Fix the typo, or tag a server. A tag
covers only servers in the manifest now: only `*` covers servers added later, and a new
server joins a tag's grants when you tag it.

### Groups

```yaml
groups:
  - name: web-team
    description: docs only
    members: [alice, bob]
access:
  - group: web-team      # exactly one of user: / group:
    servers: ["@web"]
```

A group names a set of users. An `access:` entry with `group:` grants every member, exactly as one entry per member would; `servers:` and `except:` work as they do for a user entry. A group name follows the tag rules, `^[a-z0-9][a-z0-9._-]{0,62}$`. Every member must be a user in the manifest, listed once. A group with no members is valid and warns, kind `empty_group`: `group "web-team" has no members; its grants add nothing`, so revoking the last member never breaks the manifest. A warning never changes an exit code, except that `validate --strict` exits `1`. `adopt` and `import` never create a group. `adopt` keeps them; `adopt --merge` and `import --merge` leave them as they are; a fresh `import -o FILE --force` replaces the file without them and warns.

### Per-grant restrictions

```yaml
users:
  - name: deploy
    keys: ["ssh-ed25519 AAAA… deploy"]
access:
  - user: deploy
    servers: ["@prod"]
    options: ['from="10.0.0.0/8"', no-pty]
  - user: deploy
    servers: [staging-1]      # no options: the key line alone
```

An `access:` entry may carry `options:`. They are added to the key line on the servers that entry
grants: the key line's own options come first, then the grant's. A grant can only **narrow**
access, so to vary a restriction per server, leave it off the key line and put it on the grants.
An empty list means no options.

- Allowed: `command=`, `expiry-time=`, `from=`, `no-agent-forwarding`, `no-port-forwarding`,
  `no-pty`, `no-user-rc`, `no-x11-forwarding`, `permitlisten=`, `permitopen=`, `restrict`,
  `touch-required`, `verify-required`. `cert-authority` and `principals=` are refused: a grant cannot turn a key
  into a certificate authority. An option name already on a key line the entry reaches is
  refused too (see [Validation rules](#validation-rules)). Each list item is exactly one
  option; a value with a stray quote is refused.
- A group entry's options reach every member, exactly as one `user:` entry per member would.
- A fleet-wide operator's implicit grant adds none. To restrict an operator's key per grant,
  give it its own `servers: ["*"]` entry with `options:`, which replaces the implicit grant.
- Lines a `preserve:` rule keeps are never restricted.
- A grant whose `expiry-time=` has passed warns, kind `key_expired`:
  `access[1]: expiry-time="20200101" has passed; sshd no longer accepts the keys this entry grants`.

Two grants that give one key different options on one server (order, repeats and the case of
option names do not count) are a **policy conflict**, kind `restriction_conflict`, not a load
error: the manifest loads and every command reports it. There is one conflict per user and pair
of grants, naming every server where that pair is the first disagreement:

`user "alice": server "web-1" is granted by access[0] with [from="10.0.0.0/8" no-pty] and by access[1] with no options; a key gets one set of restrictions on a server: make them match, or move one grant to a separate user`

With several servers it reads `user "alice": servers "web-1" and 1 more are granted by …`, and
an operator's implicit grant reads `by its operator grant with no options`. A grant a
tombstone blocks, and a user with no keys, never clash.

`audit` prints the conflict in the manifest block as critical (see
[`sshepherd audit`](audit.md#sshepherd-audit)):

```console
‼ manifest: user "alice": server "web-1" is granted by access[0] with [no-pty] and by access[1] with no options; a key gets one set of restrictions on a server: make them match, or move one grant to a separate user (CRITICAL: policy conflict)
```

### Per-server `authorized_keys_file`

For servers whose sshd reads keys from somewhere other than the default
`~/.ssh/authorized_keys`. The value is the **resolved path** of the file to manage —
sshd's `%u`/`%h`/`%%` tokens are *not* expanded, so `%` is rejected (write
`/etc/ssh/authorized_keys/deploy`, not `/etc/ssh/authorized_keys/%u`). It must be
absolute (`/...`) or home-relative with an explicit `~/` prefix, must name a file
(a trailing `/` is rejected), and may not contain control, format or line-separator
characters. It is POSIX-single-quote escaped before it reaches a remote shell.

When the effective path is the default — or any spelling that resolves on the server
to the login user's `~/.ssh/authorized_keys`, such as `/home/alice/.ssh/authorized_keys`
or a symlink to that existing file — `audit` also checks whether
`~/.ssh/authorized_keys2` — OpenSSH's compiled-in second `AuthorizedKeysFile` —
exists and is non-empty, and reports it as drift. SSHepherd never reads its keys;
`apply` moves it aside to `~/.ssh/authorized_keys2.sshepherd.disabled` whenever it
writes that server (see [Safety model](safety.md#safety-model)), so a revoked key cannot keep
logging in from it. Audit reads only the managed file (and, on the default path or an
equivalent spelling, checks `authorized_keys2`). It does not see sshd's other key sources — a custom
`AuthorizedKeysFile` list in `sshd_config`, `AuthorizedKeysCommand`,
`TrustedUserCAKeys`, `AuthorizedPrincipalsFile`/`AuthorizedPrincipalsCommand` — or
other accounts on the same host. Point `authorized_keys_file` at the file sshd
actually reads.

Audit's permission check walks an override path outside `$HOME` up to `/`. A symlinked managed file is drift (exit 1), and a root-owned override audits clean although `apply` refuses to write it.

### Bastions (`via:`)

A server reachable only through a bastion names it with `via:`; the bastion is another
entry in `servers:`.

```yaml
servers:
  - name: bastion-eu
    host: bastion.example.com
    user: jump
    jump_only: true      # optional: tunnel through it, never manage it
  - name: web-1
    host: 10.0.1.5
    user: deploy
    via: bastion-eu
```

`via:` must name another server, never the server itself, with no loop; a chain is at
most 3 bastions deep. Each hop is its own SSH connection with strict `known_hosts`, and
the bastion resolves and connects to the server's `host` and `port`, so `10.0.1.5` is
the address as the bastion sees it. `import` turns an ssh config's `ProxyJump` into
`via:` where it can (see [`sshepherd import`](import.md#sshepherd-import-ssh-config-path)).

**A bastion without `jump_only` is a normal managed server:** apply rewrites its whole
file like any other server's, a `servers: ["*"]` entry or an operator's implicit grant
puts those users on it, a bastion no grant reaches is refused (exit 1) while its file
holds keys, and its account becomes part of every dependent's reach.

**`jump_only: true`** makes it a tunnel and nothing else: `*`, `@tag` and the operator's
implicit grant skip it, `access:` cannot name it, `audit`/`apply` list it as `jump only`
without reading or writing it, `adopt` and `--sweep` do not read it, and its host key is
still checked strictly whenever a run tunnels through it. Nothing reads its
`authorized_keys`, so a leaver's key there survives `revoke`; the flag on a real server
hides it from audit. `jump_only_unused` warns when no server names it.

**Key offering:** a managed bastion is offered the keys granted on it (falling back to
every loaded key with a warning); a `jump_only` bastion every loaded key, with no
warning.

**One address, one entry, one route.** `known_hosts` is keyed by address, so two
entries for one target, or two entries at one `host:port` behind different hops, are
refused. **Known limitation:** two different machines that share a private address
behind different bastions (say `10.0.0.5` in two networks) cannot both be in one
manifest by address. Give each a hostname its own bastion resolves; a future
`host_key_alias:` field (OpenSSH's `HostKeyAlias`) would lift this.

**Concurrency:** at most 8 connections through one bastion at a time (a fixed cap,
below sshd's default `MaxStartups`); a write holds two (its session and its login
check). A three-hop chain can use most of the 30-second per-server timeout.

**Failures.** A server behind an unreachable bastion is `unreachable` with
`via BASTION: …` and JSON `via_failed`. A bastion that refuses the forward
(`AllowTcpForwarding no`, or a `no-port-forwarding`/`restrict`/`permitopen=` line) gives
the hint `the bastion refused the forward; allow TCP forwarding for this account`. A
bastion that opens the channel but cannot reach the server is the server's own failure
(no `via_failed`), with the hint
`the bastion could not reach this server; check that it is up and reachable from the bastion`.

### Co-managed accounts (`preserve:`)

Some accounts hold keys another tool writes: Gitea or GitLab add a forced-command line
per user key, a cloud guest agent adds its own. `preserve:` on a server keeps those
lines through `apply` instead of deleting them:

```yaml
servers:
  - name: gitea
    host: git.example.com
    user: git
    preserve:
      - command: '/usr/local/bin/gitea --config=/etc/gitea/app.ini serv key-[0-9]+'
      - comment: 'google-ssh .*'
```

**What a kept line is.** A key line is kept when its `command="…"` value (for a
`command:` rule) or its comment (for a `comment:` rule) fully matches a rule, and only
when **every** line holding that key matches: a matching line next to a plain copy of
the same key is never kept (the plain copy is duplicate drift as before). A key the
manifest owns, a revoked key and a `cert-authority` line are never kept. Give the tool's
account a separate key: a key the manifest owns is collapsed to its managed line, and
the tool's line for it is removed.

**What apply writes.** The managed header, the desired keys, then
`# Preserved by SSHepherd (externally managed):` and each kept line in file order, with
the comment lines directly above it, verbatim:

```
# Managed by SSHepherd (serial 7). Manual edits will be overwritten by 'sshepherd apply'.
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c alice
# Preserved by SSHepherd (externally managed):
# gitea public key
command="/usr/local/bin/gitea serv key-7",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs git@laptop
```

A server the manifest grants nothing is still never written: if it holds only kept
lines it is converged, and any other key on it is refused as before. `preserve:` never
applies to `authorized_keys2`, and a `jump_only` server cannot have it. Kept keys are
never held keys: they do not satisfy the lockout guard, the bastion forwarding guard or
the post-write login check, even when this run holds them, because the tool may delete
them at any time.

**Comment rules are weaker.** Anyone who can write a key comment can keep a key that
matches a `comment:` rule. Prefer `command:` rules, which match what the line runs.

#### A Gitea account

Gitea writes one `command="<gitea binary> … serv key-N"` line per
user key into its account's `authorized_keys`. Copy the command from one of those lines
into a rule, replacing the key number with `[0-9]+`; for the file shown above, whose
lines run `/usr/local/bin/gitea serv key-7`. This example grants a team key to the Git account. Replace the sample key with your verified team key and keep existing access entries:

```yaml
users:
  - name: alice
    keys:
      - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIqI4910CfGV/VLbLTy6XXLKZwm/HZQSG/N0iAG0D29c alice"
servers:
  - name: gitea
    host: git.example.com
    user: git
    preserve:
      - command: '/usr/local/bin/gitea serv key-[0-9]+'
access:
  - user: alice
    servers: [gitea]
```

A Gitea started with `--config` writes that flag into the command too, and the rule must
match it: `'/usr/local/bin/gitea --config=/etc/gitea/app.ini serv key-[0-9]+'`. Then:

```sh
sshepherd audit --server gitea
sshepherd apply --server gitea --dry-run
```

Check that audit labels the forced-command key `externally managed (preserve: command)` and the plan keeps it. If the plan lists that key for removal, correct the rule and preview again. After confirming the planned changes with `sshepherd apply --server gitea`, the file reads as the sample under **What apply writes** above: the managed keys,
the marker, and Gitea's lines with their `# gitea public key` comments. To stop keeping
the lines, delete the rule: the next plan lists them as `remove (unauthorized)`.

### Validation rules

The loader fails the whole manifest (exit 3) on any of these:

- **Key lines** must parse as `authorized_keys` entries, and the declared type token
  must match the key material (`ssh-rsa <ed25519 blob>` is rejected — sshd ignores
  such a line too).
- **Key options** must be real OpenSSH options: `agent-forwarding`, `cert-authority`,
  `command`, `environment`, `expiry-time`, `from`, `no-agent-forwarding`,
  `no-port-forwarding`, `no-pty`, `no-touch-required`, `no-user-rc`,
  `no-verify-required`, `no-X11-forwarding`, `permitlisten`, `permitopen`,
  `port-forwarding`, `principals`, `pty`, `restrict`, `touch-required`, `tunnel`,
  `user-rc`, `verify-required`, `X11-forwarding`. Names
  are case-insensitive. Valued options need `name="..."` (double-quoted, as sshd
  requires); flag options must not carry a value. Errors read e.g.
  `user "alice" key 1: option "no-ptty" is not a recognized authorized_keys option`.
  `expiry-time` must be `YYYYMMDD[HHMM[SS]]` (optional `Z` for UTC): sshd skips a
  line it cannot read. A bad value fails with e.g.
  `user "alice" key 1: option "expiry-time=\"2027\"" has an invalid value (want YYYYMMDD[HHMM[SS]][Z])`.
  `permitopen` must be `host:port` or `host:*` (a bracketed IPv6 host is fine, port
  1-65535 as a number), `permitlisten` `[host:]port` or `*`, `environment` `NAME=value`
  with a NAME of letters, digits and `_`, and `tunnel` a number up to 2147483645 or
  `any`. sshd skips a line with any other value, so the loader refuses it, e.g.
  `user "alice" key 1: option "permitopen=\"db.internal\"" has an invalid value (want host:port or host:*, port 1-65535)`.
  A port written as a service name (`db:ssh`) is refused too: whether sshd can read it
  depends on the server's /etc/services. `audit` and `adopt` take an on-server line whose
  port is one of the names every services database carries (`ssh`, `http`, `https`,
  `postgresql`, …) as a line sshd honors, and any other name as one it skips.
  `command`, `from` and `principals` may appear once per line. sshd rejects a line
  that repeats one, so the loader does too:
  `user "alice" key 1: option "command=\"echo B\"" repeats command=, which sshd allows once per line`.
  `permitopen`, `permitlisten` and `environment` may repeat, up to sshd's per-line limits:
  1025 distinct `environment` names, and 4097 clauses each of `permitopen` and
  `permitlisten`. sshd skips a line past one, so the loader refuses it, e.g.
  `user "alice" key 1: option "environment=\"V1025=1\"" goes past sshd's limit of 1025 environment= names per line`.
- **Server `name`, `host` and `user`** may not contain whitespace or control, format
  or line-separator characters (U+2028/U+2029 included).
- **`preserve:`** (on a server, see [Co-managed accounts](#co-managed-accounts-preserve)) is a list of
  rules, each with exactly one of `command:` or `comment:`: a Go RE2 pattern of at most
  512 bytes that must match the whole value (the `^…$` anchors are added for you). A
  pattern needs a literal prefix of at least 4 bytes (`.*`, `.+` and `/.*` are refused;
  a top-level alternation or `(?i)` usually has none: write two rules), and must not
  match `user@host`, `alice@laptop.local`, `root@ip-10-0-0-1.ec2.internal`,
  `ed25519-key-20260101`, 64 `a`s, `/bin/sh` or `/usr/bin/rrsync /srv` (an empty value
  and `x` are refused by the prefix rule already). A `jump_only` server cannot have one:
  `server "edge": jump_only has no managed file; remove preserve`. A bad rule is a
  manifest load error: exit `3` on every command.
- **Server names starting with `@`** are reserved for tag selectors, like `*` for wildcard
  grants: `servers[N]: name "@x" is reserved for tag selectors`.
- **Tags** must match `^[a-z0-9][a-z0-9._-]{0,62}$`, and a tag may not repeat on a server:
  `server "web-1": tag "Prod" is not valid: want lowercase letters, digits, '.', '_' or '-', starting with a letter or digit, at most 63 characters`,
  `server "web-1": tag "prod" is repeated`.
- **Selectors in `access:`**: `access for "carol": unknown tag "@prd"`;
  `access for "x": "*" must be the only servers entry`; `access for "x": except requires servers ["*"] or an @tag`;
  `access for "x": except takes server names, not the selector "@web"`;
  `access for "x": "web-3" is in both servers and except`;
  `access for "x": selectors grant no servers after except`.
- **Groups**: `group "Web": name is not valid: want lowercase letters, digits, '.', '_' or '-', starting with a letter or digit, at most 63 characters`;
  `duplicate group "web-team"`; `group "web-team": unknown member "zed"`; `group "web-team": member "alice" is repeated`.
- **An `access:` entry** has exactly one of `user:` and `group:`: `access[2]: set exactly one of user or group`.
  An unknown group is an error, like an unknown user: `access: unknown group "x"`. Messages about a group entry
  name the group: `access for group "web-team": unknown server "web-9"`.
- **One entry per remote file.** Two servers that resolve to the same host
  (case-insensitive), port, user and effective `authorized_keys` path are an error:
  `servers "A" and "B" both target user@host:port path; merge them into one entry`.
  An explicit `~/.ssh/authorized_keys` counts as the same target as unset. Different
  spellings of one machine (an IP vs. a hostname) cannot be detected. Manifests from
  older `import` runs that emitted one server per alias of a `Host a a.example.com`
  line now fail this check; merge those entries.
- **One route per address** (see [Bastions](#bastions-via)). One target reached
  through different hops:
  `servers "a" and "b" both target deploy@10.0.0.5:22 ~/.ssh/authorized_keys through different hops; a manifest holds one entry per address, so remove one`.
  Two entries at one `host:port` (any user) behind different hops:
  `servers "a" and "b" reach 10.0.0.5:22 through different hops; every entry at one address must use the same route; if these are different machines, give each a hostname its own hop can resolve`.
- **`via:`** must name a known server: `server "web-1": unknown via "nope"`;
  `server "web-1": via names the server itself`; `server "a": via chain loops (a → b → a)`;
  `server "a": via chain is 4 hops deep (e → d → c → b); at most 3`.
- **`jump_only:`** servers cannot be named by `access:` (in `servers:` or `except:`):
  `access for "alice": server "edge" is jump_only; access cannot name it`; a tag only
  they carry is refused: `access for "alice": "@edge" matches only jump_only servers`;
  and they have no managed file:
  `server "edge": jump_only has no managed file; remove authorized_keys_file`.
  A `jump_only` server no `via:` names is a warning, kind `jump_only_unused`:
  `server "bastion-eu": jump_only but no server has via: bastion-eu; nothing connects through it and nothing checks it`.
- **Access entries** must grant something: a non-wildcard entry with `servers: []` or
  no `servers:` key fails with `servers is empty (grants no servers)`.
- **Grant `options:`** (see [Per-grant restrictions](#per-grant-restrictions); `N` is the
  zero-based index in `access:`): each option must be a real OpenSSH option, written as on a key
  line (`access[N]: option "no-ptty" is not a recognized authorized_keys option`,
  `access[N]: option "from=10.0.0.1" requires a quoted value (name="...")`,
  `access[N]: option "expiry-time=\"2027\"" has an invalid value (want YYYYMMDD[HHMM[SS]][Z])`);
  each list item is one option, whose quoted value ends at its last character (write `\"` for a quote inside it)
  (`access[N]: option "from=\"10.0.0.0/8\",pty" has an unescaped '"' inside its quoted value; sshd ends the value there (write \" for a literal quote)`);
  it must restrict access
  (`access[N]: option "pty" does not restrict access; a grant can only add restrictions`);
  `cert-authority` and `principals=` are refused
  (`access[N]: option "cert-authority" makes the key accept certificates only; a grant cannot turn a key into a certificate authority`);
  a once-only clause may not repeat in one grant
  (`access[N]: option "from=\"10.1.0.0/16\"" repeats from=, which sshd allows once per line`);
  and no option name (case-insensitive) may already be on a key line the entry reaches, each
  member's keys for a group entry:
  `access[N]: option "from=\"10.1.0.0/16\"": user "alice" key 1 already carries "from=\"10.0.0.0/8\""; restrict a key on its key line or on its grants, not both`.
  A clash between two grants is not a load error but a policy conflict
  (`restriction_conflict`): the manifest loads and every command reports it.
- **Names and comments** (user names, `comment:`, inline key comments) may not
  contain control or format characters, the Unicode line/paragraph separators
  U+2028/U+2029, or leading/trailing whitespace; option values may not contain the
  same control, format or separator characters. Non-ASCII letters are fine. Every
  string in the manifest must be valid UTF-8; a `!!binary` scalar holding other bytes
  fails the load, naming the field
  (`servers[0].host is not valid UTF-8 (manifest text must be; a !!binary scalar can hold other bytes)`).
  A key line may not hold control or format characters outside its fields' tabs:
  `user "alice" key 1: contains control or format characters`.
- **`serial:`** must be a plain, unquoted decimal integer from 0 to 9007199254740991
  (an empty value, `~` or `null` included):
  `serial: want an integer from 0 to 9007199254740991, got "VALUE"`.
- **`revoked:` entries** (`N` is the zero-based index in `revoked:`):
  - a key entry's fingerprint must be `SHA256:` and 43 unpadded base64 characters:
    `revoked[N]: fingerprint "VALUE" is not a SHA256 fingerprint (want SHA256: followed by 43 base64 characters)`;
  - a key entry may not list servers:
    `revoked[N]: servers is not allowed on a key entry (SHA256:…); record access with a separate entry that has user and servers`;
  - a fingerprint is revoked once: `revoked[N]: SHA256:… is already revoked by revoked[M]`;
  - an entry without a fingerprint needs both `user` and `servers`:
    `revoked[N]: an entry without fingerprint needs user and servers`, and
    `revoked[N]: servers must not be empty`;
  - `*` is not a server: `revoked[N]: servers cannot be "*"; list the servers by name`;
  - a selector is not a server name: `revoked[N]: servers cannot hold a selector; list the servers by name`;
  - `date` is required and must be `YYYY-MM-DD`: `revoked[N]: date is required`,
    `revoked[N]: date "VALUE" is not a YYYY-MM-DD date`;
  - `user` and `reason` follow the names-and-comments rule above
    (`revoked[N]: user contains control or format characters`,
    `revoked[N]: reason has leading or trailing whitespace`) and are capped at 256
    bytes: `revoked[N]: reason is B bytes, over the 256-byte limit` (same for `user`).

A server named in an access entry of `revoked:` that is not in `servers:` is a
warning, not a load error:
`revoked[0]: unknown server "db-9" — this entry is ignored for it; remove db-9 from the entry once the server is gone for good`
(the entry is ignored for that server; re-adding the server re-applies it).

Policy conflicts are not load errors: a revoked key still listed, or a grant over an
access tombstone, loads; `audit` reports it critical (exit 2), `apply` refuses the
servers involved (exit 1), and `adopt`, `import --merge`, `revoke` and `rotate`
refuse to write a manifest that would keep one (exit 3). The two messages:

- `key SHA256:… of user "alice" is revoked (2026-11-08, alice): remove it from users, or delete the revoked: entry to un-revoke it deliberately`
  (without a `user` label the parenthesis is the date alone);
- `user "bob" is granted "db-1" by access[0], but revoked[0] removed that access (2026-11-08): remove the grant, or delete the revoked: entry to restore it deliberately`
  (a wildcard grant conflicts too, unless its `except:` lists the server; an `@tag` grant does not conflict, see [Revoked keys](#revoked-keys)).

A refused save reads, for example:

```console
error: refusing to write the manifest — it would keep 1 policy conflict: key SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8 of user "alice" is revoked (2026-11-08, alice): remove it from users, or delete the revoked: entry to un-revoke it deliberately
```

Weak and expired keys:

- A weak key (DSA, or RSA under 2048 bits) that renders on at least one server is a policy conflict, not a load error: `audit` reports it critical (exit 2) and `apply` refuses those servers. A weak key granted on no server is a load warning. A desired key whose `expiry-time` has passed is a load warning.
- OpenSSH 9.8 and later build sshd without DSA by default, so a DSA key usually cannot log in on a current server anyway; the rule makes that visible instead of silent.
- **On upgrade:** a manifest holding a weak key keeps loading, but every server granting that key goes critical, so a scheduled `audit` that passed before now exits 2 and `apply` skips those servers. `rotate` and `revoke --key` are the way out and always save.

### Comment policy

The comment SSHepherd writes on each key line is resolved in this order:

1. the user's `comment:` field, if set;
2. the key line's own inline comment;
3. the user's `name`.

Setting `comment:` on a user with multiple keys is legal — it deliberately
normalizes every key to the same comment — but the manifest loader warns about it,
so it stays a conscious choice. `audit --comments` reports comment drift on present
keys; it is informational and never affects the exit code.

### Serial

`serial:` counts the manifest's revocations, so an older copy cannot undo them. It
goes up by one on every `revoke` or `rotate` that saves, and on a confirmed `apply`
that removes a key from a server whose header serial is not below the manifest's
(see [`apply`](apply.md#sshepherd-apply)). You normally never edit it.

Every managed file's header carries the value:
`# Managed by SSHepherd (serial 7). Manual edits will be overwritten by 'sshepherd apply'.`
A server written by a newer manifest is refused unless the write only removes keys,
and the only override is setting the serial by hand:

```console
s-refused (deploy@10.0.0.5:22)  REFUSED: written by manifest serial 8, this manifest is 7 — a newer manifest revoked or rotated keys here; pull the latest manifest, or if you are sure, set serial: 8 in your manifest (this is the only override)
```

The serial narrows the window for a stale copy and does not close it: only the
servers a bumping run writes learn the new value, and a hand edit bumps it only
through that `apply`. [Safety model](safety.md#safety-model) lists the limits.

### Revoked keys

`revoked:` is the manifest's memory of every revoke. A key entry (`fingerprint`,
optional `user` label, `date`, optional `reason`) means that key may never be listed
in `users:` again, and adopt and `import --merge` never bring it back; an access
entry (`user`, `servers`, `date`, optional `reason`) means that user is never
re-granted those servers. `revoke` and `rotate` append entries; deleting one by hand
is a deliberate un-revoke (git history is the audit trail). A server removed from
`servers:` but still named in an access entry is a warning —
`revoked[N]: unknown server "NAME" — this entry is ignored for it; remove NAME from the entry once the server is gone for good`
— never a load error; re-adding the server re-applies the entry.

A grant that reaches a server only through an `@tag` does not conflict with an access entry
for that (user, server): it is **blocked**. The tombstone acts as an `except:` for that user,
the key is not installed, and each blocked pair prints a warning, kind `tombstone_blocks_grant`:
`access[0]: "bob" is not granted "db-1" through @db: revoked[0] removed that access (2026-11-08); delete the revoked: entry to restore it deliberately`.
A warning never changes an exit code, except that `validate --strict` exits `1`. A server named
directly (`user: U` with `S` listed, or `*` not excepting it) still conflicts, even in the same
entry as an `@tag`. An operator's implicit grant is not affected, and no warning prints for it.

A grant through a group is blocked for that member only; the other members keep it. Every kind of group entry is blocked, even one naming the server, because a group is not a personal grant:
`access[0]: "alice" is not granted "web-1" through group web-team: revoked[0] removed that access (2026-11-08); delete the revoked: entry to restore it deliberately`.
A `user:` entry for the same user and server still conflicts, even beside a group entry. A key entry in `revoked:` covers every server a group grant renders that key on.
