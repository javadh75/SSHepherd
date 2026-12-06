# `sshepherd audit`

[SSHepherd](../../README.md) / [Command reference](commands.md)

Report drift between the manifest and each server's `authorized_keys`. Read-only.

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--config` | `sshepherd.yaml` | Path to the manifest |
| `--known-hosts` | `~/.ssh/known_hosts` | `known_hosts` path (strict checking) |
| `--patch-inventory FILE` | none | Include trusted local assessments of the two OpenSSH advisories below. |
| `--require-hybrid-kex` | off | Require ML-KEM/X25519 on every hop of each selected route for this audit. |
| `--parallel` | `32` | Max concurrent server audits |
| `--server` | all | Audit only this server (repeatable). An unknown name exits `3` before anything connects. A policy conflict anywhere in the manifest still exits `2` |
| `--offer-all-keys` | off | Offer every loaded key to every server (default: only the keys the manifest grants there). |
| `--json` | off | Machine-readable report on stdout (schema 1) |
| `--comments` | off | Also report comment drift on present keys (informational) |
| `--identity PATH` | none | Private key file to authenticate with, in addition to `ssh-agent` (repeatable); `~/` expands from `$HOME` |
| `--identity-passphrase-file FILE` | none | Default passphrase file for any encrypted `--identity` key |
| `--identity-passphrase PATH=FILE` | none | Passphrase file for one `--identity` key (repeatable); split at the **first** `=` — a key path containing `=` is unsupported |

`--parallel` caps the whole run; at most 8 reads at a time go through one bastion.

## OpenSSH patch inventory

Start with internet-facing SSH servers and bastions. SSHepherd reads advisory decisions from a local inventory exported or reviewed by your operations team. Use the package revision from the running host, the distribution’s advisory for that release, and its effective SSH configuration. Distributions backport security fixes. Refresh the inventory after upgrades, configuration changes or reassigning a manifest name to another machine. Its accuracy and freshness depend on that process.

| Advisory | What to check |
| --- | --- |
| CVE-2026-123158, password authentication bypass | Prioritize musl-based systems such as Alpine and embedded appliances. Verify the vendor fix for portable sshd on musl without PAM, particularly where password authentication is available. Confirm the patched daemon is running. A successful public-key login checks only one authentication path. [OpenSSH advisory](https://www.openssh.org/releasenotes.html#10.6p2) |
| CVE-2026-110928, restricted keys and tunnel devices | If an account relies on `restrict`, verify the vendor patch and the effective `PermitTunnel` setting for that account. Keep `PermitTunnel no` wherever tunnel devices are unnecessary. Ordinary TCP forwarding through a bastion uses a separate setting. The vendor bulletin may group related tunnel-fix CVEs. [Amazon Linux advisory](https://alas.aws.amazon.com/AL2/ALAS2-2026-4154.html) |

Use a regular JSON file of at most 1 MiB, keyed by exact manifest server names. For instance, an inventory for the private-route example might contain:

```json
{
  "edge": {
    "CVE-2026-123158": "affected",
    "CVE-2026-110928": "unknown"
  },
  "db-1": {
    "CVE-2026-123158": "not_applicable",
    "CVE-2026-110928": "patched"
  }
}
```

Use `patched` for a verified vendor fix, `affected` for confirmed exposure, `not_applicable` for a verified inapplicable platform or deployment, and `unknown` when evidence is missing. Missing hosts or advisories default to `unknown`. Store the file somewhere writable only by trusted inventory maintainers.

```sh
sshepherd audit --patch-inventory patches.json --json
```

Each selected server gets a `patch_status` object, including unreachable and jump-only rows. Affected inventory raises audit's exit to 2, and unknown raises it to at least 1. Key-compliance status still describes the normal SSH audit. In JSON, `summary.patch_status_counts` counts individual server/advisory assessments, so one host can contribute to two counts. A patched entry cannot clear an SSH alert. Malformed inventory fails preflight with exit 3. When filtering, select the bastion as well as the destination to report both machines’ package assessments:

```sh
sshepherd audit --server edge --server db-1 --patch-inventory patches.json
```

## Hybrid SSH

Audit reports each authenticated hop’s initial key exchange and
negotiated host-key algorithm. In `--json`, `key_exchanges` lists the route in
connection order with `server`, `algorithm`, `protection` and `host_key_algorithm`.
An unobserved endpoint has `protection: "unknown"`; an authenticated bastion remains
visible if a later hop fails. The host-key field identifies the server’s authentication
algorithm. When it names a certificate, the issuing CA has its own signature algorithm.

```text
web-01 (deploy@10.0.1.1:22 via edge)
  SSH key exchange with edge: mlkem768x25519-sha256 (hybrid), host key ssh-ed25519
  SSH key exchange with web-01: curve25519-sha256 (classical), host key ssh-ed25519
```

Set `require_hybrid_kex: true` on a server to require `mlkem768x25519-sha256`
for every connection on its route, including fresh login checks. A server offering
only classical key exchange, or only the older SNTRUP hybrid, fails the handshake
with this build. A marked bastion protects the route to itself. To require the
same policy beyond it, mark the destination. With the default `false`, SSHepherd
prefers hybrid and reports classical fallback as informational. Use the audit to
check all hops before opting in. Strict `known_hosts` checks apply in either mode.

When `--server` leaves servers out, the report ends with `(N servers skipped by --server)`
and the JSON summary gains `skipped`; a run that names every server gets neither. The
manifest's policy conflicts are about the manifest, not one server, so they are still
printed and still exit `2`.

A **restriction conflict** (two grants giving one key different options on one server; see
[Per-grant restrictions](manifest.md#per-grant-restrictions)) prints in the manifest block as critical and
marks every server it names critical (exit `2`, also under `--server` when it names only other
servers). On those servers audit skips the options comparison for that user's keys, since the
manifest gives them no one set of options; presence, missing and unauthorized keys are still
reported. In `--json` the conflict is a `policy_conflicts` object with kind
`restriction_conflict`, `user` and `servers` and no `fingerprint`, and `critical_reasons` on
those servers carries `policy_conflict`:

```json
{
  "kind": "restriction_conflict",
  "message": "user \"alice\": server \"web-1\" is granted by access[0] with [no-pty] and by access[1] with no options; a key gets one set of restrictions on a server: make them match, or move one grant to a separate user",
  "user": "alice",
  "servers": [
    "web-1"
  ]
}
```

**Hybrid login keys.** SSHepherd recognizes the OpenSSH 10.6
`ssh-mldsa44-ed25519` public key type. By default audit reports its line and,
for a structurally valid record, the same SHA-256 fingerprint as `ssh-keygen -lf`.
Those inventory entries appear in JSON under `parse_errors` with
`kind: "unsupported_key_type"`. A fingerprint matching a recorded revocation adds the revocation details to the entry and makes audit exit 2. Apply preserves the affected file.

Set `manage_hybrid_keys: true` on a managed server to include these keys in normal
audit, adopt, apply, rotate and revoke operations. Every server receiving a hybrid
key through any grant must opt in. Check wildcard, group and operator grants before
adding the key. Malformed records continue to block rewrites. Use this setting on
servers whose sshd accepts the OpenSSH composite key. Key exchange is configured
independently with `require_hybrid_kex`.

Fresh imports leave hybrid key management off. To import hybrid identities, add the
server setting to your reviewed manifest and run `sshepherd import --merge FILE`.
The SSH config's `IdentityFile` and default `id_mldsa44_ed25519.pub` can supply
the public key. Import reads public material only.

SSHepherd accepts an OpenSSH hybrid login key through `--identity` or an OpenSSH 10.6+ agent. To verify a hybrid host key, record its independently verified public key in `known_hosts`. A matching `@cert-authority` entry can also authorize a host certificate signed by that CA. Each bastion and destination has its own host identity. [Authentication](authentication.md)

**Drift classes.** Besides missing, unauthorized and unparseable entries, these
security-relevant classes make a server non-compliant, always on (exit 1 unless the
entry says otherwise):

- a matched key whose **options differ** from the manifest's (e.g. the server lost a
  `from=` or `command=` restriction), judged per server against the options that server's
  grant renders (see [Per-grant restrictions](manifest.md#per-grant-restrictions));
- a **duplicate entry** — one key on several lines, where sshd tries each line and
  the least restricted copy wins;
- a non-empty, unmanaged **`~/.ssh/authorized_keys2`** (checked when the audited
  path is the default or resolves to it);
- **Unsafe permissions** — audit checks what sshd's StrictModes checks: the managed file and its directories up to `$HOME` (up to `/` for an override path outside it). A group-writable path, a path owned by neither the login user nor root, or a symlinked managed file is drift (exit 1); a world-writable path is critical (exit 2), since anyone on the host can add a key. The report says to fix by hand (`chmod go-w`, `chown`); `apply` refuses to write through these paths (exit 48 in the write script; 45 for a symlinked managed file). A root-owned file audits clean, though `apply` refuses to write it. A directory name ending in a newline is checked as itself, not as the sibling without the newline; a path's newlines print as `?` in reports. The probe is evidence about an honest server: a compromised one can print nothing and look clean.
- **Operator or protected key that cannot log in** — a present operator or protected key on a line sshd will not honour (a `cert-authority`/`principals=` line the manifest does not declare, a passed `expiry-time` whether declared or not, or every line ignored) is critical. Audit checks every line of a key, as sshd does: a working second line keeps it non-critical.

SSHepherd reads each `authorized_keys` line as sshd does: the line ends at a NUL, and
whitespace inside the base64 key field is skipped. A key hidden that way is still named (a
revoked one is REVOKED, exit 2). `adopt` reports such a line, or one whose options are not
valid UTF-8, as an issue and does not adopt it; an invalid-UTF-8 comment is dropped with a
warning like any unsafe comment.

Rows are annotated ` · WEAK (dsa)`, ` · WEAK (rsa 1024)` and ` · EXPIRED`; annotations alone do not change the exit code.

```console
web-1 (deploy@10.0.0.1:22)
  ⚠  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present but OPTIONS DIFFER (server: (none) · manifest: "restrict,command=\"/usr/local/bin/backup\",from=\"10.0.0.5\"")
  → 1 authorized · 1 present · 0 missing · 0 unauthorized

web-2 (deploy@10.0.0.2:22)
  ✓  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ✓  bob    SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ⚠ duplicate entry: alice SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8 appears on 2 lines — sshd tries each line, so the least restricted copy wins
  ⚠ unmanaged authorized_keys2 present: ~/.ssh/authorized_keys2 is non-empty and
    sshd's default AuthorizedKeysFile accepts its keys too — this audit does not
    list them; apply moves the file aside when it writes this server
  → 2 authorized · 2 present · 0 missing · 0 unauthorized

Summary: 0/2 servers compliant · 2 with drift (0 critical) · 0 unreachable  → exit 1
```

```console
web-1 (deploy@10.0.0.1:22)
  ✓  op (op@sshepherd)  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ✓  alice              SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ‼ unsafe permissions: /home/deploy/.ssh is world-writable (drwxrwxrwx, uid 1001) — anyone on the host can add a key; sshd's StrictModes would ignore this file
  ⚠ unsafe permissions: /home/deploy/.ssh/authorized_keys is group-writable (-rw-rw-r--, uid 1001) — sshd's StrictModes would ignore this file
  ⚠ unsafe permissions: /srv/keys is owned by uid 1002, not the login user or root — sshd's StrictModes would ignore this file
  ⚠ unsafe permissions: /home/deploy/.ssh/authorized_keys2 is a symlink — apply refuses to write through it
  note: fix by hand (chmod go-w / chown); a login that succeeded here came through another key source or with StrictModes off
  → 2 authorized · 2 present · 0 missing · 0 unauthorized

Summary: 0/1 servers compliant · 1 with drift (1 critical) · 0 unreachable  → exit 2
```

An operator key whose only line is `cert-authority`, which the manifest does not declare:

```console
web-1 (deploy@10.0.0.1:22)
  ‼  op (op@sshepherd)  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present but CANNOT LOG IN (CRITICAL: operator key; server line is cert-only)
  ✓  alice              SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  → 2 authorized · 2 present · 0 missing · 0 unauthorized

Summary: 0/1 servers compliant · 1 with drift (1 critical) · 0 unreachable  → exit 2
```

A passed `expiry-time` on an operator's line, and weak keys annotated on their rows:

```console
web-1 (deploy@10.0.0.1:22)
  ‼  op (op@sshepherd)  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present but CANNOT LOG IN (CRITICAL: operator key; server line expired 2026-01-01)
  ✓  alice              SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ⚠  (unknown)          SHA256:S7W0wWKoAYK3zmBPSPe/2zvxl1kZKp9tk2LXlXIliMU  ssh-dss      installed but UNAUTHORIZED · WEAK (dsa)
  ⚠  (unknown)          SHA256:cqcZ3vi/yOOaDFNtRYf6/1lahzlffXDFaze4HmSibwQ  ssh-rsa      installed but UNAUTHORIZED · WEAK (rsa 1024)
  → 2 authorized · 2 present · 0 missing · 2 unauthorized

Summary: 0/1 servers compliant · 1 with drift (1 critical) · 0 unreachable  → exit 2
```

**Bastions.** A `jump_only` server is listed as `jump only` and never read; the summary
adds ` · N jump only` when N > 0, and the denominator counts it. A server with `via:`
names its bastion in its head (` via NAME`):

```console
db-1 (deploy@10.0.2.1:22)
  ✓  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  → 1 authorized · 1 present · 0 missing · 0 unauthorized

edge (jump@edge.example.com:22)  jump only (not audited: nothing reads its authorized_keys)

web-01 (deploy@10.0.1.1:22 via edge)
  ✓  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  → 1 authorized · 1 present · 0 missing · 0 unauthorized

Summary: 2/3 servers compliant · 0 with drift (0 critical) · 0 unreachable · 1 jump only  → exit 0
```

A changed, changed-type or `@revoked` host key on a bastion fails every server behind
it (`via edge: …`, JSON `via_failed`), and counts one `host_key_alerts`, however many
servers sit behind it:

```console
db-1 (deploy@10.0.2.1:22)
  ✓  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  → 1 authorized · 1 present · 0 missing · 0 unauthorized

edge (jump@edge.example.com:22)  jump only (not audited: nothing reads its authorized_keys)

web-01 (deploy@10.0.1.1:22 via edge)  ERROR [host_key_changed]: via edge: presented key changed
  hint: HOST KEY CHANGED for edge.example.com:22 — possible impersonation

web-02 (deploy@10.0.1.2:22 via edge)  ERROR [host_key_changed]: via edge: presented key changed

Summary: 1/4 servers compliant · 0 with drift (0 critical) · 2 unreachable (1 HOST KEY ALERT) · 1 jump only  → exit 2
```

Comment drift (`--comments`) stays cosmetic and never affects the exit code.

A key the manifest does not own shows as `(unknown)` with its on-server comment
(quoted, sanitized, cut at 40 characters) and, in the status cell, its options
(`installed but UNAUTHORIZED · options: "from=\"10.0.0.0/8\",no-pty"`).

**Externally managed lines.** A line a server's `preserve:` rule keeps (see
[Co-managed accounts](manifest.md#co-managed-accounts-preserve)) is listed as `externally managed`
with the rule kind that kept it, and the counts line adds ` · N externally managed`
when N > 0. It is not drift (exit `0`):

```console
gitea (git@10.0.4.1:22)
  ✓  alice                                                    SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ~  (unknown) "git@laptop"                                   SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE  ssh-ed25519  externally managed (preserve: command) · options: "command=\"/usr/local/bin/gitea serv key-1\",no-port-forwarding,no-pty"
  ~  (unknown) "google-ssh {\"userName\":\"a@example.com\"}"  SHA256:RFGPmv0HqTEFgFwzM49kDpWeoM4LSFeh+oNnj0R89WQ  ssh-ed25519  externally managed (preserve: comment)
  → 1 authorized · 1 present · 0 missing · 0 unauthorized · 2 externally managed

web-1 (deploy@10.0.1.5:22)
  ✓  alice  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  → 1 authorized · 1 present · 0 missing · 0 unauthorized

Summary: 2/2 servers compliant · 0 with drift (0 critical) · 0 unreachable  → exit 0
```

In JSON, kept keys are listed under `keys.external` (additive; omitted when empty), in
the unowned-key shape (`owner: null`) plus `rule` (`command` or `comment`). The
`gitea` server's `keys` from the report above:

```json
{
  "keys": {
    "present": [
      {
        "owner": "alice",
        "fingerprint": "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8",
        "type": "ssh-ed25519"
      }
    ],
    "missing": [],
    "unauthorized": [],
    "external": [
      {
        "owner": null,
        "comment": "git@laptop",
        "fingerprint": "SHA256:z/fSv0Z0RZS+Lccbc6ZoOWwt/fbj1VFJGSBKQbo4icE",
        "type": "ssh-ed25519",
        "options": [
          "command=\"/usr/local/bin/gitea serv key-1\"",
          "no-port-forwarding",
          "no-pty"
        ],
        "rule": "command"
      },
      {
        "owner": null,
        "comment": "google-ssh {\"userName\":\"a@example.com\"}",
        "fingerprint": "SHA256:RFGPmv0HqTEFgFwzM49kDpWeoM4LSFeh+oNnj0R89WQ",
        "type": "ssh-ed25519",
        "rule": "comment"
      }
    ]
  }
}
```

**Revocation memory.** Audit reads the manifest's `revoked:` and `serial:` and the
serial in each server's managed header:

- a **revoked key still installed** is `installed but REVOKED (CRITICAL: revoked key)`,
  labelled with the former owner and date (`(REVOKED DATE)` alone for an unlabelled
  tombstone) — exit `2`;
- a known user's key on a server where their **access was revoked** keeps
  `installed but UNAUTHORIZED`, labelled `bob (access revoked DATE)` — drift, exit `1`;
- a **policy conflict** (a revoked key still listed under `users:`, or a grant over an
  access tombstone) prints as a leading `‼ manifest: … (CRITICAL: policy conflict)` block,
  and each server it names carries a conflict line — exit `2`, even with no server
  read;
- a header **written by a newer manifest** is `⚠ written by newer manifest serial S
  (yours is M): pull the latest manifest` — drift, exit `1`;
- a header serial more than 1000 above the manifest's is `‼ header claims serial S, far
  above this manifest's M — someone edited this file (CRITICAL: forged header)` — exit `2`.

A header serial below the manifest's is not drift (a plain apply leaves it).

```console
‼ manifest: user "alice" is granted "web-1" by access[0], but revoked[2] removed that access (2026-11-08): remove the grant, or delete the revoked: entry to restore it deliberately (CRITICAL: policy conflict)

web-1 (deploy@10.0.0.1:22)
  ✓  op                          SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ✓  alice                       SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ✓  bob                         SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY  ssh-ed25519  present & authorized
  ‼  carol (REVOKED 2026-11-08)  SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo  ssh-ed25519  installed but REVOKED (CRITICAL: revoked key)
  ‼ named by a manifest policy conflict above (CRITICAL: policy conflict)
  → 3 authorized · 3 present · 0 missing · 1 unauthorized

web-2 (deploy@10.0.0.2:22)
  ✓  op                               SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ✓  alice                            SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ⚠  bob (access revoked 2026-11-08)  SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY  ssh-ed25519  installed but UNAUTHORIZED
  ‼  (REVOKED 2026-11-08)             SHA256:RFGPmv0HqTEFgFwzM49kDpWeoM4LSFeh+oNnj0R89WQ  ssh-ed25519  installed but REVOKED (CRITICAL: revoked key)
  ‼ named by a manifest policy conflict above (CRITICAL: policy conflict)
  → 2 authorized · 2 present · 0 missing · 2 unauthorized

Summary: 0/2 servers compliant · 2 with drift (2 critical) · 0 unreachable  → exit 2
```

```console
web-1 (deploy@10.0.0.1:22)
  ✓  op     SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ✓  alice  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ✓  bob    SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY  ssh-ed25519  present & authorized
  ⚠ written by newer manifest serial 8 (yours is 7): pull the latest manifest
  → 3 authorized · 3 present · 0 missing · 0 unauthorized

web-2 (deploy@10.0.0.2:22)
  ✓  op     SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  ✓  alice  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  present & authorized
  ‼ header claims serial 9999, far above this manifest's 7 — someone edited this file (CRITICAL: forged header)
  → 2 authorized · 2 present · 0 missing · 0 unauthorized

Summary: 0/2 servers compliant · 2 with drift (1 critical) · 0 unreachable  → exit 2
```

**Classified errors.** An unreachable server's line names the failure kind:
`host_key_unknown`, `host_key_changed`, `host_key_type_changed`, `host_key_type_unrecorded`,
`host_key_revoked`, `host_key`, `agent`, `auth`, `dial`, `timeout`, `canceled`,
`handshake` or `remote`. Unclassified errors keep a plain `ERROR:` head. A server that accepts the login but never answers a session open is given up after 10 seconds, or sooner when the per-server timeout ends, and reports `timeout`; a session open the server refuses stays `remote`. A host key
that **changed** or is marked `@revoked` in `known_hosts` (possible impersonation)
counts as a host-key alert and makes the run exit `2`.
`host_key_type_changed` (exit 2): `known_hosts` records a key type x/crypto can verify and the server presented a different type, or a certificate from a signer no `@cert-authority` line for this host vouches for. `host_key_type_unrecorded` (exit 1) now remains only when every recorded type is unsupported. A certificate from a vouched CA that fails validation stays `host_key` (exit 1), unless its signing CA or the key inside it is marked `@revoked` in `known_hosts`: that is `host_key_revoked` (exit 2), like a plain `@revoked` key.
A failed or malformed posture probe makes the server unreachable with `error_kind: remote` (`timeout` when its session never opens; exit 1), so a server cannot be graded clean while hiding its posture.
When a failure has a remediation, it prints on its own `hint:` line under the first
server that needs it; a hint shared by many servers prints once:

```console
web-1 (deploy@10.0.0.1:22)  ERROR [host_key_changed]: ssh deploy@10.0.0.1:22: presented ssh-ed25519 key SHA256:abc: knownhosts: key mismatch
  hint: HOST KEY CHANGED for 10.0.0.1:22 — possible impersonation; investigate and verify the new fingerprint out of band before touching ~/.ssh/known_hosts

web-2 (deploy@10.0.0.2:22)  ERROR [auth]: ssh deploy@10.0.0.2:22: ssh: unable to authenticate

Summary: 0/2 servers compliant · 0 with drift (0 critical) · 2 unreachable (1 HOST KEY ALERT)  → exit 2
```

A host key type that changed:

```console
web-1 (deploy@10.0.0.1:22)  ERROR [host_key_type_changed]: ssh deploy@10.0.0.1:22: presented ecdsa-sha2-nistp256 key SHA256:abc: knownhosts: key mismatch
  hint: HOST KEY TYPE CHANGED for 10.0.0.1:22 — the server no longer presents any recorded key type (recorded: ssh-ed25519); possible impersonation

web-2 (deploy@10.0.0.2:22)
  ✓  alice (alice@sshepherd)  SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8  ssh-ed25519  present & authorized
  → 1 authorized · 1 present · 0 missing · 0 unauthorized

Summary: 1/2 servers compliant · 0 with drift (0 critical) · 1 unreachable (1 HOST KEY ALERT)  → exit 2
```

For an unknown host or a changed or unrecorded key type, the hint asks you to verify the
presented fingerprint out of band (on the console,
`ssh-keygen -lf /etc/ssh/ssh_host_<type>_key.pub`, or the cloud console), then
compare it with `ssh-keyscan -t <type> -p <port> '<host>' | ssh-keygen -lf -` before
appending a matching line yourself. SSHepherd never suggests piping `ssh-keyscan`
into `known_hosts`.

**JSON.** `--json` emits one indented JSON document on stdout, pinned by golden
fixtures. Field names are a public contract: additive fields keep `"schema": 1`, and
only a breaking change bumps it — so consumers can hard-fail on an unexpected schema.
The report for the classified-error example above:

```json
{
  "schema": 1,
  "summary": {
    "servers": 2,
    "compliant": 0,
    "drift": 0,
    "critical": 0,
    "unreachable": 2,
    "host_key_alerts": 1,
    "exit_code": 2
  },
  "servers": [
    {
      "name": "web-1",
      "host": "10.0.0.1",
      "port": 22,
      "user": "deploy",
      "status": "unreachable",
      "error": "ssh deploy@10.0.0.1:22: presented ssh-ed25519 key SHA256:abc: knownhosts: key mismatch",
      "error_kind": "host_key_changed",
      "hint": "HOST KEY CHANGED for 10.0.0.1:22 — possible impersonation; investigate and verify the new fingerprint out of band before touching ~/.ssh/known_hosts",
      "keys": {
        "present": [],
        "missing": [],
        "unauthorized": []
      },
      "parse_errors": [],
      "file_absent": false,
      "no_users_granted": false
    },
    {
      "name": "web-2",
      "host": "10.0.0.2",
      "port": 22,
      "user": "deploy",
      "status": "unreachable",
      "error": "ssh deploy@10.0.0.2:22: ssh: unable to authenticate",
      "error_kind": "auth",
      "keys": {
        "present": [],
        "missing": [],
        "unauthorized": []
      },
      "parse_errors": [],
      "file_absent": false,
      "no_users_granted": false
    }
  ]
}
```

Revocation memory adds optional fields, each omitted when zero or empty (the schema
stays 1): top-level `manifest_serial`, `policy_conflicts` and `manifest_warnings`;
`summary.revoked_keys` and `summary.policy_conflicts`; per-key `revoked` and
`access_revoked`; per-server `header_serial`, `manifest_serial_ahead` and
`forged_header_serial`. Text taken from the manifest passes the same sanitizer as
remote text:

```json
{
  "schema": 1,
  "manifest_serial": 7,
  "policy_conflicts": [
    {
      "kind": "revoked_access",
      "message": "user \"alice\" is granted \"web-1\" by access[0], but revoked[2] removed that access (2026-11-08): remove the grant, or delete the revoked: entry to restore it deliberately",
      "user": "alice",
      "servers": [
        "web-1",
        "web-2"
      ]
    }
  ],
  "manifest_warnings": [
    {
      "kind": "tombstone_unknown_server",
      "revoked_index": 3,
      "user": "alice",
      "server": "db-9",
      "message": "revoked[3]: unknown server \"db-9\" — this entry is ignored for it; remove db-9 from the entry once the server is gone for good"
    },
    {
      "kind": "tombstone_unknown_server",
      "revoked_index": 4,
      "user": "alice",
      "server": "db9",
      "message": "revoked[4]: unknown server \"db\\x1b9\" — this entry is ignored for it; remove \"db\\x1b9\" from the entry once the server is gone for good"
    }
  ],
  "summary": {
    "servers": 2,
    "compliant": 0,
    "drift": 2,
    "critical": 2,
    "unreachable": 0,
    "revoked_keys": 2,
    "policy_conflicts": 1,
    "exit_code": 2
  },
  "servers": [
    {
      "name": "web-1",
      "host": "10.0.0.1",
      "port": 22,
      "user": "deploy",
      "status": "critical",
      "error": null,
      "keys": {
        "present": [
          {
            "owner": "op",
            "fingerprint": "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8",
            "type": "ssh-ed25519"
          },
          {
            "owner": "alice",
            "fingerprint": "SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4",
            "type": "ssh-ed25519"
          },
          {
            "owner": "bob",
            "fingerprint": "SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY",
            "type": "ssh-ed25519"
          }
        ],
        "missing": [],
        "unauthorized": [
          {
            "owner": null,
            "fingerprint": "SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo",
            "type": "ssh-ed25519",
            "revoked": {
              "user": "carol",
              "date": "2026-11-08",
              "reason": "offboarded"
            }
          }
        ]
      },
      "parse_errors": [],
      "file_absent": false,
      "no_users_granted": false,
      "header_serial": 7
    },
    {
      "name": "web-2",
      "host": "10.0.0.2",
      "port": 22,
      "user": "deploy",
      "status": "critical",
      "error": null,
      "keys": {
        "present": [
          {
            "owner": "op",
            "fingerprint": "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8",
            "type": "ssh-ed25519"
          },
          {
            "owner": "alice",
            "fingerprint": "SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4",
            "type": "ssh-ed25519"
          }
        ],
        "missing": [],
        "unauthorized": [
          {
            "owner": "bob",
            "fingerprint": "SHA256:zbv/nU7iZdO0fB0DalMI70dP6/yFD8sctXvvW4+OokY",
            "type": "ssh-ed25519",
            "access_revoked": {
              "date": "2026-11-08"
            }
          },
          {
            "owner": null,
            "fingerprint": "SHA256:RFGPmv0HqTEFgFwzM49kDpWeoM4LSFeh+oNnj0R89WQ",
            "type": "ssh-ed25519",
            "revoked": {
              "date": "2026-11-08"
            }
          }
        ]
      },
      "parse_errors": [],
      "file_absent": false,
      "no_users_granted": false,
      "header_serial": 7
    }
  ]
}
```

`manifest_warnings` carries every load warning, in the `audit` document and in the `apply`
document. Each object has `kind` and `message`. `revoked_index`, `user` and `server` appear on `tombstone_unknown_server` and `tombstone_blocks_grant`; `user` also on `operator_grant_redundant`; `server` also on validate's `host_key_not_recorded` and on `jump_only_unused`. The kinds are `tombstone_unknown_server`,
`comment_on_multi_key`, `weak_key_ungranted`, `key_expired`, `wildcard_root`, `tombstone_blocks_grant`, `empty_group`, `operator_grant_redundant` and `jump_only_unused`; ignore kinds you do not know.

Optional fields, present only when they apply: `servers[].error_kind` (exactly when
`error` is non-null; `"unknown"` for unclassified errors), `summary.host_key_alerts`
(omitted when 0), `summary.skipped` (servers `--server` left out; omitted when 0),
`keys.present[].options_drift` (`{"actual": [...], "desired": [...]}`),
`keys.present[].comment_drift` (with `--comments`), `servers[].duplicates`
(`[{"owner", "fingerprint", "count"}]`), `servers[].authorized_keys2_present`,
`servers[].hint` (remediation text, present only when the failure has one; `error`
never contains it), `keys.unauthorized[].options` (on-server options of a key the
manifest does not own), `servers[].via` (the server's bastion), `servers[].via_failed`
(the bastion whose connection or forward failed) and `summary.jump_only` (omitted
when 0). A `jump_only` server has `status: "jump_only"`.

The trust posture adds these, also present only when they apply:

- Server: `posture`: `[{"path", "issue", "mode", "uid"}]`; `critical_reasons`: sorted list from `forged_serial`, `operator_cannot_log_in`, `operator_missing`, `policy_conflict`, `protected_cannot_log_in`, `protected_missing`, `revoked_key`, `world_writable` (the `protected_*` values appear only for a `protected: true` user who is not an operator), present exactly when `status` is `critical`. A host-key alert is `status: unreachable` and carries no reason; `error_kind` and `summary.host_key_alerts` say why.
- Key: `cannot_log_in` (`cert_only`, `expired`, `ignored`) on a present operator or protected key that is critical, with `operator: true` or `protected: true`; `key_issues` (`dsa`, `rsa_under_2048`, `expired`), never on a key with `revoked`.
- `policy_conflicts` carries the new `kind: "weak_key"`. New `error_kind`: `host_key_type_changed`.

```json
      "posture": [
        {
          "path": "/home/deploy/.ssh",
          "issue": "world_writable",
          "mode": "drwxrwxrwx",
          "uid": "1001"
        },
        {
          "path": "/home/deploy/.ssh/authorized_keys",
          "issue": "group_writable",
          "mode": "-rw-rw-r--",
          "uid": "1001"
        },
        {
          "path": "/srv/keys",
          "issue": "foreign_owner",
          "mode": "drwxr-xr-x",
          "uid": "1002"
        },
        {
          "path": "/home/deploy/.ssh/authorized_keys2",
          "issue": "symlink",
          "mode": "lrwxrwxrwx",
          "uid": "1001"
        }
      ],
      "critical_reasons": [
        "world_writable"
      ]
```

```json
          {
            "owner": "op",
            "fingerprint": "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8",
            "type": "ssh-ed25519",
            "operator": true,
            "cannot_log_in": "expired",
            "key_issues": [
              "expired"
            ]
          }
```

```json
          {
            "owner": "op",
            "fingerprint": "SHA256:fe85JkIjo8VPe+XqXJGH5Mau1EMFdK1OdKvJUFicyA8",
            "type": "ssh-ed25519",
            "operator": true,
            "options_drift": {
              "actual": [
                "cert-authority"
              ],
              "desired": []
            },
            "cannot_log_in": "cert_only"
          }
```

```json
          {
            "owner": null,
            "fingerprint": "SHA256:S7W0wWKoAYK3zmBPSPe/2zvxl1kZKp9tk2LXlXIliMU",
            "type": "ssh-dss",
            "key_issues": [
              "dsa"
            ]
          }
```

```json
      "status": "unreachable",
      "error": "ssh deploy@10.0.0.1:22: presented ecdsa-sha2-nistp256 key SHA256:abc: knownhosts: key mismatch",
      "error_kind": "host_key_type_changed",
      "hint": "HOST KEY TYPE CHANGED for 10.0.0.1:22 — the server no longer presents any recorded key type (recorded: ssh-ed25519); possible impersonation",
```

See `internal/audit/testdata/*.golden.json` for every shape.

On-server comments, options and error text are sanitized — control characters
(C0, DEL, C1) and Unicode format characters (such as U+202E) are removed — so a
hostile `authorized_keys` line cannot smuggle terminal escapes or bidi overrides
through the document; such a comment or option is then not byte-identical to the
server's line. The write-path documents (`apply`/`revoke`/`rotate --json`) do the same.
