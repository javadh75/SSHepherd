# Safety model

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

`apply` writes to production machines, so it is built to fail closed.

**Full-file rewrite.** Each managed file is rendered from scratch: a managed header
(`# Managed by SSHepherd. Manual edits will be overwritten by 'sshepherd apply'.`, or
`# Managed by SSHepherd (serial 7). Manual edits will be overwritten by 'sshepherd apply'.` once the manifest has a `serial:`),
protected keys first (operators included), then the granted keys, with the decided comment policy applied.
Non-key lines — hand-written comments, blank lines — are **deleted** by the rewrite;
the one exception is a line a server's `preserve:` rule keeps, which is written back verbatim
after the marker, with the comment lines directly above it;
the plan shows a `normalize` row with the exact count *before* anything is written.
Output is deterministic, so a repeated `apply` is a byte-for-byte no-op.

**Manifest authority.** Once the manifest has a `serial:`, the managed header carries it as `(serial N)`, and apply compares each server's header serial S with the manifest's M. A server written by a newer manifest (S > M) is refused unless the write only removes keys. With an equal body it is converged with a note (exit 0). A removal-only write proceeds and keeps S, so a server's serial never goes down. A header more than 1000 above M is treated as forged, as if it had no serial, and is rewritten. `revoke` and `rotate` write a header-only update on affected servers whose keys already match. A confirmed `apply` that removes a key from a server whose header serial is not below M bumps `serial:` once and saves it before the first write.

```
s-forged (deploy@10.0.0.1:22)
  ~  (header)      update header: forged serial 5000 → 7 (keys unchanged)
  warning: header claims serial 5000, far above this manifest's 7 — treated as no serial
  → 2 keys desired · header only

s-headeronly (deploy@10.0.0.2:22)
  ~  (header)      update header: serial 6 → 7 (keys unchanged)
  → 2 keys desired · header only

s-newer (deploy@10.0.0.3:22)  converged (no changes)
  note: written by newer manifest serial 8 (yours is 7): pull the latest manifest

s-older (deploy@10.0.0.4:22)
  +  alice  SHA256:4A9jyZBOhnKZvcGQ6TRFbf5Gymb41AfYvYaVmWHD+G4  ssh-ed25519  add (authorized, missing)
  → 2 keys desired · 1 add · 0 remove · 0 rewrite

s-refused (deploy@10.0.0.5:22)  REFUSED: written by manifest serial 8, this manifest is 7 — a newer manifest revoked or rotated keys here; pull the latest manifest, or if you are sure, set serial: 8 in your manifest (this is the only override)

s-removal (deploy@10.0.0.6:22)
  -  (unknown) "stray"  SHA256:doxiASlJnKSD9j+JpVoWpfEFHjUrsF9ZYr+cir4FYjo  ssh-ed25519  remove (unauthorized)
  warning: written by newer manifest serial 8; this write only removes keys, so it proceeds
  → 2 keys desired · 0 add · 1 remove · 0 rewrite
```

**Policy conflicts.** A server a policy conflict names is refused with the conflict message (exit 1); the rest of the fleet is planned normally. A weak-key conflict has one exception: a write that grants nothing and removes at least one key proceeds.

**Known limitations of the serial.**

- The header-only write happens only in the run that bumps. An affected server that run
  does not write (`--no-apply`, unreachable, refused, or a run declined or interrupted)
  and whose keys already match keeps its older header until its next real change, so a
  copy older than the revoke can still re-grant there. Run `revoke` with its apply phase
  rather than `--no-apply` followed by `apply`: a plain `apply` cannot tell those servers
  from unaffected ones.
- A hand edit does not bump the serial by itself. `apply` bumps it only when it writes a
  removal on a server whose header serial is not below the manifest's and no server in
  that run was written by a newer manifest, and only the servers that run writes carry
  the new value, so a copy taken at the same serial can still re-grant on the others. A
  stale copy run with `--server` sees only the selected servers, so it can still bump
  when the newer serial is elsewhere.
- Two branches that each bumped to the same serial cannot be told apart; git discipline
  is the control for that case.
- The `--sweep` read of `authorized_keys2` happens only on the default path.
- Deleting a `revoked:` entry by hand is a deliberate un-revoke, audited only by git
  history.
- An access entry naming a removed server is ignored for it, with a warning; re-adding a
  server under the same name re-applies the entry.

**Two-phase, one confirmation.** SSHepherd reads the entire fleet and shows a single
plan, you confirm once (interactive prompt on a TTY, or `--yes`), and only then does
it write — and only to the servers that actually drifted.

**Self-lockout guard.** Any write that would leave a server without a key you hold
(identity files + agent) is refused; the refusal lists every held key with its
source. Certificates never count as held, lines with `cert-authority` or
`principals=` do not count as surviving logins (they accept certificates, not the
bare key), and an empty held set refuses every write. The guard runs again **after**
the confirmation prompt against a fresh listing, so agent keys that expired or were
removed while the prompt waited fail that server instead of locking you out (a
vanished agent simply stops counting; your key files still do).

**Manifest edits save before they write.** `revoke` and `rotate` save the edited
manifest exactly once — after the confirmation and before the first server is
written — under a lock (`.NAME.sshepherd-lock` next to the manifest, never deleted),
only if the file still holds the bytes the run read (otherwise
`manifest PATH changed since it was read; re-run`), atomically (a temp file with the
original's mode and owner, fsynced, renamed over the file; a symlinked manifest is
saved at its target; a piped manifest — `--config /dev/stdin`, `<(...)` — is refused
before any edit, since there is no file to save). The worst crash leaves the manifest ahead of the fleet —
reported by `audit`, finished by any `apply` — never a revoked key the next `apply`
reinstalls. **Commit and push the manifest afterwards**: an `apply` run from a copy
without the edit grants the removed key again.

**The manifest lock file must be yours.** The lock sidecar
`.NAME.sshepherd-lock` must be a regular file owned by you or by the manifest's
owner. A symlink, FIFO or foreign-owned file is refused and never followed
(`lock manifest: PATH is a symlink; refusing to follow it — remove it and re-run`,
`… is not a regular file — remove it and re-run`,
`… is owned by uid U, not by you (uid V) or the manifest's owner — remove it and re-run`).
A save also keeps the manifest's group when the directory would hand new files
another group (BSD or setgid-directory inheritance). The same lock and rules cover
an in-place `adopt`/`import -o FILE --force` (see Output files).

**Plain `apply` re-checks the manifest.** Just before its first write, `apply`
re-reads the manifest; if a concurrent `revoke` (or anything else) changed it since
the plan was made, the run stops with nothing written (`exit 3`) instead of
reinstalling a revoked key. A manifest piped in (`--config /dev/stdin`,
`--config <(...)`) cannot be re-read, so the check is skipped for it.

**Refusals, not guesses.** A server is skipped — loudly, with a `REFUSED:` line, and
nothing changed (no file, backup or directory is created) — when:

- the manifest grants nobody but keys are installed (refusing to wipe);
- the manifest grants nobody, nothing is installed, but `~/.ssh/authorized_keys2` holds keys
  (`authorized_keys2 holds keys but the manifest grants none — refusing to wipe; remove it by hand`;
  `audit` reports the same server as drift, so both exit 1);
- the file contains unparseable lines (refusing to rewrite a file it could not fully
  read);
- the rendered file would exceed the 1 MiB the read path accepts
  (`rendered file is N bytes, over the 1048576-byte limit the read path accepts — refusing to write a file that could never be verified or audited`);
- a serial bump would push a rendered file over that limit: the whole run is withheld before the prompt, nothing saved or written, exit 1. Its message is `<server>: the serial bump to N would make the rendered file B bytes, over the L-byte limit the read path accepts — nothing saved or written (split the grant across accounts)`, and under `--json` it is `serial_bump.warning`;
- the target is a symlink, its directory is a symlink, or the file or directory is
  not owned by the login user (log in as the owning user — managing another user's
  file as `root` is refused);
- an ancestor directory — walked both as written and with symlinks resolved, up to
  the login user's home (or `/` for a path outside it), like sshd's `StrictModes` —
  is owned by anyone but the login user or root, or is group/other-writable;
- the file **changed since the plan was read**
  (`… changed since the plan was read — refusing to overwrite unreviewed content; re-run apply`);
- another apply holds the file's lock
  (`another apply is in progress on ~/.ssh/authorized_keys (lock held by ci-runner-3 pid 4121 for 3m12s); remove it only if no apply is running on ci-runner-3 (pid 4121): ssh -p 22 deploy@10.0.0.1 'p="${HOME:?}"/'\''.ssh/authorized_keys'\''; rm -f -- "$p.sshepherd.lock/owner"; rmdir -- "$p.sshepherd.lock"' (a killed write can also leave ~/.ssh/authorized_keys.sshepherd.tmp and ~/.ssh/authorized_keys.sshepherd.cas; the next write reclaims both)`).
  The refusal names who holds the lock and for how long (a lock with no record reports `an unknown owner (older sshepherd or killed shell)`) and prints the exact removal command. SSHepherd never removes a lock itself and has no flag to; check that no apply is running there first. A killed write can also leave `<path>.sshepherd.tmp` and `<path>.sshepherd.cas`; the next write reclaims both. Two applies
  racing for the lock never leave one behind. For a server behind bastions the removal command goes through them (`ssh -J jump@10.0.0.9:2222 -p 22 deploy@10.9.0.5 'p="${HOME:?}"/'\''.ssh/authorized_keys'\''; rm -f -- "$p.sshepherd.lock/owner"; rmdir -- "$p.sshepherd.lock"'`). When a hop or the server is not a plain word, no local command is printed: the text names the bastion to run it on (`on bastion "edge": ssh -p 22 deploy@10.9.0.5 'p="${HOME:?}"/'\''.ssh/authorized_keys'\''; rm -f -- "$p.sshepherd.lock/owner"; rmdir -- "$p.sshepherd.lock"'`).

**One guarded write per server.** Each write is a single remote script in one
session, which in order: refuses an unsafe path — walking the nearest existing
ancestor *before* creating any missing directory and the full path again after,
removing only the directories it created (never one that existed before, even through
a `..`) on any refusal or failure, so a refusal leaves nothing behind; takes
the per-file lock `<path>.sshepherd.lock`; uploads to `<path>.sshepherd.tmp` under
`umask 077`, checks the received byte count and flushes it to disk; then, in one
tight step, copies the current file aside, compares that copy with the plan's
snapshot (byte length plus POSIX `cksum`, or absent vs. present) so *what you
reviewed is what gets replaced* — a key another tool added during the upload refuses
the write (`changed since the plan was read`) instead of vanishing — keeps that same
copy as `.sshepherd.bak` (flushed too), and `mv`s the upload into place. Flushes are
per file (`dd conv=fsync`, never a global `sync`); the directory entry is not
flushed, so after a crash you see either the old or the new complete file. Readers
never see a half-written file. If the connection drops during the upload or the verify, SSHepherd opens one fresh connection, takes the file's lock and re-reads it. The render in place means the rename happened, so the run continues; the planned bytes mean `connection dropped before the rename; original untouched (re-checked under the lock)`; anything else, or a lock that never frees, is `connection dropped; the file is in an unknown state (previous version at <path>.sshepherd.bak) — run sshepherd audit`. If that fresh login is refused with an authentication error after the upload started, the server is reported `LOCKOUT — NOT RESTORED: connection dropped after the upload started and a fresh login offering the keys you hold was refused (…)` and the run exits `2`; the previous version is at `<path>.sshepherd.bak`. When the write was creating the file (nothing was there at plan time) there is no previous version, so the unknown-state text is `connection dropped; the file is in an unknown state (there was no previous file; the undo is deleting <path>) — run sshepherd audit` and the lockout text ends `the new file may lock you out; there was no previous file; the undo is deleting <path>`.

**Backups.** `<path>.sshepherd.bak` holds the previous version and is replaced by
every write that rewrites `authorized_keys`. A write that creates the file removes any older `.sshepherd.bak` after the absent check, so that name only ever holds the bytes the latest write replaced. A directory planted at the name fails the write (exit 1, file untouched); a refused write changes nothing. `.bak` is not rotated by a write that only moves `authorized_keys2` aside: `authorized_keys` is compared and left alone when it already matches. `<path>.sshepherd.orig` holds the pre-SSHepherd original: it is written
once, the first time an unmanaged file is replaced (flushed to disk before the rename,
like `.bak`), and never overwritten. The one-time `.sshepherd.orig` is taken only when the
file's first line is not a managed header — the exact `ParseHeader` grammar, decided on the
bytes the compare-and-swap just proved — use it to undo the first apply. A symlink planted at either name is never written through.

**`authorized_keys2`.** When phase 1 found a non-empty `~/.ssh/authorized_keys2`
(default path or an equivalent spelling), the plan shows
`disable ~/.ssh/authorized_keys2 → ~/.ssh/authorized_keys2.sshepherd.disabled` and the
write moves it aside after the verify and before the login probe — even when
`authorized_keys` itself already matches. A moved-aside copy is never overwritten: if `authorized_keys2.sshepherd.disabled` already exists, the copy is named `authorized_keys2.sshepherd.disabled.<UTC YYYYmmddTHHMMSSZ>` (plus `.<pid>` if that is taken too). The plan row always shows the base name. Copies accumulate; SSHepherd never deletes them. A server apply does not write keeps a hand-removal warning instead; a server the
manifest grants nobody whose `authorized_keys2` holds keys is refused (exit 1), never
written. If the move fails, the server is
reported `FAILED` (its `authorized_keys` was still written and verified). A plan that only moves `authorized_keys2` keeps every path refusal above: a symlinked or foreign-owned `authorized_keys`, or an unsafe ancestor, is `REFUSED:` and `authorized_keys2` is left in place. If its login check is refused, the report reads `lockout prevented — moved authorized_keys2 back (…); authorized_keys was not changed`. If the login check is refused and the copy cannot be moved back, on this kind of plan or after `authorized_keys` was restored, the server is `LOCKOUT — NOT RESTORED:` (`lockout_unrestored`) and the run exits `2`: a key whose `authorized_keys` line refuses this client (for example `from=`) may have been able to log in only through `authorized_keys2`. If the reply to the move is lost (the connection drops after the script started, the reply cannot be parsed, or the remote shell is killed by a signal) the move may have happened. After a rejected login check SSHepherd lists `authorized_keys2.sshepherd.disabled*`, over the write's one reconnect if needed, and moves back the single copy it finds. With `authorized_keys2` still in place, or no copy at all, there is nothing to move. If the listing fails or is not understood, more than one copy exists (the older ones are not this run's), or the move back fails, the server is `lockout_unrestored` and the run exits `2`; `lockout prevented` is never printed while the file's state is unknown. A keys2-only run that moved nothing says `authorized_keys2 was not moved aside and authorized_keys was not changed`. A move back whose copy has vanished is a failure, reported as `the disabled copy <name> is gone`.

**Verify, then prove you can still log in.** After the rename the file is re-read in
the same session and compared byte-exactly. Then SSHepherd opens a **fresh
connection offering only the surviving keys you hold**, in exactly the order every
later connection offers them (see Connection posture), so the probe proves the key
the next run logs in with; it no longer prefers `--identity` key files over agent
keys. It runs a probe command over it, so a surviving key whose line forces a `command=` fails
the probe just like a refused login. The check is sorted by how far it got. A login that never finished authentication proves nothing about the server: a dial or handshake failure is retried (up to 4 attempts, waits 0/2/5/10 s, all inside the 2-minute session budget), a locked or emptied agent once, and a host-key alarm not at all; then the new file is **kept** and the server reports `UNPROVEN: written and verified, but the login check could not reach the server after 4 attempts (…) — kept the new file; run sshepherd audit to confirm`, because undoing could reinstall a key the manifest removed. That is exit `1`, except that a login check stopped by a changed or `@revoked` host key, or a changed host key type, is exit `2`. A login that was refused (every surviving key you hold offered and refused, or `MaxAuthTries`), or anything that goes wrong after it succeeded (a forced `command=`, a session that will not open (given up after 10 s), a probe command that hangs past 15 s), restores the previous file (and a disabled `authorized_keys2`) over the still-open session: `lockout prevented — restored previous file (…)`. The restore takes the lock again, waits out a busy lock (1, 3 and 6 s, naming the lock's owner and age if it never frees) and refuses to replace a file that changed since this apply wrote it (a concurrent apply); over a dropped connection it is retried once over a fresh login, and a retry that finds the previous file already back counts as restored. If the restore fails or is refused, the message says so and names the `.bak` path. A restore that fails or is refused is reported `LOCKOUT — NOT RESTORED:` and is exit `2`, and so is an `authorized_keys2` that cannot be moved back after `authorized_keys` was restored: `restored previous file (…), but restoring authorized_keys2 failed (…)`. A rollback puts back the keys the plan removed; the `FAILED:` line names each one and marks those on the manifest's `revoked:` list, and a key on that list makes it exit `2`. In a run that mixes agent and `--identity` keys, after a passing login check one more login offers only the unrestricted key files; a failure there never undoes the write and only warns, on stderr as `warn: web-1: your --identity key /k/ci could not log in on its own (…); a headless run with only that key would fail` and in the JSON `warnings` array.

**Connection posture.** Key files and/or agent (see
[Authentication](authentication.md#authentication)), strict `known_hosts` with no TOFU, per-server and dial timeouts, and bounded fan-out (`--parallel`, default 32,
tuned from the fan-out benchmarks). `known_hosts` is parsed once per run. Host-key
algorithms are negotiated in the order `known_hosts` implies, so a host with an sshd
`HostCertificate` still works when its plain key is pinned; certificate algorithms
are offered only when a matching `@cert-authority` line exists.
A server presenting a different host key type than `known_hosts` records, or a certificate no `@cert-authority` line for this host vouches for, is an impersonation alarm (`host_key_type_changed`, exit `2`). Each server is offered only the keys the manifest grants there (`--offer-all-keys` turns the filter off; see [Key offering](authentication.md#key-offering)), which
also avoids sshd `MaxAuthTries` lockouts with many held keys,
in one order shared by audit, adopt, apply and the post-write probe: plain lines
first, then lines that may reject the login (`from=`, `expiry-time=`, `restrict`),
then forced `command=` lines, then certificate-only lines (`cert-authority`,
`principals=`); manifest order (protected keys first, then grant order) within each group.
A session therefore authenticates with an unrestricted key whenever one is held, so
a key that gains a forced `command=` cannot capture later runs. Remote commands always run under `/bin/sh`. Audit's posture check mirrors StrictModes.

**Failed logins and sshd penalties.** OpenSSH 9.8 and later turn on `PerSourcePenalties` by
default: after a few failed logins from one address, sshd drops every new connection from that
address for a while, healthy accounts included. A fleet with several accounts on one host, some
not yet holding your key, can trigger it. Behind a bastion, every target sees the bastion's
address. SSHepherd reports such a drop as `handshake` (exit `1`), never as a refused key, with
this hint: `the server closed the connection before its SSH banner: sshd's PerSourcePenalties may be refusing this address after failed logins (or MaxStartups, or a firewall); look for "drop connection ... penalty" in the server log, then fix the account whose login fails or add this address to PerSourcePenaltyExemptList`.
SSHepherd does not change its fan-out to avoid penalties.

**Bastions.** A server with `via:` is reached through its bastions (see
[Bastions](manifest.md#bastions-via)) with the same strict `known_hosts` on every hop: a missing,
changed or `@revoked` bastion host key refuses the dial before any key is offered to
the server behind it. Each target gets its own fresh connection to its bastion, never
pooled or shared, and timeouts and Ctrl-C reach the hop's socket, so a wedged bastion
cannot hang a run. At most 8 connections go through one bastion at a time; a write
holds two. Writes run in levels, dependents first and the deepest bastion last. The
plan refuses a managed bastion write unless the first surviving key you hold in offer
order may forward to every dependent, and the post-write login check on a bastion also
opens a forward to every dependent; a refused forward restores the file. A hop failure in the
login check is unproven, never a restore: the bastion failed, not the server's new
file, so the file is kept and the server reports `UNPROVEN` (exit 1, even for a
bastion host-key alarm).

**Output safety.** Terminal escapes from server-supplied text are stripped and
newlines collapsed, so a hostile server cannot forge report rows or a summary line.
Server-supplied text in error lines (remote stderr, disconnect or handshake text a
server sends while connecting, and the message of a rejected session channel) is further reduced to printable ASCII plus Latin
letters (anything else shows as `?`), collapsed to one line, and cut at 256
characters (`…(truncated)`).
