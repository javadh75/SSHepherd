## Upgrade notes

**SSH host authentication.** A host CA pin authorizes certificates for matching hosts. A server presenting a plain key must match a plain pin. Host certificates must list the requested hostname among their principals. Reissue certificates that use an empty principals list before rolling out the upgrade. Deployments serving the CA key itself as a host identity should provision a dedicated host key and verify it out of band.

**Hybrid login.** The CLI uses the released Go SSH library to authenticate with OpenSSH hybrid private-key files and to verify pinned hybrid host keys. Enabling hybrid key management remains a per-server decision.

**Legacy DSA.** Plain `ssh-dss` entries in managed `authorized_keys` files remain visible for inventory and revocation. An unsupported DSA certificate entry blocks rewriting that file. The SSH transport rejects DSA host keys. If your `known_hosts` includes old DSA records, prepare a trust file with independently verified supported pins and preserve applicable CA and revocation records before switching `--known-hosts`.

**Weak keys are now policy conflicts.** A DSA key, or an RSA key under 2048 bits, that a
manifest grants on at least one server is no longer accepted silently:

- `audit` reports every server that grants it as critical, so a scheduled `audit` that
  passed before now exits `2`.
- `apply` refuses those servers (exit `1`) and writes the rest of the fleet. A write that
  grants nothing and only removes keys still proceeds.
- `validate` exits `3`.
- A command that saves the manifest refuses a save that would **add** a weak key (exit `3`,
  nothing saved). Every other save goes through. `adopt` and `import` skip a weak key they
  find, with a warning.
- The manifest still loads. A weak key granted on no server is only a warning.

Fix it by replacing or removing the key: `sshepherd rotate USER --old KEY --new NEWKEY` or
`sshepherd revoke --key KEY`. Both always save, even while the manifest holds a weak key.
OpenSSH 9.8 and later build sshd without DSA by default, so a DSA key usually could not log in
on a current server anyway.
