# SSH hybrid key management and rotation

1. Add per-server opt-ins for strict hybrid key exchange and hybrid authorized-key management. Preserve both policies in manifest edits and surface their loss on fresh imports.
2. Carry strict session policy into every handshake on a protected route, including fresh write and recovery connections. Report the negotiated host signature algorithm alongside the exchange.
3. Use the OpenSSH wire-format public record for opted-in grants, audit, adoption, import, rendering, rotation and revocation. Malformed records block a full-file rewrite. A parsed public record alone cannot count as an operator credential.
4. Complete a staged rotation by verifying a fresh login using only the replacement at each affected destination. Verify the account can run commands and a bastion can still forward before saving retirement.
5. Verify signing through a genuine OpenSSH agent and strict host authentication with immutable pins. Check native file and host signature support against the linked SSH library and verify with OpenSSH 10.6p2. Keep upstream cryptography adoption separate from fleet policy.
6. Exercise mixed routes, failed proof with another usable key, enabled and inventory-only destinations, valid and malformed records, and preserved restore/revocation behavior. Run the quality gate, integration tests and parser fuzzing.
