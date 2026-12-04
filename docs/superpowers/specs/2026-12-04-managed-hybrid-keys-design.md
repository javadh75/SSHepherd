# Managing hybrid SSH authorization keys

A server opts into managing OpenSSH ML-DSA-44/Ed25519 public keys with `manage_hybrid_keys: true`. The owner confirms the server's sshd supports this authorization format. An effective grant of a hybrid key requires opt-in on each destination, including destinations reached by wildcard, group, or an operator grant. A manifest may hold an ungranted hybrid key.

On an opted-in server, structurally valid hybrid keys participate in the existing desired/actual comparison, restrictions, preserve rules, revocation memory, adoption and rotation. Fingerprints cover the complete SSH wire blob. Rendering uses canonical base64 and the existing authorization options and comment policy. Malformed declarations prevent a full-file rewrite. Without opt-in, valid declarations retain the inventory diagnostic and apply refuses the file.

Parsing public material confers no signing or verification capability. Recovery and post-write login checks continue to require credentials usable by the actual transport. Per-server management of authorization keys is independent of transport key exchange and host authentication.
