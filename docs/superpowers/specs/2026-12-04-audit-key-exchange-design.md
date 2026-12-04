# Negotiated SSH key exchange in audit

Operators need to know which connections fall back to classical key exchange during a fleet audit. SSHepherd uses a native Go SSH client. Its preferred algorithm combines ML-KEM-768 with X25519, but a server can negotiate a different algorithm. OpenSSH client settings and server version strings cannot establish what this client negotiated.

Report each endpoint of an audited route in connection order, with the manifest server name, the initial negotiated algorithm when known, and its protection classification. Report authenticated hops even if the next hop or the subsequent remote read fails. A jump-only server appears as a hop of each route that traverses it. Its own skipped audit entry makes no connection.

Use metadata from the existing authenticated handshake. Keep observations local to the individual read so concurrent routes through one bastion can report different results. Add the observations to human-readable and schema-1 JSON output. Access compliance and monitoring exits continue to describe the existing audit findings. This feature observes session key exchange; user and host signature migration and enforcement are separate features.
