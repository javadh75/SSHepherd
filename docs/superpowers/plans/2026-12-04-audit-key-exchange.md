# Audit SSH key exchange

Record the initial negotiated key exchange after each authenticated SSH handshake. SSH chooses this separately for each tunnel and destination. Use the existing connection. A second probe could negotiate something different. This is inventory only.

- In `internal/sshconn`, `internal/sshread` and `internal/fleet`, carry ordered observations from the native SSH handshake through the fleet read result. Retain authenticated hops when a later hop, remote read or posture probe fails. Do not independently dial jump-only entries.
- In `internal/audit`, report the configured route in audit text and additive JSON. Label an unobserved endpoint unknown. Distinguish known classical exchanges from the ML-KEM/X25519 hybrid. Preserve compliance, exit status and host verification.
- In the reader, audit renderer and CLI tests, exercise direct and mixed bastion handshakes, partial failures and report formatting. Update operator documentation with captured output and run the repository checks.
