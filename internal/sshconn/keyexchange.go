package sshconn

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/javadh75/SSHepherd/internal/config"
	"github.com/javadh75/SSHepherd/internal/fleet"
)

// ConnectObserved records the initial exchange of each authenticated connection,
// including successful bastions on a failed route. Unreached legs remain unknown.
func (d *Dialer) ConnectObserved(ctx context.Context, srv config.Server) (*Conn, []fleet.KeyExchange, error) {
	var exchanges []fleet.KeyExchange
	// ConnectWith authenticates synchronously, outermost bastion first.
	record := func(exchange fleet.KeyExchange) { exchanges = append(exchanges, exchange) }
	conn, err := d.ConnectWith(ctx, srv, ConnectOptions{observe: record})
	if err != nil {
		route := append(d.Route(srv), srv)
		// An unresolved via is still an explicitly named endpoint.
		if missing := route[0].Via; missing != "" {
			route = append([]config.Server{{Name: missing}}, route...)
		}
		for i := len(exchanges); i < len(route); i++ {
			exchanges = append(exchanges, fleet.KeyExchange{Server: route[i].Name, Protection: "unknown"})
		}
	}
	return conn, exchanges, err
}

func negotiatedKeyExchange(server string, conn ssh.ConnMetadata) fleet.KeyExchange {
	var algorithms ssh.NegotiatedAlgorithms
	if meta, ok := conn.(ssh.AlgorithmsConnMetadata); ok {
		algorithms = meta.Algorithms()
	}
	return fleet.KeyExchange{
		Server: server, Algorithm: algorithms.KeyExchange, Protection: keyExchangeProtection(algorithms.KeyExchange),
		HostKeyAlgorithm: algorithms.HostKey,
	}
}

func keyExchangeProtection(algorithm string) string {
	switch algorithm {
	case ssh.KeyExchangeMLKEM768X25519:
		return "hybrid"
	case ssh.KeyExchangeCurve25519, "curve25519-sha256@libssh.org",
		ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521,
		ssh.KeyExchangeDH14SHA256, ssh.KeyExchangeDH16SHA512, ssh.KeyExchangeDHGEXSHA256,
		ssh.InsecureKeyExchangeDH1SHA1, ssh.InsecureKeyExchangeDH14SHA1, ssh.InsecureKeyExchangeDHGEXSHA1:
		return "classical"
	default:
		return "unknown"
	}
}

func keyExchangeConfig(required bool) ssh.Config {
	if required {
		return ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}}
	}
	return ssh.Config{}
}

// keyExchangeError identifies a policy mismatch without relabeling unrelated
// handshake errors, including an incompatible host-key signature algorithm.
func keyExchangeError(required bool, err error) error {
	var mismatch *ssh.AlgorithmNegotiationError
	if required && errors.As(err, &mismatch) && mismatch.What == "key exchange" {
		return fmt.Errorf("require_hybrid_kex requires %s: %w", ssh.KeyExchangeMLKEM768X25519, err)
	}
	return err
}
