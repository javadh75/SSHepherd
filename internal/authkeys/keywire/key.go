// Package keywire provides OpenSSH inventory fingerprints and a reader for
// historical ssh-dss public records after DSA's removal from x/crypto.
package keywire

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// DSA is inventory data. It cannot sign or verify messages.
type DSA struct{ blob []byte }

// Type returns the RFC 4253 DSA algorithm name.
func (k DSA) Type() string { return "ssh-dss" }

// Marshal returns the canonical SSH public key blob.
func (k DSA) Marshal() []byte { return k.blob }

// ParseDSA checks the RFC 4253 public key using the legacy reader's size and range
// restrictions. Marshal returns canonical mpints for OpenSSH fingerprints.
func ParseDSA(blob []byte) (DSA, error) {
	var w struct {
		Name       string
		P, Q, G, Y *big.Int
	}
	if ssh.Unmarshal(blob, &w) != nil || w.Name != "ssh-dss" ||
		w.P.BitLen() != 1024 || w.Q.BitLen() != 160 || w.Q.Sign() <= 0 ||
		w.G.Sign() <= 0 || w.G.Cmp(w.P) >= 0 || w.Y.Sign() <= 0 || w.Y.Cmp(w.P) >= 0 {
		return DSA{}, errors.New("invalid legacy ssh-dss public key")
	}
	return DSA{blob: ssh.Marshal(w)}, nil
}

// Fingerprint returns the OpenSSH fingerprint of a canonical SSH public key blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
