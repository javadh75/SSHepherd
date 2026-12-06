package authkeys

import (
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// hybridFingerprint is an inventory identifier carried by an unsupported-key
// error. Its error text remains the same for every declaration.
type hybridFingerprint string

func (hybridFingerprint) Error() string { return ErrUnsupportedHybridKey.Error() }
func (hybridFingerprint) Unwrap() error { return ErrUnsupportedHybridKey }

// HybridFingerprint returns the OpenSSH SHA256 fingerprint when the declared
// hybrid key has the expected wire format. Other parse errors return "".
func (e ParseError) HybridFingerprint() string {
	var fp hybridFingerprint
	if errors.As(e.Err, &fp) {
		return string(fp)
	}
	return ""
}

var errMalformedHybrid = errors.New("malformed " + HybridKeyType + " public key material")

// OpenSSH encodes the type and the 1344-byte composite public key as two
// length-prefixed strings. Cap the base64 field before asking the native
// parser to validate the key, including its declared algorithm.
const hybridBlobSize = 4 + len(HybridKeyType) + 4 + 1312 + 32

func parseHybrid(field string, manage bool) (ssh.PublicKey, error) {
	invalid := ErrUnsupportedHybridKey
	if manage {
		invalid = errMalformedHybrid
	}
	var encoded [(hybridBlobSize + 2) / 3 * 4]byte
	// Ignore the same in-field whitespace as decodeKeyField. Bound storage
	// even when malformed remote input contains a very large key field.
	n := 0
	for i := range len(field) {
		if strings.IndexByte(keyFieldSpace, field[i]) >= 0 {
			continue
		}
		if n == len(encoded) {
			return nil, invalid
		}
		encoded[n] = field[i]
		n++
	}
	if n != len(encoded) {
		return nil, invalid
	}
	var blob [len(encoded) / 4 * 3]byte
	decoded, err := base64.StdEncoding.Strict().Decode(blob[:], encoded[:])
	if err != nil || decoded != hybridBlobSize {
		return nil, invalid
	}
	pub, err := ssh.ParsePublicKey(blob[:decoded])
	if err != nil || pub.Type() != HybridKeyType {
		return nil, invalid
	}
	if !manage {
		return nil, hybridFingerprint(ssh.FingerprintSHA256(pub))
	}
	return pub, nil
}
