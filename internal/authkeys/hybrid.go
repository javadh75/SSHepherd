package authkeys

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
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

// publicMaterial is the data needed to inventory and render an authorization
// entry. It has no signing or signature verification methods.
type publicMaterial interface {
	Type() string
	Marshal() []byte
}

type hybridPublicBlob []byte

func (hybridPublicBlob) Type() string      { return HybridKeyType }
func (b hybridPublicBlob) Marshal() []byte { return b }

func fingerprintOf(pub publicMaterial) string {
	sum := sha256.Sum256(pub.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

var errMalformedHybrid = errors.New("malformed " + HybridKeyType + " public key material")

const (
	hybridRawKeySize = 1312 + 32 // ML-DSA-44 and Ed25519
	hybridKeyOffset  = 4 + len(HybridKeyType)
	hybridBlobSize   = hybridKeyOffset + 4 + hybridRawKeySize
)

// ValidHybridPublicBlob checks an OpenSSH ML-DSA-44/Ed25519 wire key's
// framing and component lengths before inventorying it or offering it via an agent.
func ValidHybridPublicBlob(blob []byte) bool {
	return len(blob) == hybridBlobSize &&
		binary.BigEndian.Uint32(blob[:4]) == uint32(len(HybridKeyType)) &&
		string(blob[4:hybridKeyOffset]) == HybridKeyType &&
		binary.BigEndian.Uint32(blob[hybridKeyOffset:hybridKeyOffset+4]) == hybridRawKeySize
}

// OpenSSH serializes the type and concatenated public keys as two SSH
// strings, each with a four-byte length. Hash the entire blob, as ssh-keygen
// does. This checks wire framing and lengths, not the validity of a signer.
func parseHybrid(field string, manage bool) (publicMaterial, error) {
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
	var blob [hybridBlobSize]byte
	decoded, err := base64.StdEncoding.Strict().Decode(blob[:], encoded[:])
	if err != nil || decoded != len(blob) {
		return nil, invalid
	}
	if !ValidHybridPublicBlob(blob[:]) {
		return nil, invalid
	}
	pub := hybridPublicBlob(blob[:])
	if !manage {
		return nil, hybridFingerprint(fingerprintOf(pub))
	}
	return pub, nil
}
