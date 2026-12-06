package keywire

import (
	"bytes"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"

	"github.com/javadh75/SSHepherd/internal/testkeys"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestDSAInventoryFingerprint(t *testing.T) {
	_, encoded, _ := strings.Cut(testkeys.DSALine(t, 9), " ")
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseDSA(blob)
	if err != nil || key.Type() != "ssh-dss" || !bytes.Equal(blob, key.Marshal()) {
		t.Fatalf("unexpected inventory key: %v", err)
	}
	if got := Fingerprint(key.Marshal()); got != "SHA256:YZFEkCkAoFjgWoSu+an7bMHV4iCevBYC1mAHtZLOvtQ" {
		t.Fatalf("inventory fingerprint changed: %s", got)
	}

	var params struct {
		Name       string
		P, Q, G, Y *big.Int
	}
	if err := ssh.Unmarshal(blob, &params); err != nil {
		t.Fatal(err)
	}
	params.Q.Neg(params.Q)
	if _, err := ParseDSA(ssh.Marshal(params)); err == nil {
		t.Fatal("accepted a negative DSA subgroup order")
	}
}
