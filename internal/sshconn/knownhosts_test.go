package sshconn

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/javadh75/SSHepherd/internal/sshconn/sshtest"
	"github.com/javadh75/SSHepherd/internal/testkeys"
)

func authorizedLine(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func rsaPub(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	return sshtest.Signer(t, priv).PublicKey()
}

func TestHostKeyAlgorithms(t *testing.T) {
	ed := sshtest.Signer(t, sshtest.Key(40)).PublicKey()
	ec := ecdsaSigner(t).PublicKey()
	rsa := rsaPub(t)
	ca := sshtest.Signer(t, sshtest.Key(50)).PublicKey()
	const addr = "web.example.com:22"
	const other = "db.example.org:22"
	line := func(host string, k ssh.PublicKey) string {
		return knownhosts.Line([]string{host}, k)
	}
	tests := []struct {
		name      string
		lines     []string
		addr      string
		wantFirst []string // exact prefix
		wantNil   bool
		certs     bool
	}{
		{name: "unknown host keeps x/crypto defaults", lines: []string{line(other, ed)}, addr: addr, wantNil: true},
		{name: "ed25519 recorded goes first", lines: []string{line(addr, ed)}, addr: addr,
			wantFirst: []string{ssh.KeyAlgoED25519}},
		{name: "ssh-rsa maps to the SHA-2 signatures too", lines: []string{line(addr, rsa)}, addr: addr,
			wantFirst: []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}},
		{name: "several recorded types in strength order", lines: []string{line(addr, rsa), line(addr, ec)}, addr: addr,
			wantFirst: []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}},
		{name: "non-default port entries match", lines: []string{line("web.example.com:2222", ec)}, addr: "web.example.com:2222",
			wantFirst: []string{ssh.KeyAlgoECDSA256}},
		{name: "matching CA puts certificates first", addr: addr, certs: true,
			lines:     []string{"@cert-authority *.example.com " + authorizedLine(ca), line(addr, ed)},
			wantFirst: []string{certHostKeyAlgos[0]}},
		{name: "non-matching CA offers no certificates", addr: addr,
			lines:     []string{"@cert-authority *.example.org " + authorizedLine(ca), line(addr, ed)},
			wantFirst: []string{ssh.KeyAlgoED25519}},
		{name: "negated CA pattern offers no certificates", addr: addr,
			lines:     []string{"@cert-authority *.example.com,!web.example.com " + authorizedLine(ca), line(addr, ed)},
			wantFirst: []string{ssh.KeyAlgoED25519}},
		{name: "hashed host entries match", addr: addr,
			lines:     []string{knownhosts.HashHostname(knownhosts.Normalize(addr)) + " " + authorizedLine(ec)},
			wantFirst: []string{ssh.KeyAlgoECDSA256}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kh, err := LoadKnownHosts(sshtest.KnownHostsFile(t, tt.lines...))
			if err != nil {
				t.Fatalf("LoadKnownHosts: %v", err)
			}
			got := kh.HostKeyAlgorithms(tt.addr)
			if tt.wantNil {
				if got != nil {
					t.Errorf("algos = %v, want nil", got)
				}
				return
			}
			if len(got) < len(tt.wantFirst) || !slices.Equal(got[:len(tt.wantFirst)], tt.wantFirst) {
				t.Errorf("algos = %v, want prefix %v", got, tt.wantFirst)
			}
			hasCert := slices.ContainsFunc(got, func(a string) bool { return strings.Contains(a, "-cert-") || strings.HasSuffix(a, "-cert") })
			if hasCert != tt.certs {
				t.Errorf("certificate algorithms offered = %v, want %v (%v)", hasCert, tt.certs, got)
			}
			// Every plain algorithm stays available after the preferred ones.
			for _, a := range plainHostKeyAlgos {
				if !slices.Contains(got, a) {
					t.Errorf("algos %v lack %s", got, a)
				}
			}
		})
	}
}

func TestLoadKnownHostsErrors(t *testing.T) {
	if _, err := LoadKnownHosts("/nonexistent/known_hosts"); err == nil || !strings.Contains(err.Error(), "load known_hosts") {
		t.Errorf("err = %v, want a labeled load error", err)
	}
	bad := sshtest.KnownHostsFile(t, "host ssh-ed25519 not-base64!")
	if _, err := LoadKnownHosts(bad); err == nil {
		t.Error("malformed known_hosts loaded without error")
	}
}

// TestHybridHostPin requires native signature verification before advertising a
// composite host key. A public-key inventory entry cannot establish host trust.
func TestHybridHostPin(t *testing.T) {
	const hybrid = "ssh-mldsa44-ed25519"
	const address = "hybrid.example.org:22"
	line := testkeys.HybridLine()
	path := sshtest.KnownHostsFile(t, "hybrid.example.org "+line)
	kh, err := LoadKnownHosts(path)
	if !slices.Contains(ssh.SupportedAlgorithms().HostKeys, hybrid) {
		if err == nil || slices.Contains(plainHostKeyAlgos, hybrid) {
			t.Fatal("accepted or offered a hybrid pin without a native host verifier")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if algs := kh.HostKeyAlgorithms(address); len(algs) == 0 || algs[0] != hybrid {
		t.Fatalf("pinned hybrid is not preferred: %v", algs)
	}
}

func TestKnownHostsTrustRoles(t *testing.T) {
	ca := sshtest.Signer(t, sshtest.Key(50))
	host := sshtest.Signer(t, sshtest.Key(51))
	cert := &ssh.Certificate{Key: host.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"web.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	const address = "web.example:22"
	caLine := "@cert-authority *.example " + authorizedLine(ca.PublicKey())
	pin := func(pattern string, key ssh.PublicKey) string { return pattern + " " + authorizedLine(key) }
	for _, tc := range []struct {
		name           string
		lines          []string
		key            ssh.PublicKey
		addr           string
		trust, revoked bool
	}{
		{"authority signs host certificate", []string{caLine}, cert, address, true, false},
		{"certificate principal restricted", []string{caLine}, cert, "other.example:22", false, false},
		{"authority alone for certificate use", []string{caLine}, ca.PublicKey(), address, false, false},
		{"same material pinned on another host", []string{caLine, pin("other.example", ca.PublicKey())}, ca.PublicKey(), address, false, false},
		{"separate matching pin", []string{caLine, pin("web.example", ca.PublicKey())}, ca.PublicKey(), address, true, false},
		{"plain pin beside authority", []string{caLine, pin("web.example", host.PublicKey())}, host.PublicKey(), address, true, false},
		{"global revocation overrides explicit pin", []string{pin("web.example", host.PublicKey()), pin("@revoked other.example", host.PublicKey())}, host.PublicKey(), address, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := LoadKnownHosts(sshtest.KnownHostsFile(t, tc.lines...))
			if err != nil {
				t.Fatal(err)
			}
			err = k.callback(tc.addr, &net.TCPAddr{}, tc.key)
			var revoked *knownhosts.RevokedError
			if (err == nil) != tc.trust || errors.As(err, &revoked) != tc.revoked {
				t.Fatalf("verification: %v", err)
			}
		})
	}
}

func TestKnownHostsPatternAgreement(t *testing.T) {
	key := sshtest.Signer(t, sshtest.Key(42)).PublicKey()
	addresses := []string{"web:22", "web1:22", "web2:22", "web10:22", "web1:2222", "WEB1:22", "db:22", "[::1]:22", "[::1]:2222"}
	patterns := []string{"web", "web?", "web*", "web**,db", "web*,!web2", "[web?]:2222", "::1", "[::1]:2222", knownhosts.HashHostname("web1"), knownhosts.HashHostname("[::1]:2222")}
	for _, pattern := range patterns {
		path := sshtest.KnownHostsFile(t, pattern+" "+authorizedLine(key))
		k, err := LoadKnownHosts(path)
		if err != nil {
			t.Fatal(err)
		}
		reference, err := knownhosts.New(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range addresses {
			remote := &net.TCPAddr{}
			got, want := k.callback(addr, remote, key), reference(addr, remote, key)
			if (got == nil) != (want == nil) {
				t.Errorf("pattern %q address %q: got %v, upstream %v", pattern, addr, got, want)
			}
		}
	}
}

func TestKnownHostsRefusesInvalidMixedFile(t *testing.T) {
	key := authorizedLine(sshtest.Signer(t, sshtest.Key(42)).PublicKey())
	for _, invalid := range []string{"@revoked * ssh-ed25519 invalid", "@other * " + key, "@cert-authority @revoked " + key, "[bad:2222 " + key, "! " + key, "|1|abc|bad " + key, "web " + testkeys.DSALine(t, 1)} {
		if _, err := LoadKnownHosts(sshtest.KnownHostsFile(t, "web "+key, invalid)); err == nil || !strings.Contains(err.Error(), ":2:") {
			t.Errorf("invalid second line accepted or unlocated: %v", err)
		}
	}
}
