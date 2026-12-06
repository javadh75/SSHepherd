package sshconn

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"

	//nolint:depguard // OpenSSH hashed hosts require HMAC-SHA1.
	"crypto/sha1" // #nosec G505 -- OpenSSH hashed host-name lookup only.

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/javadh75/SSHepherd/internal/sshcfg"
)

// KnownHosts is one parsed snapshot of a known_hosts file, loaded once per
// run and shared by the preflight and every connection (the parsed database
// is read-only, so concurrent use is safe). One snapshot means every server
// in a run is judged against the same trust store, even if known_hosts is
// edited mid-run.
type KnownHosts struct {
	Path     string
	callback ssh.HostKeyCallback
	entries  []hostEntry
	caLines  map[int]bool
	revoked  map[string]knownhosts.KnownKey
}

type hostEntry struct {
	known        knownhosts.KnownKey
	authority    bool
	patterns     []hostPattern
	salt, digest []byte
}

type hostPattern struct {
	host, port string
	negated    bool
}

// LoadKnownHosts reads a single snapshot. Every non-comment line must parse,
// including revocations. Keep CA and plain pin roles attached to their lines.
func LoadKnownHosts(path string) (*KnownHosts, error) {
	f, err := os.Open(path) // #nosec G304 -- user-selected known_hosts
	if err != nil {
		return nil, fmt.Errorf("load known_hosts %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	k := &KnownHosts{Path: path, caLines: make(map[int]bool), revoked: make(map[string]knownhosts.KnownKey)}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := bytes.Trim(scanner.Bytes(), " \t")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if err := k.addLine(n, line); err != nil {
			return nil, fmt.Errorf("load known_hosts %s:%d: %w", path, n, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("load known_hosts %s: %w", path, err)
	}
	checker := ssh.CertChecker{
		IsHostAuthority: func(key ssh.PublicKey, addr string) bool { return key != nil && k.matchAuthority(addr, key) },
		IsRevoked:       func(cert *ssh.Certificate) bool { return k.revokedCertPart(cert) != "" },
		HostKeyFallback: k.checkPlain,
	}
	k.callback = checker.CheckHostKey
	return k, nil
}

func (k *KnownHosts) addLine(n int, line []byte) error {
	marker, hosts, key, _, _, err := ssh.ParseKnownHosts(line)
	if err != nil {
		return fmt.Errorf("parse key: %w", err)
	}
	if (line[0] == '@' || marker != "") && marker != "cert-authority" && marker != "revoked" {
		return fmt.Errorf("unexpected marker @%s", marker)
	}
	entry := hostEntry{
		known:     knownhosts.KnownKey{Filename: k.Path, Line: n, Key: key},
		authority: marker == "cert-authority",
	}
	if err := entry.parseHosts(hosts); err != nil {
		return err
	}
	if marker == "revoked" {
		k.revoked[string(plainKey(key).Marshal())] = entry.known
		return nil
	}
	k.entries = append(k.entries, entry)
	if entry.authority {
		k.caLines[n] = true
	}
	return nil
}

func (e *hostEntry) parseHosts(hosts []string) error {
	for _, raw := range hosts {
		pattern, neg := strings.CutPrefix(raw, "!")
		if pattern == "" || strings.HasPrefix(pattern, "@") {
			return fmt.Errorf("invalid host pattern %q", raw)
		}
		if strings.HasPrefix(pattern, "|") {
			if len(hosts) != 1 || neg {
				return fmt.Errorf("hashed host must stand alone")
			}
			return e.parseHashedHost(pattern)
		}
		host, port, err := net.SplitHostPort(pattern)
		if err != nil {
			if strings.HasPrefix(pattern, "[") {
				return fmt.Errorf("invalid bracketed host pattern: %w", err)
			}
			host, port = pattern, "22"
		}
		if host == "" || port == "" {
			return fmt.Errorf("invalid host pattern %q", raw)
		}
		// x/crypto/knownhosts requires a trailing star to match a nonempty suffix.
		if strings.HasSuffix(host, "*") {
			host = strings.TrimRight(host, "*") + "?*"
		}
		e.patterns = append(e.patterns, hostPattern{host: host, port: port, negated: neg})
	}
	return nil
}

func (e *hostEntry) parseHashedHost(pattern string) error {
	fields := strings.Split(pattern, "|")
	if len(fields) != 4 || fields[1] != "1" {
		return fmt.Errorf("invalid hashed host pattern")
	}
	var err error
	e.salt, err = base64.StdEncoding.DecodeString(fields[2])
	if err != nil || len(e.salt) != sha1.Size {
		return fmt.Errorf("invalid hashed host salt")
	}
	e.digest, err = base64.StdEncoding.DecodeString(fields[3])
	if err != nil || len(e.digest) != sha1.Size {
		return fmt.Errorf("invalid hashed host digest")
	}
	return nil
}

func (e *hostEntry) matches(host, port string) bool {
	if e.digest != nil {
		mac := hmac.New(sha1.New, e.salt) // #nosec G401 -- OpenSSH hashed host-name format.
		mac.Write([]byte(knownhosts.Normalize(net.JoinHostPort(host, port))))
		return hmac.Equal(mac.Sum(nil), e.digest)
	}
	matched := false
	for _, p := range e.patterns {
		if p.port == port && sshcfg.MatchHostGlob(p.host, host) {
			if p.negated {
				return false
			}
			matched = true
		}
	}
	return matched
}

func (k *KnownHosts) checkPlain(addr string, remote net.Addr, key ssh.PublicKey) error {
	blob := key.Marshal()
	if revoked, ok := k.revoked[string(blob)]; ok {
		return &knownhosts.RevokedError{Revoked: revoked}
	}
	if addr == "" {
		addr = remote.String()
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid host address: %w", err)
	}
	missing := &knownhosts.KeyError{}
	for _, entry := range k.entries {
		if !entry.matches(host, port) {
			continue
		}
		if !entry.authority && bytes.Equal(entry.known.Key.Marshal(), blob) {
			return nil
		}
		missing.Want = append(missing.Want, entry.known)
	}
	return missing
}

func (k *KnownHosts) matchAuthority(addr string, key ssh.PublicKey) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	for _, entry := range k.entries {
		if entry.authority && entry.matches(host, port) && (key == nil || bytes.Equal(entry.known.Key.Marshal(), key.Marshal())) {
			return true
		}
	}
	return false
}

// Host-key algorithm preference tables. Plain algorithms are ordered by
// strength; certificate algorithms are offered only to hosts a matching
// @cert-authority line vouches for. DSA is omitted (x/crypto marks it
// insecure and OpenSSH no longer ships it).
var (
	plainHostKeyAlgos = preferNativeHostKey(ssh.KeyAlgoMLDSA44Ed25519, []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
	})
	certHostKeyAlgos = preferNativeHostKey(ssh.CertAlgoMLDSA44Ed25519, []string{
		ssh.CertAlgoED25519v01,
		ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSAv01,
	})
)

// The SSH library must be able to verify signatures for an algorithm we offer.
// Its supported set also reflects the active build's cryptographic restrictions.
func preferNativeHostKey(algorithm string, others []string) []string {
	if slices.Contains(ssh.SupportedAlgorithms().HostKeys, algorithm) {
		return append([]string{algorithm}, others...)
	}
	return others
}

// algosForKeyType maps a recorded key type to the signature algorithms that
// verify against it: an ssh-rsa key is served as rsa-sha2-512/256 too.
func algosForKeyType(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	if slices.Contains(plainHostKeyAlgos, keyType) {
		return []string{keyType}
	}
	return nil
}

// noAuthorityPrefix is x/crypto CertChecker's verdict when no authority
// vouches for a certificate's signer at an address.
const noAuthorityPrefix = "ssh: no authorities for hostname"

// HostKeyAlgorithms derives the ClientConfig.HostKeyAlgorithms for addr
// (host:port, exactly as handed to ssh.NewClientConn), the way OpenSSH
// orders them from known_hosts: certificate algorithms first, and only when
// a matching @cert-authority line exists; then the algorithms for the key
// types recorded for this host; then the remaining plain algorithms, so a
// host that lost its recorded type still fails as a diagnosable key-type
// mismatch rather than a bare negotiation error. A host with no entries at
// all gets nil (x/crypto's defaults) so verification can name the presented
// key in its "not in known_hosts" hint.
//
// Without this, x/crypto's default order (certificates first, ed25519 last)
// makes a host serving an sshd HostCertificate fail with "no authorities"
// even though its plain key is pinned, and an ed25519-pinned host that also
// serves ECDSA fail as an unrecorded type.
func (k *KnownHosts) HostKeyAlgorithms(addr string) []string {
	recorded := k.recordedTypes(addr)
	hasCA := k.authorityMatches(addr)
	if len(recorded) == 0 && !hasCA {
		return nil
	}
	var algos []string
	if hasCA {
		algos = append(algos, certHostKeyAlgos...)
	}
	for _, alg := range plainHostKeyAlgos {
		for _, t := range recorded {
			if slices.Contains(algosForKeyType(t), alg) && !slices.Contains(algos, alg) {
				algos = append(algos, alg)
			}
		}
	}
	for _, alg := range plainHostKeyAlgos {
		if !slices.Contains(algos, alg) {
			algos = append(algos, alg)
		}
	}
	return algos
}

// recordedTypes lists the plain key types known_hosts records for addr.
func (k *KnownHosts) recordedTypes(addr string) []string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	var types []string
	for _, e := range k.entries {
		if !e.authority && e.matches(host, port) && !slices.Contains(types, e.known.Key.Type()) {
			types = append(types, e.known.Key.Type())
		}
	}
	return types
}

// revokedCertPart names what of a presented host certificate an @revoked
// line marks: "CA" for its signing key, "key" for the key it certifies, ""
// for neither or for a presented key that is no certificate. x/crypto
// refuses such a certificate with plain text ("certificate serial N
// revoked"), not a RevokedError, and a revoked CA whose @cert-authority
// line is gone fails earlier as "no authorities"; this reads the snapshot
// instead of either text. Keys compare as knownhosts compares them: a
// certificate by the key it certifies.
func (k *KnownHosts) revokedCertPart(presented ssh.PublicKey) string {
	cert, ok := presented.(*ssh.Certificate)
	switch {
	case !ok:
		return ""
	case k.isRevoked(cert.SignatureKey):
		return "CA"
	case k.isRevoked(cert.Key):
		return "key"
	}
	return ""
}

// isRevoked reports whether an @revoked line names key (a plain key: a
// certificate's SignatureKey or Key). An @revoked line holding a
// certificate revokes the key it certifies, as in knownhosts.
func (k *KnownHosts) isRevoked(key ssh.PublicKey) bool {
	_, ok := k.revoked[string(key.Marshal())]
	return ok
}

// plainKey is key, or for a certificate the key it certifies.
func plainKey(key ssh.PublicKey) ssh.PublicKey {
	if cert, ok := key.(*ssh.Certificate); ok {
		return cert.Key
	}
	return key
}

// authorityMatches reports whether any @cert-authority line applies to addr.
func (k *KnownHosts) authorityMatches(addr string) bool {
	return k.matchAuthority(addr, nil)
}
