package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/javadh75/SSHepherd/internal/authkeys"
	"github.com/javadh75/SSHepherd/internal/testkeys"
)

// The transported credential is the operator's classical key. The adopted
// key is public material for a different user, including its forced command.
func TestManagedHybridLifecycleHermetic(t *testing.T) {
	const fp = "SHA256:PwdCORll4fc1VZuqA0RN3k0MLS16G7vc0KffRBzIiHw"
	hosts, kh, _ := editFleet(t, []byte{1}, "web")
	host := hosts["web"]
	line := `restrict,command="echo hello world" ` + testkeys.HybridLine()
	host.install(t, []byte{1}, line)
	cfg := writeConfig(t, fmt.Sprintf("users: [{name: op, operator: true, keys: [%q]}]\nservers: [{name: web, host: 127.0.0.1, port: %d, user: deploy, manage_hybrid_keys: true}]", testkeys.Line(t, 1), host.srv.Port))
	cli := func(wantCode int, args ...string) string {
		t.Helper()
		var out, log bytes.Buffer
		if code := run(append(args, "--config", cfg, "--known-hosts", kh), &out, &log); code != wantCode {
			t.Fatalf("%s exit %d, want %d\n%s\n%s", args[0], code, wantCode, &out, &log)
		}
		return out.String()
	}
	adopted := filepath.Join(t.TempDir(), "adopted.yaml")
	cli(0, "adopt", "--merge", "-o", adopted)
	cfg = adopted
	if owner, ok := readCfg(t, cfg).OwnerOf(fp); !ok || len(owner.Keys) != 1 || owner.Keys[0] != line {
		t.Fatal("adoption lost the hybrid key, options or comment")
	}
	cli(0, "apply", "--yes")
	written := host.keys(t)
	if !strings.Contains(written, line+"\n") {
		t.Fatal("managed write changed authorization options or comment")
	}
	cli(0, "apply", "--dry-run")
	cli(0, "audit")
	cli(0, "revoke", "--key", fp, "--yes", "--sweep")
	if _, revoked := readCfg(t, cfg).Revoked(fp); !revoked || strings.Contains(host.keys(t), authkeys.HybridKeyType) {
		t.Fatal("revocation must remove the managed line and remember the fingerprint")
	}
	// Reappearance is security-critical drift. Apply reconciles it against
	// revocation memory and leaves the other user's credential installed.
	host.install(t, []byte{1}, line)
	out := cli(2, "audit")
	if !strings.Contains(out, fp) || !strings.Contains(out, "REVOKED") {
		t.Fatal("reinstalled hybrid key went unreported")
	}
	cli(0, "apply", "--yes")
	cli(0, "audit")
	if got := host.keys(t); strings.Contains(got, authkeys.HybridKeyType) || !strings.Contains(got, testkeys.Line(t, 1)) {
		t.Fatal("reconciliation failed to remove only the revoked key")
	}
}
