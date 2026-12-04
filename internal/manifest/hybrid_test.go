package manifest

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/javadh75/SSHepherd/internal/config"
	"github.com/javadh75/SSHepherd/internal/testkeys"
)

func TestManifestHybridLifecycle(t *testing.T) {
	const fp = "SHA256:PwdCORll4fc1VZuqA0RN3k0MLS16G7vc0KffRBzIiHw"
	data := fmt.Sprintf("users: [{name: a, operator: true, keys: [%q, %q]}]\nservers: [{name: web, host: a, user: u, manage_hybrid_keys: true}]", testkeys.Line(t, 1), "restrict "+testkeys.HybridLine())
	f, err := Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	// A newly imported host would be covered by the existing operator's grant.
	if err := f.Append(nil, nil, []config.Server{{Name: "new", Host: "b", User: "u"}}, nil); err != nil {
		t.Fatal(err)
	}
	if out, err := f.Encode(); out != nil || !errors.Is(err, config.ErrHybridGrantNeedsOptIn) || !strings.Contains(err.Error(), `"new"`) || strings.Contains(err.Error(), "bug:") {
		t.Fatalf("expected actionable opt-in refusal before publishing merged file; got %v", err)
	}
	f, err = Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ReplaceKey("a", fp, testkeys.Line(t, 2)); err != nil {
		t.Fatal(err)
	}
	out, err := f.Encode()
	if err != nil || strings.Contains(string(out), fp) || strings.Contains(string(out), testkeys.HybridLine()) {
		t.Fatalf("replacing hybrid key: %v", err)
	}
	f, err = Load([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	owner, last, err := f.RemoveKey(fp)
	if err != nil || owner != "a" || last {
		t.Fatalf("remove hybrid key = %q,%v,%v", owner, last, err)
	}
	out, err = f.Encode()
	if err != nil || strings.Contains(string(out), "ssh-mldsa44-ed25519") {
		t.Fatalf("removed hybrid key remained in manifest: %v", err)
	}
}
