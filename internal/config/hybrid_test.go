package config

import (
	"fmt"
	"strings"
	"testing"

	"github.com/javadh75/SSHepherd/internal/authkeys"
	"github.com/javadh75/SSHepherd/internal/testkeys"
)

func TestHybridGrantNeedsServerOptIn(t *testing.T) {
	for _, tc := range []struct {
		name, flags, grants string
		rejected            bool
	}{
		{"grantless", "", "", false},
		{"direct", "", "access: [{user: a, servers: [managed]}]", false},
		{"wildcard", "", "access: [{user: a, servers: ['*']}]", true},
		{"operator", "operator: true,", "", true},
		{"group", "", "groups: [{name: g, members: [a]}]\naccess: [{group: g, servers: [other]}]", true},
		{"scoped operator", "operator: true,", "access: [{user: a, servers: ['*'], except: [other]}]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fmt.Sprintf("users: [{name: a, %s keys: [%q]}]\nservers: [{name: managed, host: a, user: u, manage_hybrid_keys: true}, {name: other, host: b, user: u}]\n%s", tc.flags, testkeys.HybridLine(), tc.grants)
			cfg, err := Parse([]byte(data))
			if tc.rejected {
				if err == nil || !strings.Contains(err.Error(), "other") || !strings.Contains(err.Error(), "manage_hybrid_keys") {
					t.Fatalf("expected targeted opt-in error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.DesiredFor("other")) != 0 {
				t.Fatal("hybrid key reached other")
			}
			if tc.grants != "" && (len(cfg.DesiredFor("managed")) != 1 || cfg.DesiredFor("managed")[0].Type != authkeys.HybridKeyType) {
				t.Fatal("missing managed hybrid grant")
			}
		})
	}
}
