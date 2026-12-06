package main

import (
	"encoding/json"
	"testing"

	"github.com/javadh75/SSHepherd/internal/config"
)

func FuzzPatchInventory(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte(`{"gateway":{"CVE-2026-110928":"affected"},"gateway":{}}`))
	cfg := &config.Config{Servers: []config.Server{{Name: "gateway"}, {Name: "app"}}}
	ids := []string{"CVE-2026-123158", "CVE-2026-110928"}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := decodePatchInventory(data, cfg)
		if err != nil {
			if got != nil {
				t.Fatal("partial inventory returned on error")
			}
			return
		}
		var supplied map[string]map[string]string
		if err := json.Unmarshal(data, &supplied); err != nil || supplied == nil {
			t.Fatalf("accepted invalid inventory object: %v", err)
		}
		if len(got) != len(cfg.Servers) {
			t.Fatal("unexpected server count")
		}
		for _, host := range cfg.Servers {
			states := got[host.Name]
			if len(states) != len(ids) {
				t.Fatalf("unexpected advisory count for %s", host.Name)
			}
			for _, id := range ids {
				state := states[id]
				switch state {
				case "affected", "patched", "unknown", "not_applicable":
				default:
					t.Fatalf("unexpected state %q for %s on %s", state, id, host.Name)
				}
				want, ok := supplied[host.Name][id]
				if !ok {
					want = "unknown"
				}
				if state != want {
					t.Fatalf("state for %s on %s = %q, want %q", id, host.Name, state, want)
				}
			}
		}
	})
}
