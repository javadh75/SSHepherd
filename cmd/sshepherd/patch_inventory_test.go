package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/javadh75/SSHepherd/internal/config"
)

func TestPatchInventory(t *testing.T) {
	const first, second = "CVE-2026-123158", "CVE-2026-110928"
	cfg := &config.Config{Servers: []config.Server{{Name: "a"}, {Name: "b"}, {Name: "c"}}}
	file := filepath.Join(t.TempDir(), "inventory.json")
	load := func(data string) (map[string]map[string]string, error) {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return loadPatchInventory(file, cfg)
	}
	for _, state := range []string{"patched", "affected", "unknown", "not_applicable"} {
		m, err := load(`{"a":{"CVE-2026-123158":"` + state + `"},"b":{"CVE-2026-110928":"affected"}}`)
		if err != nil || len(m) != 3 || m["a"][first] != state || m["a"][second] != "unknown" || m["b"][first] != "unknown" || m["b"][second] != "affected" || m["c"][first] != "unknown" || m["c"][second] != "unknown" {
			t.Fatalf("state %q: got %v, %v", state, m, err)
		}
	}
	if _, err := load("{}" + strings.Repeat(" ", patchInventoryLimit-2)); err != nil {
		t.Fatalf("exact limit: %v", err)
	}
	for name, input := range map[string]string{
		"empty": "", "null": "null", "list": "[]", "missing end": `{"a":{`,
		"unknown host": `{"z":{}}`, "null host": `{"a":null}`, "unknown advisory": `{"a":{"CVE-7":"patched"}}`,
		"duplicate host": `{"a":{},"\u0061":{}}`, "duplicate advisory": `{"a":{"CVE-2026-123158":"patched","CVE-2026-123158":"unknown"}}`,
		"trailing": "{} {}", "junk": "{}#", "nonstring": `{"a":{"CVE-2026-110928":null}}`,
		"state": `{"a":{"CVE-2026-110928":"Patched"}}`, "unsafe field": `{"bad\u001b\n":{}}`,
		"invalid utf8": "{\"\xff\":{}}", "oversize": "{}" + strings.Repeat(" ", patchInventoryLimit-1),
	} {
		t.Run(name, func(t *testing.T) {
			m, err := load(input)
			if m != nil || err == nil || strings.ContainsAny(err.Error(), "\n\x1b") {
				t.Fatalf("got %v, %v", m, err)
			}
		})
	}
	if _, err := loadPatchInventory("", cfg); err == nil {
		t.Fatal("empty path accepted")
	}
	if _, err := loadPatchInventory(file+"\nmissing", cfg); !errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "\n") {
		t.Fatalf("missing file: %v", err)
	}
}
