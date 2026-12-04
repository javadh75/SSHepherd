package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/javadh75/SSHepherd/internal/sshconn/sshtest"
	"github.com/javadh75/SSHepherd/internal/testkeys"
)

func TestRotateFinishOverlap(t *testing.T) {
	for _, tc := range []struct {
		name      string
		accept    []byte
		dry       bool
		wantCode  int
		wantSaved bool
	}{
		{"proved", []byte{1, 5}, false, 0, true},
		{"dry-run proves without retiring", []byte{1, 5}, true, 1, false},
		{"old key cannot prove replacement", []byte{1}, false, 1, false},
		{"dry-run reports rejection", []byte{1}, true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts, kh, _ := editFleet(t, tc.accept, "db", "web")
			before := make(map[string]string)
			for name, h := range hosts {
				h.install(t, []byte{1, 5})
				before[name] = h.keys(t)
			}
			cfg := writeConfig(t, "users:\n  - {name: ops, operator: true, keys: ["+qk(t, 1)+", "+qk(t, 5)+"]}\n"+
				"servers:\n"+hosts["db"].line("db")+hosts["web"].line("web"))
			manifestBefore := fileBytes(t, cfg)
			newKey := sshtest.WriteKeyFile(t, t.TempDir(), "id_new", sshtest.Key(5), nil)
			args := []string{"rotate", "ops", "--operator", "--finish-overlap", "--old", fpOf(t, 1), "--new", fpOf(t, 5),
				"--identity", newKey, "--offer-all-keys", "--known-hosts", kh, "--config", cfg, "--json"}
			if tc.dry {
				args = append(args, "--dry-run")
			} else {
				args = append(args, "--yes")
			}
			var out, errBuf bytes.Buffer
			if code := run(args, &out, &errBuf); code != tc.wantCode {
				t.Fatalf("exit %d: %s\n%s", code, &out, &errBuf)
			}
			var report struct {
				Edit    struct{ Saved bool }
				Servers []struct {
					Name     string
					Verified string `json:"verified_replacement"`
					Refusal  string `json:"error"`
				}
			}
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.Edit.Saved != tc.wantSaved || len(report.Servers) != 2 {
				t.Fatalf("wrong report: %s", &out)
			}
			for _, srv := range report.Servers {
				h := hosts[srv.Name]
				if tc.wantSaved {
					if got := h.keys(t); strings.Contains(got, testkeys.Line(t, 1)) || !strings.Contains(got, testkeys.Line(t, 5)) {
						t.Fatalf("bad final authorized_keys for %s", srv.Name)
					}
				} else if got := h.keys(t); got != before[srv.Name] {
					t.Fatalf("modified %s during a dry run or rejection", srv.Name)
				}
				if slices.Contains(tc.accept, 5) {
					if srv.Verified != fpOf(t, 5) {
						t.Fatalf("missing exact proof on %s: %s", srv.Name, &out)
					}
				} else {
					attempts := h.srv.Attempts()
					if len(attempts) != 2 || !slices.Equal(attempts, []string{fpOf(t, 1), fpOf(t, 5)}) ||
						srv.Verified != "" || !strings.Contains(srv.Refusal, "old key kept") {
						t.Fatalf("proof incorrectly attempted or reported a fallback on %s: attempts %v\n%s", srv.Name, attempts, &out)
					}
				}
			}
			if !tc.wantSaved && !bytes.Equal(manifestBefore, fileBytes(t, cfg)) {
				t.Fatal("manifest changed during dry run or rejected proof")
			}
		})
	}
}

func TestFinishOverlapRefusesOfflineAndAmbiguousFlags(t *testing.T) {
	for _, flag := range []string{"--no-apply", "--keep-old"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"rotate", "ops", "--finish-overlap", flag}, &out, &errBuf); code != 3 || !strings.Contains(errBuf.String(), "--finish-overlap requires live login verification") {
			t.Fatalf("%s: exit %d, stderr %s", flag, code, &errBuf)
		}
	}
}

// A successful fresh login on db must never retire its old key while web's
// replacement is refused. Both static fixtures contain the intended line.
func TestFinishOverlapWithholdsFleetOnPartialProof(t *testing.T) {
	db, khDB, _ := editFleet(t, []byte{1, 5}, "db")
	web, khWeb, _ := editFleet(t, []byte{1}, "web")
	kh := sshtest.KnownHostsFile(t, strings.TrimSpace(string(fileBytes(t, khDB))), strings.TrimSpace(string(fileBytes(t, khWeb))))
	targets := []editHost{db["db"], web["web"]}
	for _, h := range targets {
		h.install(t, []byte{1, 5})
	}
	cfg := writeConfig(t, "users:\n  - {name: ops, operator: true, keys: ["+qk(t, 1)+", "+qk(t, 5)+"]}\n"+
		"servers:\n"+targets[0].line("db")+targets[1].line("web"))
	before := fileBytes(t, cfg)
	wantKeys := targets[0].keys(t)
	newKey := sshtest.WriteKeyFile(t, t.TempDir(), "id_new", sshtest.Key(5), nil)
	var out, errs bytes.Buffer
	code := run([]string{"rotate", "ops", "--operator", "--old", fpOf(t, 1), "--new", newKey + ".pub", "--identity", newKey,
		"--config", cfg, "--known-hosts", kh, "--finish-overlap", "--yes"}, &out, &errs)
	if code != 1 || !strings.Contains(out.String(), "db: verified login with replacement "+fpOf(t, 5)+" alone") ||
		!strings.Contains(out.String(), "web: replacement "+fpOf(t, 5)+" login unproven") {
		t.Fatalf("exit %d: %s\n%s", code, &out, &errs)
	}
	if !bytes.Equal(before, fileBytes(t, cfg)) || targets[0].keys(t) != wantKeys || targets[1].keys(t) != wantKeys {
		t.Fatal("partial proof saved the manifest or changed an authorization file")
	}
}
