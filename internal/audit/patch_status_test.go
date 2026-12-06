package audit

import (
	"errors"
	"testing"

	"github.com/javadh75/SSHepherd/internal/testkeys"
)

func TestPatchStatusExitCode(t *testing.T) {
	cfg := fleetConfig(t, 2)
	for _, tc := range []struct {
		status string
		want   int
	}{
		{"patched", 0}, {"not_applicable", 0}, {"unknown", 1}, {"affected", 2},
	} {
		t.Run(tc.status, func(t *testing.T) {
			r := ServerResult{Server: cfg.Servers[0], PatchStatus: map[string]string{"CVE-2026-110928": tc.status}}
			if !r.Compliant() || statusOf(cfg, r) != statusCompliant {
				t.Fatal("operator patch status changed SSH compliance")
			}
			if code := ExitCode(cfg, []ServerResult{r}); code != tc.want {
				t.Errorf("exit %d, want %d", code, tc.want)
			}
			unreachable := ServerResult{Server: cfg.Servers[1], Err: errors.New("unreachable")}
			for _, results := range [][]ServerResult{{r, unreachable}, {unreachable, r}} {
				if code := ExitCode(cfg, results); code != max(1, tc.want) {
					t.Errorf("with unreachable server: exit %d, want %d", code, max(1, tc.want))
				}
			}
		})
	}
}

func TestPatchStatusReports(t *testing.T) {
	cfg := bastionManifest(t, 1)
	results := Run(t.Context(), cfg, scriptedReader{
		content: []byte(testkeys.Line(t, 1) + "\n"),
		errs:    map[string]error{"web-01": errors.New("read failed")},
	}, Options{})
	results[0].PatchStatus = map[string]string{"CVE-2026-123158": "not_applicable", "CVE-2026-110928": "patched"}
	results[1].PatchStatus = map[string]string{"CVE-2026-123158": "affected", "CVE-2026-110928": "patched"}
	results[2].PatchStatus = map[string]string{"CVE-2026-123158": "unknown", "CVE-2026-110928": "unknown"}
	renderBoth(t, cfg, results, "report_patch_status")
}
