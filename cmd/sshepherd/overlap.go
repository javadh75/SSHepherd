package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"

	"github.com/javadh75/SSHepherd/internal/apply"
	"github.com/javadh75/SSHepherd/internal/config"
	"github.com/javadh75/SSHepherd/internal/sshconn"
	"github.com/javadh75/SSHepherd/internal/sshwrite"
)

func allOverlapPlansReady(plans []apply.ServerPlan) bool {
	return !slices.ContainsFunc(plans, func(p apply.ServerPlan) bool {
		return p.Class != apply.ClassChange && p.Class != apply.ClassConverged
	})
}

// proveOverlap runs before the manifest save and every write. A failure on
// one account keeps the old key on all of them. Connections are short-lived,
// sequential, and authenticate each bastion using its normal grant order.
func proveOverlap(ctx context.Context, log *slog.Logger, text io.Writer, cfg *config.Config, dialer *sshconn.Dialer, plans []apply.ServerPlan, fp string) bool {
	writer := sshwrite.FleetWriter{Dialer: dialer, Log: log}
	for i := range plans {
		if ctx.Err() != nil {
			return false
		}
		p := &plans[i]
		if p.Class != apply.ClassChange && p.Class != apply.ClassConverged {
			continue
		}
		if err := writer.ProveReplacement(ctx, p.Server, fp, apply.ForwardProbeAddresses(cfg, p.Server.Name)); err != nil {
			p.Class = apply.ClassRefused
			p.Refusal = fmt.Sprintf("replacement %s login unproven: %s — old key kept", fp, sshconn.SanitizedError{Err: err})
			fmt.Fprintf(text, "%s: %s\n", p.Server.Name, p.Refusal)
			continue
		}
		p.VerifiedReplacement = fp
		fmt.Fprintf(text, "%s: verified login with replacement %s alone\n", p.Server.Name, fp)
	}
	return allOverlapPlansReady(plans)
}
