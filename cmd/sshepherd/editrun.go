package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/javadh75/SSHepherd/internal/apply"
	"github.com/javadh75/SSHepherd/internal/audit"
	"github.com/javadh75/SSHepherd/internal/authkeys"
	"github.com/javadh75/SSHepherd/internal/config"
	"github.com/javadh75/SSHepherd/internal/fleet"
	"github.com/javadh75/SSHepherd/internal/manifest"
	"github.com/javadh75/SSHepherd/internal/sshconn"
	"github.com/javadh75/SSHepherd/internal/workflow"
)

// editFlags are revoke's and rotate's flags: apply's shared set plus the
// operator acknowledgement and --no-apply.
type editFlags struct {
	run      runFlags
	operator bool
	noApply  bool
	reason   string
	sweep    bool
}

func (f *editFlags) register(cmd *cobra.Command) {
	f.run.register(cmd)
	cmd.Flags().BoolVar(&f.operator, "operator", false,
		"confirm that a target is, or belongs to, a protected user (operator: true or protected: true)")
	cmd.Flags().BoolVar(&f.noApply, "no-apply", false,
		"edit and save the manifest after confirmation; contact no server")
	cmd.Flags().StringVar(&f.reason, "reason", "",
		"free text recorded with each revoked: entry this run adds (printed by every tool; at most 256 bytes)")
	cmd.Flags().BoolVar(&f.sweep, "sweep", false,
		"after the writes, read every other server and report any that still has a key this run revoked (read-only; exit 2 when one is found; skipped with --dry-run and --no-apply)")
}

// connectionFlags are the flags --no-apply would leave silently unused.
var connectionFlags = []string{"identity", "identity-passphrase-file", "identity-passphrase", "known-hosts", "parallel", "offer-all-keys"}

// validate is step 1's flag half (exit 3 before the manifest is read):
// --dry-run and --yes exclude each other, and --json needs one of them
// (--no-apply still confirms); --no-apply
// refuses the connection flags; otherwise --parallel and the identity flags
// are checked exactly as apply checks them.
func (f *editFlags) validate(cmd *cobra.Command) (identities, error) {
	if err := checkReason(f.reason); err != nil {
		return identities{}, err
	}
	if err := f.run.checkModes(); err != nil {
		return identities{}, err
	}
	if f.noApply {
		for _, name := range connectionFlags {
			if cmd.Flags().Changed(name) {
				return identities{}, fmt.Errorf("--no-apply contacts no server, so --%s would be unused; drop one of them", name)
			}
		}
		return identities{}, nil
	}
	return validateFlags(f.run.parallel, &f.run.idf)
}

// maxReason caps --reason like a tombstone's reason at load.
const maxReason = 256

// checkReason: --reason is printed by every tool that reads the manifest,
// so it passes the same text rules as a revoked: entry's reason (exit 3,
// before the manifest is read).
func checkReason(s string) error {
	if issue := authkeys.RenderTextIssue(s); issue != "" {
		return usageError{fmt.Errorf("--reason %s", issue)}
	}
	if len(s) > maxReason {
		return usageError{fmt.Errorf("--reason is %d bytes, over the %d-byte limit", len(s), maxReason)}
	}
	return nil
}

// editMemo is what a saving revoke/rotate records with each tombstone: the
// run's date (the edit clock rotateNow, in UTC) and --reason.
type editMemo struct {
	date, reason string
}

func (f *editFlags) memo() editMemo {
	return editMemo{date: rotateNow().UTC().Format(time.DateOnly), reason: f.reason}
}

// loadForEdit is step 2: read the manifest once (exact bytes + resolved
// path) and load its node tree. A valid manifest the comment-preserving
// edits cannot handle is its own refusal.
func loadForEdit(log *slog.Logger, path string) (manifestTarget, *manifest.File, error) {
	m, err := readManifest(path)
	if err != nil {
		return manifestTarget{}, nil, manifestError("--config", path, err)
	}
	if m.Stream {
		return manifestTarget{}, nil, fmt.Errorf("cannot edit %s: not a regular file — revoke and rotate save the manifest in place; pass the manifest file's path", path)
	}
	mf, err := manifest.Load(m.Loaded)
	var ue *manifest.UnsupportedError
	if errors.As(err, &ue) {
		apply := (&connFlags{cfgPath: path, knownHosts: defaultKnownHosts}).followUp().command("apply", nil)
		return manifestTarget{}, nil, fmt.Errorf("cannot edit %s: %s — edit the manifest by hand and run '%s'", path, ue.Reason, apply)
	}
	if err != nil {
		return manifestTarget{}, nil, manifestError("--config", path, err)
	}
	logManifest(log, mf.Config())
	return m, mf, nil
}

// operatorGate enforces the protection contract over every resolved target
// before any edit: a protected target (operator: or protected:) needs
// --operator, and --operator needs a protected target (a habitually passed
// flag would empty the gate). Returns the protected targets, target order,
// once each.
func operatorGate(cfg *config.Config, users []string, acknowledged bool) ([]string, error) {
	gated := protectedTargets(cfg, users)
	switch {
	case len(gated) > 0 && !acknowledged:
		return nil, gateRefusal(cfg, gated)
	case len(gated) == 0 && acknowledged:
		return nil, errors.New("--operator given but no target is an operator; drop the flag")
	}
	return gated, nil
}

// protectedTargets lists the users that are protected, target order, once
// each.
func protectedTargets(cfg *config.Config, users []string) []string {
	var gated []string
	for _, name := range users {
		for _, u := range cfg.Users {
			if u.Name == name && u.IsProtected() && !slices.Contains(gated, name) {
				gated = append(gated, name)
			}
		}
	}
	return gated
}

// gateRefusal words the missing acknowledgement. "fleet-wide" is kept only
// while it is true of every name: a list mixing a fleet-wide operator with
// anyone else uses the protected form (spec S4).
func gateRefusal(cfg *config.Config, gated []string) error {
	names := strings.Join(gated, ", ")
	fleetWide := !slices.ContainsFunc(gated, func(n string) bool { return !cfg.FleetWide(n) })
	switch {
	case fleetWide && len(gated) == 1:
		return fmt.Errorf("%s is an operator (fleet-wide, protected); pass --operator to confirm", names)
	case fleetWide:
		return fmt.Errorf("%s are operators (fleet-wide, protected); pass --operator to confirm", names)
	case len(gated) == 1:
		return fmt.Errorf("%s is protected; pass --operator to confirm", names)
	}
	return fmt.Errorf("%s are protected; pass --operator to confirm", names)
}

// editPlan is a resolved, encoded manifest edit (steps 1–3), ready for
// runEdit (steps 4–8).
type editPlan struct {
	target      manifestTarget
	former      *config.Config // the as-loaded config
	encoded     []byte         // the one Encode: the plan, Affected and the save all use these bytes
	edited      *config.Config // config.Parse(encoded)
	summary     apply.EditSummary
	replacement string         // exact credential required to retire an overlap
	formerNote  string         // "" (revoked) or "rotated out"
	removesKey  bool           // print the check line after the writes
	stillHas    string         // "alice still has" — for the nothing-can-land refusal
	saveNote    string         // the save reminder's tail; "" = serialSaveNote
	overlap     *overlapFinish // rotate --keep-old: the finish hint to print; nil otherwise
	noop        bool           // every target was already revoked (D1b/D1c): nothing saved, exit 0
	// already are the key tombstones behind the already-revoked notes:
	// --sweep looks for them too.
	already []config.Tombstone
}

// remember records the edit's revocation memory: the tombstones (an
// already-tombstoned fingerprint is skipped) and one serial bump. Every
// revoke and rotate that saves calls it exactly once, keep-old included.
func (ep *editPlan) remember(mf *manifest.File, tombs []config.Tombstone) error {
	added, err := mf.AddTombstones(tombs)
	if err != nil {
		return fmt.Errorf("edit manifest: %w", err)
	}
	serial, err := mf.BumpSerial()
	if err != nil {
		return fmt.Errorf("edit manifest: %w", err)
	}
	ep.summary.Revoked, ep.summary.Serial = added, serial
	return nil
}

// acknowledge records the --operator targets on the summary, each under what
// the header may truthfully say of it: a fleet-wide operator, or protected.
func (ep *editPlan) acknowledge(cfg *config.Config, targets []string) {
	for _, name := range targets {
		if cfg.FleetWide(name) {
			ep.summary.Operators = append(ep.summary.Operators, name)
			continue
		}
		ep.summary.Protected = append(ep.summary.Protected, name)
	}
}

// overlapFinish is rotate --keep-old's pending finish: the revoke --key
// that ends the overlap once every client uses the new key.
type overlapFinish struct {
	user     string // the rotated user
	oldFP    string // the old key, which the finish revokes
	newFP    string // the replacement the verified finish must prove
	operator bool   // the user is protected: the finish needs --operator
}

// overlapHint is rotate --keep-old's finish hint for one text-mode path
// (never under --json or --dry-run, whose callers return first): affected
// is the affected-server count, noApply is --no-apply, and notConverged
// counts a confirmed run's affected servers that do not hold the new key
// yet. CMD carries the run's flags (h) and quotes like applyHint; an
// operator's hint gets a second line.
func overlapHint(o overlapFinish, h followUp, affected int, noApply bool, notConverged int) string {
	var opTail []string
	if o.operator {
		opTail = append(opTail, "--operator")
	}
	cmd := h.command("revoke", []string{"--key", hintArg(o.oldFP)}, opTail...)
	var lead string
	switch {
	case affected == 0:
		lead = "new key recorded — " + o.user + " has no grants yet, so no server was contacted; finish the overlap with: "
	case noApply:
		lead = "overlap recorded, not pushed — run the apply hint above, then, once every client uses the new key, finish with: "
	case notConverged == 0:
		lead = "overlap started — every affected server accepts both keys; once every client uses the new key, finish with: "
	default:
		lead = fmt.Sprintf("overlap incomplete — %s %s not have the new key yet; push it first (see the apply hint above), then finish with: ",
			apply.Plural(notConverged, "server", "servers"), pluralWord(notConverged, "does", "do"))
	}
	if o.operator && affected > 0 {
		cmd = h.command("rotate", []string{"--finish-overlap", "--old", hintArg(o.oldFP), "--new", hintArg(o.newFP)}, "--operator", "--", hintArg(o.user))
		return lead + cmd + "\nload the replacement into your agent or pass its supported private key with --identity for the exact login proof\n"
	}
	return lead + cmd + "\n"
}

// encodeEdit is step 3's one Encode; its built-in config.Parse self-check
// is the only validation (a failure is an internal error, nothing saved).
func encodeEdit(mf *manifest.File) ([]byte, *config.Config, error) {
	out, err := mf.Encode()
	if err != nil {
		return nil, nil, fmt.Errorf("edit manifest: %w", err)
	}
	cfg, err := config.Parse(out)
	if err != nil {
		return nil, nil, fmt.Errorf("edit manifest: %w", err)
	}
	return out, cfg, nil
}

// runEdit is steps 4–8: the affected set and header, then either the
// save-only path (zero affected, or --no-apply) or apply's pipeline over
// the affected servers with the save as the workflow's commit.
func runEdit(cmd *cobra.Command, a *app, stdout io.Writer, f *editFlags, ids identities, ep editPlan) error {
	log := a.logger
	h := f.run.followUp()
	if done, err := editPrelude(cmd, log, stdout, f, ids, ep, h); done {
		return err
	}
	for _, w := range ep.edited.Warnings {
		if !slices.Contains(ep.former.Warnings, w) {
			log.Warn(w)
		}
	}
	aff := apply.Affected(ep.former, ep.edited)
	if ep.replacement != "" && len(aff.Servers) == 0 {
		return errors.New("--finish-overlap has no affected accounts on which to prove the replacement")
	}
	ep.summary.Affected = len(aff.Servers)
	ep.summary.Emptied = emptiedServers(ep.former, aff.Emptied)
	// Every hint repeats the run's own flags (a --no-apply run sets no
	// connection flags, so its hints carry --config only).
	ep.summary.FollowUp = h.suffix()
	ep.summary.CheckCommand = checkCommand(ep, h, f.sweep)
	ropts := apply.RenderOptions{Color: a.reportColor, Former: ep.former, FormerNote: ep.formerNote}
	header := func(w io.Writer) { apply.RenderEditHeader(w, ep.summary, ropts) }
	// doc renders the --json document; nil in text mode. Every exit-0/1
	// path calls it exactly once, and nothing else reaches stdout.
	var doc editDoc
	if f.run.json {
		doc = func(plans []apply.ServerPlan, saved bool, sweep *apply.SweepReport) error {
			return apply.RenderJSON(stdout, ep.edited, plans, apply.JSONOptions{
				Command: cmd.Name(), DryRun: f.run.dryRun, Former: ep.former, Edit: &ep.summary, Saved: saved, Sweep: sweep,
			})
		}
	}
	if f.noApply || len(aff.Servers) == 0 {
		if doc == nil {
			header(stdout)
		}
		return saveOnly(cmd, log, stdout, f, ids, ep, aff, doc, h)
	}
	return runWorkflow(cmd, a, stdout, &f.run, ids, applySpec{
		replacement:   ep.replacement,
		cfg:           ep.edited,
		former:        ep.former,
		formerNote:    ep.formerNote,
		servers:       serversNamed(ep.edited, aff.Servers),
		preferKeys:    ep.offerKeys,
		header:        header,
		alwaysConfirm: true,
		bumped:        true,
		question: func(plans []apply.ServerPlan, toWrite int) (string, error) {
			return ep.confirmQuestion(log, plans, toWrite)
		},
		// The save: after confirmation (and the held-key re-list when a
		// server will be written), before the first write.
		commit: func(ctx context.Context, plans []apply.ServerPlan, fresh []fleet.HeldKey) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, fmt.Errorf("interrupted: %w — manifest not saved, nothing written", err)
			}
			if apply.CountChanges(plans) > 0 && !apply.AnySurvivor(plans, fresh) && !apply.AnyConverged(plans) {
				log.Error("nothing saved — none of the keys you hold would survive on any server (did a key expire after the plan?)")
				return false, workflow.ErrWithheld
			}
			if err := saveEdit(stdout, ep, doc != nil, false); err != nil {
				return false, err
			}
			return true, nil
		},
		finish: editFinish(cmd, stdout, log, f, ep, aff, h, ropts, doc),
	})
}

func (ep editPlan) confirmQuestion(log *slog.Logger, plans []apply.ServerPlan, toWrite int) (string, error) {
	if ep.replacement != "" && !allOverlapPlansReady(plans) {
		log.Error("overlap kept — every affected account must be ready before the old key can be retired")
		return "", workflow.ErrWithheld
	}
	if apply.NothingCanLand(plans) {
		log.Error(fmt.Sprintf("nothing saved — %s access on %s; fix the refusals and re-run, or record the change without touching servers with --no-apply",
			ep.stillHas, apply.Plural(len(plans), "server", "servers")))
		return "", workflow.ErrWithheld
	}
	return apply.EditPrompt(ep.summary.Operators, ep.summary.Protected, toWrite, len(plans), false), nil
}

// editFinish is runEdit's finish seam: the opt-in sweep after a confirmed
// apply phase, then finishEdit.
func editFinish(cmd *cobra.Command, stdout io.Writer, log *slog.Logger, f *editFlags, ep editPlan, aff apply.AffectedSet,
	h followUp, ropts apply.RenderOptions, doc editDoc,
) func(workflow.Outcome, *fleetSession) error {
	return func(out workflow.Outcome, sess *fleetSession) error {
		rep := sweepAfter(cmd.Context(), f, ep, out, sess)
		return finishEdit(stdout, log, ep, aff, h, out, ropts, doc, rep)
	}
}

// sweepAfter runs the opt-in post-revoke sweep after a confirmed apply
// phase; nil when --sweep is off, the run was not confirmed, or it names
// no revoked key.
func sweepAfter(ctx context.Context, f *editFlags, ep editPlan, out workflow.Outcome, sess *fleetSession) *apply.SweepReport {
	tombs := ep.sweepTombs()
	if !f.sweep || out.Stage != workflow.StageConfirmed || len(tombs) == 0 {
		return nil
	}
	rep := runSweep(ctx, sess, ep.edited, ep.offerKeys, sweepTargets(ep.edited, out.Plans), tombs)
	return &rep
}

// offerKeys is what every dial of an edit run offers on s. Sessions
// authenticate with what is installed now: the old config's grants first,
// then the new one's. A no-op run has no edited config.
func (ep *editPlan) offerKeys(s config.Server) []string {
	if ep.edited == nil {
		return audit.GrantedFingerprints(ep.former, s.Name)
	}
	return unionFPs(audit.GrantedFingerprints(ep.former, s.Name), audit.GrantedFingerprints(ep.edited, s.Name))
}

// sweepTombs are the key tombstones a --sweep looks for: this run's new
// ones and those behind its already-revoked notes (a repeated revoke must
// not report a key that is still installed as done).
func (ep *editPlan) sweepTombs() []config.Tombstone {
	return append(keyTombstones(ep.summary.Revoked), ep.already...)
}

// sweepSession opens the fleet session for a sweep that runs outside the
// apply phase (the save-only path, a no-op run); nil when none will run.
// Callers open it before saving, so a failed preflight is exit 3 with
// nothing saved. --dry-run and --no-apply never sweep (they contact no
// server by contract).
func sweepSession(ctx context.Context, log *slog.Logger, f *editFlags, ids identities, cfg *config.Config, tombs []config.Tombstone) (*fleetSession, error) {
	if !f.sweep || f.noApply || f.run.dryRun || len(tombs) == 0 || len(cfg.Servers) == 0 {
		return nil, nil
	}
	return openFleet(ctx, log, &f.run.connFlags, ids, false)
}

// sweepAll reads every server of cfg with sess, offering offer's keys; nil
// when no sweep runs (sess is nil).
func sweepAll(ctx context.Context, sess *fleetSession, cfg *config.Config, offer func(config.Server) []string, tombs []config.Tombstone) *apply.SweepReport {
	if sess == nil {
		return nil
	}
	sess.warnNoGrantedKeys(ctx, cfg.Servers, offer)
	rep := runSweep(ctx, sess, cfg, offer, cfg.Servers, tombs)
	return &rep
}

// exitFor maps a run's exit code to run()'s sentinels: 2 critical (the
// sweep found a revoked key), 1 not converged, 0 nil.
func exitFor(code int) error {
	switch code {
	case 2:
		return errCriticalDrift
	case 1:
		return errNonCompliant
	}
	return nil
}

// editPrelude settles what runEdit decides before any apply phase: a run
// whose every target was already revoked (D1b/D1c: the notes, exit 0, no
// save), and the D29 save refusal (exit 3; a restriction conflict never
// refuses an edit, OP6); otherwise it prints a mixed run's already-revoked
// notes. done: runEdit returns err as is.
func editPrelude(cmd *cobra.Command, log *slog.Logger, stdout io.Writer, f *editFlags, ids identities, ep editPlan, h followUp) (done bool, err error) {
	if ep.noop {
		return true, finishNoop(cmd, log, stdout, f, ids, ep, h)
	}
	if err := editConflictRefusal(ep.former, ep.edited); err != nil {
		return true, err
	}
	if !f.run.json {
		printAlready(stdout, ep.summary.AlreadyRevoked, h)
	}
	return false, nil
}

// finishNoop ends a run whose every target an earlier revoke already
// recorded (D1b/D1c): nothing saved, no serial bump, exit 0 — unless
// --sweep finds the revoked key still installed (the sweep is what the
// repeated run asked for; only --dry-run and --no-apply skip it).
func finishNoop(cmd *cobra.Command, log *slog.Logger, stdout io.Writer, f *editFlags, ids identities, ep editPlan, h followUp) error {
	tombs := ep.sweepTombs()
	sess, err := sweepSession(cmd.Context(), log, f, ids, ep.former, tombs)
	if err != nil {
		return err
	}
	if !f.run.json {
		printAlready(stdout, ep.summary.AlreadyRevoked, h)
	}
	rep := sweepAll(cmd.Context(), sess, ep.former, ep.offerKeys, tombs)
	if f.run.json {
		if err := apply.RenderJSON(stdout, ep.former, nil, apply.JSONOptions{
			Command: cmd.Name(), DryRun: f.run.dryRun, Former: ep.former, Edit: &ep.summary, Sweep: rep,
		}); err != nil {
			return err //nolint:wrapcheck // render json: …
		}
		return exitFor(rep.ExitCode())
	}
	if rep != nil {
		renderSweep(stdout, *rep, ep.former, h, len(ep.former.Servers))
	}
	return exitFor(rep.ExitCode())
}

// printAlready prints one note per target an earlier revoke recorded.
func printAlready(w io.Writer, already []apply.AlreadyRevoked, h followUp) {
	converge := h.command("apply", nil)
	for _, a := range already {
		switch {
		case a.Fingerprint != "":
			fmt.Fprintf(w, "%s was already revoked (%s)\n", a.Fingerprint, a.Date)
		case len(a.Servers) > 0:
			fmt.Fprintf(w, "%s's access to %s was already revoked (%s); run '%s' to converge any server that still has the key\n",
				a.User, strings.Join(a.Servers, ", "), a.Date, converge)
		default:
			fmt.Fprintf(w, "%s was already revoked (%s); run '%s' to converge any server that still has the key\n", a.User, a.Date, converge)
		}
	}
}

// editDoc renders the --json document from the plans (nil on revoke's and
// rotate's edit-only path), whether the manifest was saved (always false
// for plain apply, which has no edit section) and the sweep (nil when none
// ran).
type editDoc func(plans []apply.ServerPlan, saved bool, sweep *apply.SweepReport) error

// saveOnly confirms and saves without contacting any server: zero
// affected servers, or --no-apply. --dry-run stops before the prompt.
// Under --json (doc non-nil) the document replaces every text line.
func saveOnly(cmd *cobra.Command, log *slog.Logger, stdout io.Writer, f *editFlags, ids identities, ep editPlan, aff apply.AffectedSet, doc editDoc, h followUp) error {
	if f.run.dryRun {
		log.Info("dry run — manifest not changed")
		if doc == nil && ep.removesKey {
			printCheck(stdout, h)
		}
		if doc != nil {
			return doc(nil, false, nil)
		}
		return nil
	}
	// The sweep's preflight comes before the save: exit 3 means nothing saved.
	tombs := ep.sweepTombs()
	sess, err := sweepSession(cmd.Context(), log, f, ids, ep.edited, tombs)
	if err != nil {
		return err
	}
	ok, err := confirmGate(cmd.Context(), cmd, f.run.yes, apply.EditPrompt(ep.summary.Operators, ep.summary.Protected, 0, len(aff.Servers), f.noApply))
	if err != nil {
		return err
	}
	if !ok {
		log.Error("aborted; manifest not changed, nothing written")
		return errNonCompliant
	}
	if err := saveEdit(stdout, ep, doc != nil, f.noApply); err != nil {
		return err
	}
	rep := sweepAll(cmd.Context(), sess, ep.edited, ep.offerKeys, tombs)
	if doc != nil {
		if err := doc(nil, true, rep); err != nil {
			return err
		}
		return exitFor(rep.ExitCode())
	}
	noApplyNote(stdout, f, ep, aff, h, rep == nil)
	if rep != nil {
		renderSweep(stdout, *rep, ep.edited, h, len(ep.edited.Servers))
	}
	if ep.overlap != nil {
		fmt.Fprint(stdout, overlapHint(*ep.overlap, h, len(aff.Servers), f.noApply, 0))
	}
	return exitFor(rep.ExitCode())
}

// noApplyNote is saveOnly's text tail after the save: under --no-apply what
// is left to push — only the servers apply would not refuse, as finishEdit
// does, since an emptied server is never written; then, when check is set
// (no sweep ran), the check line of a run that removes a key.
func noApplyNote(stdout io.Writer, f *editFlags, ep editPlan, aff apply.AffectedSet, h followUp, check bool) {
	pushable := slices.DeleteFunc(slices.Clone(aff.Servers), func(s string) bool { return slices.Contains(aff.Emptied, s) })
	switch {
	case f.noApply && len(aff.Servers) == 0:
		fmt.Fprintln(stdout, "no servers contacted — no server's desired keys changed")
	case f.noApply && len(pushable) == 0:
		fmt.Fprintln(stdout, "no servers contacted — nothing to push: every affected server would be left with no granted keys (see the warnings above)")
	case f.noApply:
		fmt.Fprintf(stdout, "no servers contacted — %s still %s the old keys; run '%s' to push\n",
			apply.Plural(len(pushable), "affected server", "affected servers"), pluralWord(len(pushable), "carries", "carry"), applyHint(h, pushable))
	}
	if ep.removesKey && check {
		printCheck(stdout, h)
	}
}

// saveEdit is step 7's save, then the reminder that the manifest is the
// source of truth only once it is committed (skipped when quiet: --json,
// whose edit.saved carries the fact). pending: --no-apply — the only case
// spec §4 gives the "servers learn serial N …" note; every other save
// (D1b's save-only run included) gets the default note.
func saveEdit(stdout io.Writer, ep editPlan, quiet, pending bool) error {
	if err := ep.target.Save(ep.encoded); err != nil {
		return err
	}
	if quiet {
		return nil
	}
	note := ep.saveNote
	if note == "" {
		note = serialSaveNote(ep.summary.Serial, pending)
	}
	fmt.Fprintf(stdout, "manifest %s updated — commit and push it: %s\n", ep.target.Path, note)
	return nil
}

// serialSaveNote says what the saved serial protects (spec §4).
func serialSaveNote(serial uint64, pending bool) string {
	if pending {
		return fmt.Sprintf("servers learn serial %d only when an apply writes them; until then a copy without this edit can re-grant there", serial)
	}
	return fmt.Sprintf("an apply from a copy without this edit is refused on the servers this run writes (serial %d)", serial)
}

// finishDoc is finish under --json, shared by apply, revoke and rotate:
// render the one document, then map the run to its exit — StageWithheld
// (nothing saved or written) and any server not converged are exit 1
// (out.ExitCode), and a sweep's finding raises it to 2; a document is
// written exactly when the run exits 0, 1 or 2. A declined prompt cannot
// occur: --json needs --dry-run or --yes.
func finishDoc(doc editDoc, out workflow.Outcome, rep *apply.SweepReport) error {
	if err := doc(out.Plans, out.Saved, rep); err != nil {
		return err
	}
	return exitFor(max(out.ExitCode(), rep.ExitCode()))
}

// finishEdit renders step 8's tail (or, under --json, the whole document)
// and maps the exit code. StageWithheld (nothing can land, or no held key
// survives) is exit 1 with nothing saved; in text mode the seam already
// logged why and the plan is shown, so nothing more is printed.
func finishEdit(stdout io.Writer, log *slog.Logger, ep editPlan, aff apply.AffectedSet, h followUp,
	out workflow.Outcome, ropts apply.RenderOptions, doc editDoc, rep *apply.SweepReport,
) error {
	if doc != nil {
		return finishDoc(doc, out, rep)
	}
	switch out.Stage {
	case workflow.StageDeclined:
		log.Error("aborted; manifest not changed, nothing written")
		return errNonCompliant
	case workflow.StageWithheld:
		return errNonCompliant
	}
	plans := out.Plans
	apply.RenderSummary(stdout, ep.edited, plans, ropts)
	if out.Stage == workflow.StageConfirmed {
		var pending []string
		for _, p := range plans {
			converged := p.Class == apply.ClassConverged || (p.Class == apply.ClassChange && p.Outcome == apply.OutcomeApplied)
			if !converged && !slices.Contains(aff.Emptied, p.Server.Name) {
				pending = append(pending, p.Server.Name)
			}
		}
		if len(pending) > 0 {
			fmt.Fprintf(stdout, "manifest updated; %s not converged — finish with: %s\n",
				apply.Plural(len(pending), "server", "servers"), applyHint(h, pending))
		}
		if ep.overlap != nil {
			fmt.Fprint(stdout, overlapHint(*ep.overlap, h, len(aff.Servers), false, len(pending)))
		}
	}
	finishTail(stdout, h, ep, out, rep)
	return exitFor(max(apply.ExitCode(plans), rep.ExitCode()))
}

// printCheck is the follow-up after a key removal when no sweep runs (spec
// §7): the exact audit, with the run's flags, that exits 2 while the
// revoked key is still installed anywhere.
func printCheck(w io.Writer, h followUp) {
	fmt.Fprintf(w, "check every server: %s\n", h.command("audit", nil))
}

// checkCommand is JSON edit.check_command: the printed follow-up audit,
// present whenever the run removes a key and --sweep was not given ("" otherwise).
func checkCommand(ep editPlan, h followUp, sweep bool) string {
	if !ep.removesKey || sweep {
		return ""
	}
	return h.command("audit", nil)
}

// finishTail prints the follow-up after the apply phase's summary: the
// sweep's report when one ran, else the check line for a run that removed
// a key, once it planned or wrote.
func finishTail(stdout io.Writer, h followUp, ep editPlan, out workflow.Outcome, rep *apply.SweepReport) {
	switch {
	case rep != nil:
		renderSweep(stdout, *rep, ep.edited, h, len(ep.edited.Servers))
	case ep.removesKey && (out.Stage == workflow.StageConfirmed || out.Stage == workflow.StagePlanned):
		printCheck(stdout, h)
	}
}

// shellSafe matches arguments that need no quoting in a hint.
var shellSafe = regexp.MustCompile(`^[A-Za-z0-9@%+=:,./_-]+$`)

// hintArg quotes one argument of a hint. Hints are printed inside '…', so a
// single-quoted argument would nest quotes and blur where the command ends;
// double quotes are used instead whenever nothing in s is special inside
// them ($ ` \ " and bash's history !) and s has no control characters.
// Only the rest falls back to POSIX single quotes.
func hintArg(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	if !strings.ContainsAny(s, "$`\\\"!") && !strings.ContainsFunc(s, unicode.IsControl) {
		return `"` + s + `"`
	}
	return sshconn.ShQuote(s)
}

// applyHint is the apply command that finishes the job: the run's flags
// (h), one --server per server.
func applyHint(h followUp, servers []string) string {
	tail := make([]string, 0, len(servers))
	for _, s := range servers {
		tail = append(tail, "--server "+hintArg(s))
	}
	return h.command("apply", nil, tail...)
}

// emptiedServers details each emptied server for the header: the former
// owners of the keys that stay installed there.
func emptiedServers(former *config.Config, names []string) []apply.EmptiedServer {
	out := make([]apply.EmptiedServer, 0, len(names))
	for _, name := range names {
		keys := former.DesiredFor(name)
		e := apply.EmptiedServer{Server: name, Keys: len(keys)}
		for _, k := range keys {
			if u, ok := former.OwnerOf(k.Fingerprint); ok && !slices.Contains(e.Users, u.Name) {
				e.Users = append(e.Users, u.Name)
			}
		}
		out = append(out, e)
	}
	return out
}

// serversNamed returns cfg's servers named in names, manifest order.
func serversNamed(cfg *config.Config, names []string) []config.Server {
	var out []config.Server
	for _, s := range cfg.Servers {
		if slices.Contains(names, s.Name) {
			out = append(out, s)
		}
	}
	return out
}

// unionFPs concatenates fingerprint lists, first occurrence wins.
func unionFPs(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, fp := range l {
			if !slices.Contains(out, fp) {
				out = append(out, fp)
			}
		}
	}
	return out
}

// keyName names a key argument in messages: the argument as given, or its
// fingerprint when the argument was a whole key line.
func keyName(k keyArg) string {
	if k.Key != nil && looksLikeKeyLine(k.Arg) {
		return k.Fingerprint
	}
	return k.Arg
}
