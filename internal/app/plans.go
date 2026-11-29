package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/attacks"
	"github.com/yarrasatwik/gatecrasher/internal/fixes"
	"github.com/yarrasatwik/gatecrasher/internal/flagsmith"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/passkey"
	"github.com/yarrasatwik/gatecrasher/internal/redact"
	"github.com/yarrasatwik/gatecrasher/internal/verify"
)

// MakePlans builds fix plans for a report's open findings (optionally only
// one finding), stores them as pending, and links them from the report.
func (a *App) MakePlans(ctx context.Context, reportID, onlyFinding string) ([]*model.PlanRecord, error) {
	r, err := a.LoadReport(reportID)
	if err != nil {
		return nil, err
	}
	p, _, err := a.Project(ctx)
	if err != nil {
		return nil, err
	}
	refs, _, err := a.EnvRefs(ctx)
	if err != nil {
		return nil, err
	}
	var open []model.Finding
	for _, f := range r.Findings {
		if !f.Open() {
			continue // closed, a control that held, or only an AI suggestion
		}
		if onlyFinding != "" && f.ID != onlyFinding {
			continue
		}
		open = append(open, f)
	}
	if onlyFinding != "" && len(open) == 0 {
		return nil, fmt.Errorf("finding %s not found or already blocked", onlyFinding)
	}
	pl := fixes.NewPlanner(fixes.PlannerConfig{Admin: a.Admin, ProjectID: p.ID, Environments: refs,
		RepoDir: a.Cfg.AppRepo, DraftDetail: a.prDraft(ctx)})
	plans, err := pl.Plan(ctx, open)
	if err != nil {
		return nil, err
	}
	recs, err := a.Store.Create(plans)
	if err != nil {
		return nil, err
	}
	link := map[string]string{}
	for _, rec := range recs {
		for _, id := range rec.Plan.FindingsAddressed {
			link[id] = rec.Plan.ID
		}
	}
	for i := range r.Findings {
		if id, ok := link[r.Findings[i].ID]; ok {
			r.Findings[i].FixPlanID = id
		}
	}
	if _, err := a.SaveReport(r); err != nil {
		return recs, err
	}
	return recs, nil
}

// prDraft lets the AI write PR drafts when it is on; otherwise the planner's
// deterministic drafts are used.
func (a *App) prDraft(ctx context.Context) fixes.DraftDetailFunc {
	if !a.AI.Mode().On() {
		return nil
	}
	return func(f model.Finding, impact []model.ImpactItem) fixes.Draft {
		// The AI sees the full (redacted, bounded) content of the affected
		// files and the server file; its diff is verified against them.
		d := a.AI.FixPRFiles(ctx, f, impact, fixes.CollectSources(a.Cfg.AppRepo, impact))
		if d == nil {
			return fixes.Draft{}
		}
		return fixes.Draft{
			Text: redact.String(fmt.Sprintf("%s\n\n%s", d.Title, d.Body)),
			Diff: d.Diff, Note: d.DiffNote,
		}
	}
}

// ErrPasskeyRequired is returned when a protected-environment plan is
// approved by any route other than a passkey assertion in the web UI while
// at least one passkey is registered.
var ErrPasskeyRequired = errors.New("refusing: Production requires a passkey: approve in gatecrasher serve")

// PasskeyGate decides how a protected environment may be approved: nil
// when no passkey is required, ErrPasskeyRequired when one is registered
// (approve with ApproveWithPasskey), and another error when the approval
// must be refused outright because the durable passkey requirement is
// recorded but no passkey can be loaded, the passkey store is unreadable,
// or the audit log does not verify (see passkey.Check).
func (a *App) PasskeyGate() error {
	n, err := passkey.Check(a.Cfg.StateDir, a.Log)
	if err != nil {
		return err
	}
	if n > 0 {
		return ErrPasskeyRequired
	}
	return nil
}

// Approve records a human approval for one plan. When passkeys are
// registered, or the passkey requirement is recorded, a protected
// environment is approved only through ApproveWithPasskey.
func (a *App) Approve(id, by, channel, typedEnv, typedContaminate string) (*model.PlanRecord, error) {
	if rec, err := a.Store.Get(id); err == nil && (rec.Plan.Production || a.Cfg.IsProtected(rec.Plan.Environment)) {
		if err := a.PasskeyGate(); err != nil {
			return nil, err
		}
	}
	return a.Store.Approve(id, by, channel, typedEnv, typedContaminate, time.Duration(a.Cfg.ApprovalTTLMinutes)*time.Minute)
}

// ApproveWithPasskey records a web approval backed by a verified passkey
// assertion (channel web+passkey); the credential label and ID prefix are
// kept on the approval and in the audit log.
func (a *App) ApproveWithPasskey(id, by, typedEnv, typedContaminate, passkeyLabel, passkeyID string) (*model.PlanRecord, error) {
	return a.Store.ApproveWithPasskey(id, by, fixes.ChannelWebPasskey, typedEnv, typedContaminate,
		time.Duration(a.Cfg.ApprovalTTLMinutes)*time.Minute, passkeyLabel, passkeyID)
}

// Reject records a rejection.
func (a *App) Reject(id, by, reason string) (*model.PlanRecord, error) {
	return a.Store.Reject(id, by, reason)
}

// Apply executes an approved plan (re-checking live state first).
func (a *App) Apply(ctx context.Context, id string) (*model.PlanRecord, error) {
	rec, err := a.Store.Get(id)
	if err != nil {
		return nil, err
	}
	ap, err := a.Applier(ctx)
	if err != nil {
		return nil, err
	}
	if err := ap.Apply(ctx, rec); err != nil {
		return rec, err
	}
	// The applier waits for the environment document. The SDK endpoints can
	// serve a cached environment for a while longer, so also wait until the
	// live API stops reproducing the addressed findings. The measured time
	// is what "the fix took effect" means to a user.
	took, err := a.waitLive(ctx, rec)
	if err == nil {
		rec.TookMS = took.Milliseconds()
		err = a.Store.Save(rec)
	}
	return rec, err
}

// waitLive polls Recheck for every automatically fixable finding of the
// plan until all are BLOCKED or the propagation timeout passes.
func (a *App) waitLive(ctx context.Context, rec *model.PlanRecord) (time.Duration, error) {
	start := time.Now()
	if rec.AppliedAt != nil {
		start = *rec.AppliedAt
	}
	fs := a.planFindings(rec)
	deadline := time.Now().Add(a.Cfg.PropagationTimeout())
	// Flagsmith's API workers each cache the environment, so one clean
	// round can come from a refreshed worker while others are stale.
	clean := 0
	for {
		pending := 0
		for _, f := range fs {
			if !autoFixable(f) {
				continue
			}
			if st, _, err := a.Recheck(ctx, f); err == nil && st == model.StatusExploitable {
				pending++
			}
		}
		if pending == 0 {
			clean++
		} else {
			clean = 0
		}
		if clean >= cleanRounds {
			return time.Since(start), nil
		}
		if time.Now().After(deadline) {
			return time.Since(start), fmt.Errorf("%d finding(s) still reproduce after %s; run verify later", pending, a.Cfg.PropagationTimeout())
		}
		wait := time.Second
		if clean > 0 {
			wait = 200 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		case <-time.After(wait):
		}
	}
}

// cleanRounds is how many consecutive rounds must reproduce nothing before an
// applied plan counts as live.
const cleanRounds = 4

// autoFixable reports whether an applied plan is expected to block f.
func autoFixable(f model.Finding) bool {
	switch f.Type {
	case model.FPercentageReroll, model.FVariantReroll, model.FExperimentRigging, model.FIdentifierForgery:
		return false
	}
	return true
}

// planFindings returns the latest report's findings addressed (or partially
// mitigated) by rec, with
// their status as first reported (so before/after stays honest on re-runs).
func (a *App) planFindings(rec *model.PlanRecord) []model.Finding {
	r, err := a.LoadReport("latest")
	if err != nil {
		return nil
	}
	want := map[string]bool{}
	for _, id := range rec.Plan.FindingsAddressed {
		want[id] = true
	}
	for _, id := range rec.Plan.PartiallyMitigated {
		want[id] = true
	}
	first := map[string]model.Status{}
	for _, row := range rec.Verify {
		first[row.FindingID] = row.Before
	}
	var fs []model.Finding
	for _, f := range r.Findings {
		if !want[f.ID] {
			continue
		}
		if st, ok := first[f.ID]; ok {
			f.Status = st
		} else if f.Status == model.StatusBlocked {
			f.Status = model.StatusExploitable
		}
		fs = append(fs, f)
	}
	return fs
}

// Rollback restores the plan's before-snapshot.
func (a *App) Rollback(ctx context.Context, id, by string) (*model.PlanRecord, error) {
	rec, err := a.Store.Get(id)
	if err != nil {
		return nil, err
	}
	ap, err := a.Applier(ctx)
	if err != nil {
		return nil, err
	}
	if err := ap.Rollback(ctx, rec, by); err != nil {
		return rec, err
	}
	// The change is undone, so the findings it blocked are open again.
	r, err := a.LoadReport("latest")
	if err != nil {
		return rec, nil // no report to correct
	}
	var ids []string
	for _, f := range a.planFindings(rec) {
		ids = append(ids, f.ID)
	}
	if revertVerified(r, ids) {
		_, err = a.SaveReport(r)
	}
	return rec, err
}

// revertVerified restores the pre-verify status of the given findings and
// drops their before/after rows. It reports whether anything changed.
func revertVerified(r *model.Report, ids []string) bool {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	before := map[string]model.Status{}
	kept := r.BeforeAfter[:0]
	for _, row := range r.BeforeAfter {
		if want[row.FindingID] {
			before[row.FindingID] = row.Before
			continue
		}
		kept = append(kept, row)
	}
	r.BeforeAfter = kept
	for i := range r.Findings {
		if st, ok := before[r.Findings[i].ID]; ok {
			r.Findings[i].Status = st
		}
	}
	return len(before) > 0
}

// Verify re-runs exactly the checks behind the plan's findings and records
// a before/after table on the plan and in the latest report.
func (a *App) Verify(ctx context.Context, id, by string) (*model.PlanRecord, error) {
	rec, err := a.Store.Get(id)
	if err != nil {
		return nil, err
	}
	fs := a.planFindings(rec)
	r, err := a.LoadReport("latest")
	if err != nil {
		return nil, err
	}
	rows := verify.Rerun(ctx, rec, fs, a.Recheck)
	ap, err := a.Applier(ctx)
	if err != nil {
		return nil, err
	}
	if err := ap.RecordVerify(rec, by, rows); err != nil {
		return rec, err
	}
	byID := map[string]model.VerifyRow{}
	for _, row := range rows {
		byID[row.FindingID] = row
	}
	r.BeforeAfter = mergeRows(r.BeforeAfter, rows)
	for i := range r.Findings {
		if row, ok := byID[r.Findings[i].ID]; ok {
			r.Findings[i].Status = row.After
		}
	}
	_, err = a.SaveReport(r)
	return rec, err
}

func mergeRows(old, add []model.VerifyRow) []model.VerifyRow {
	idx := map[string]int{}
	for i, r := range old {
		idx[r.FindingID] = i
	}
	for _, r := range add {
		if i, ok := idx[r.FindingID]; ok {
			old[i] = r
			continue
		}
		old = append(old, r)
	}
	return old
}

// Recheck re-runs the original attack behind a finding against live
// Flagsmith (see verify.Check) and returns EXPLOITABLE, HIDDEN or BLOCKED
// with a redacted proof.
func (a *App) Recheck(ctx context.Context, f model.Finding) (model.Status, string, error) {
	env, err := a.Environment(ctx, nonEmpty(f.Environment, a.defaultEnv()))
	if err != nil {
		return model.StatusUnknown, "", err
	}
	return verify.Check(ctx, &liveTarget{a: a, env: env, sdk: flagsmith.NewSDK(a.HTTP, a.Cfg.Flagsmith.APIURL, env.APIKey)}, f)
}

// liveTarget is verify.Target over the real environment: the client SDK
// endpoints for the client path, the Admin API for settings, and Flagsmith's
// engine over the environment document for the server path.
type liveTarget struct {
	a   *App
	env flagsmith.Environment
	sdk *flagsmith.SDK
	eng *flagsmith.Engine
}

var _ verify.Target = (*liveTarget)(nil)

func (t *liveTarget) Settings(ctx context.Context) (verify.Settings, error) {
	fresh, err := t.a.Admin.Environment(ctx, t.env.APIKey)
	if err != nil {
		return verify.Settings{}, err
	}
	return verify.Settings{AllowClientTraits: fresh.AllowClientTraits, HideSensitiveData: fresh.HideSensitiveData}, nil
}

func (t *liveTarget) ClientFlags(ctx context.Context) (map[string]string, string, error) {
	flags, ev, err := t.sdk.EnvironmentFlags(ctx)
	if err != nil {
		return nil, "", err
	}
	return states(flags), ev.Request, nil
}

func (t *liveTarget) ClientIdentify(ctx context.Context, id string, traits map[string]string) (map[string]string, string, error) {
	res, err := t.sdk.Identify(ctx, id, traits)
	if err != nil {
		return nil, "", err
	}
	return states(res.Flags), res.Evidence.Request, nil
}

func (t *liveTarget) ServerEvaluate(ctx context.Context, id string, traits map[string]string) (map[string]string, error) {
	if t.eng == nil {
		doc, err := t.a.envDocument(ctx, t.env)
		if err != nil {
			return nil, fmt.Errorf("environment document: %w", err)
		}
		eng, err := flagsmith.NewEngine(doc)
		if err != nil {
			return nil, err
		}
		t.eng = eng
	}
	return states(t.eng.Evaluate(id, traits)), nil
}

func (t *liveTarget) ReplayLookup(ctx context.Context, f model.Finding) (model.Status, string, bool, error) {
	if !strings.HasPrefix(f.ProofID, "test-") {
		return model.StatusUnknown, "", false, nil
	}
	runner := attacks.New(t.sdk, attacks.Options{Environment: t.env.Name, TestIdentities: t.a.Cfg.TestIdentities})
	st, proof, err := runner.Recheck(ctx, f)
	return st, proof, true, err
}

func (t *liveTarget) ClientSetsIdentifier() bool {
	return t.a.Cfg.ClientSetsIdentifier == nil || *t.a.Cfg.ClientSetsIdentifier
}

func states(flags flagsmith.Flags) map[string]string {
	out := make(map[string]string, len(flags))
	for name, f := range flags {
		out[name] = f.State()
	}
	return out
}

func nonEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
