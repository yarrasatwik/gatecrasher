package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/app"
	"github.com/yarrasatwik/gatecrasher/internal/audit"
	"github.com/yarrasatwik/gatecrasher/internal/config"
	"github.com/yarrasatwik/gatecrasher/internal/fixes"
	"github.com/yarrasatwik/gatecrasher/internal/flagsmith"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/parity"
	"github.com/yarrasatwik/gatecrasher/internal/redact"
	"github.com/yarrasatwik/gatecrasher/internal/report"
	"github.com/yarrasatwik/gatecrasher/internal/verify"
)

// common holds flags every command accepts.
type common struct {
	config string
	json   bool
}

func newFlags(name string) (*flag.FlagSet, *common) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	c := &common{}
	fs.StringVar(&c.config, "config", "", "config file (default gatecrasher.yaml, then gatecrasher.example.yaml)")
	fs.BoolVar(&c.json, "json", false, "compact machine-readable output")
	return fs, c
}

// load builds the App for every command that only reads or plans. It never
// loads GATECRASHER_WRITE_API_KEY.
func load(c *common) (*app.App, error) { return build(c, config.Load) }

// loadForWrites builds the App with the write key. Only `serve` and
// loadWriter call it.
func loadForWrites(c *common) (*app.App, error) { return loadWithWriteKey(c, newGate()) }

// loadWithWriteKey loads the config with the write key and, when an encrypted
// key exists, asks for its passphrase (see resolveWriteKey).
func loadWithWriteKey(c *common, g *gate) (*app.App, error) {
	return build(c, func(path string) (*config.Config, error) {
		cfg, err := config.LoadForWrites(path)
		if err != nil {
			return nil, err
		}
		resolveWriteKey(cfg, g, readSecret, os.Stderr)
		return cfg, nil
	})
}

// loadWriter is for interactive write commands (apply, rollback, fix-all):
// the write key is loaded only for a person at a real terminal. In an agent
// or CI session, or with piped input, writes use the org key as before.
func loadWriter(c *common, g *gate) (*app.App, error) {
	if g.channel() == "tty" {
		a, err := loadWithWriteKey(c, g)
		if err != nil {
			return nil, err
		}
		if a.Cfg.WritesDisabled {
			return nil, errWritesLocked
		}
		return a, nil
	}
	return load(c)
}

// configPath is the config file named by --config, or the first default found.
func configPath(c *common) string {
	if c.config != "" {
		return c.config
	}
	for _, p := range []string{"gatecrasher.yaml", "gatecrasher.yml", "gatecrasher.example.yaml"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// loadConfigOnly loads the config without the write key and without building
// the App (no network, no keys needed).
func loadConfigOnly(c *common) (*config.Config, error) { return config.Load(configPath(c)) }

func build(c *common, loadCfg func(string) (*config.Config, error)) (*app.App, error) {
	cfg, err := loadCfg(configPath(c))
	if err != nil {
		return nil, err
	}
	return app.New(cfg)
}

func cmdVersion(ctx context.Context, args []string) error {
	fmt.Println("gatecrasher", app.Version, "· engine", app.EngineVersion())
	return nil
}

// budgetFlags are the request-limit flags shared by the audit commands.
type budgetFlags struct {
	budget  *int
	profile *string
	dryRun  *bool
}

func addBudgetFlags(fs *flag.FlagSet, withDryRun bool) *budgetFlags {
	b := &budgetFlags{
		budget:  fs.Int("budget", 0, "stop sending new requests after N (default probes.max_requests; 0 = no cap)"),
		profile: fs.String("profile", "", "request profile: lab, cloud or auto (default: from the API host)"),
		dryRun:  new(bool),
	}
	if withDryRun {
		b.dryRun = fs.Bool("dry-run", false, "print the estimated request count by stage and exit; sends nothing")
	}
	return b
}

// start applies --profile and --budget, prints the estimate, and reports
// whether the audit should run (false for --dry-run).
func (b *budgetFlags) start(a *app.App, o *app.AuditOptions, parityFlag int, asJSON bool) (bool, error) {
	if *b.budget < 0 {
		return false, errors.New("--budget must not be negative")
	}
	if err := a.Cfg.SetProfile(*b.profile); err != nil {
		return false, err
	}
	if parityFlag < 0 {
		parityFlag = a.Cfg.ParitySamples()
	}
	if o.Inside {
		o.ParitySamples = parityFlag
	}
	o.Budget = *b.budget
	est := a.Estimate(*o)
	switch {
	case *b.dryRun && asJSON:
		return false, json.NewEncoder(os.Stdout).Encode(struct {
			DryRun bool `json:"dry_run"`
			app.Estimate
		}{true, est})
	case *b.dryRun:
		fmt.Print(est.Text())
		return false, nil
	case !asJSON:
		fmt.Fprint(os.Stderr, est.Text())
	}
	return true, nil
}

func cmdAudit(ctx context.Context, args []string) error {
	fs, c := newFlags("audit")
	target := fs.String("target", "", "site to audit (default target_url)")
	env := fs.String("env", "", "environment for the inside map (default: first production env)")
	paritySamples := fs.Int("parity", -1, "engine-vs-live parity samples (0 to skip; default by profile: lab 1000, cloud 200)")
	failOn := fs.String("fail-on", "", "exit 1 when findings at/above this severity exist")
	bf := addBudgetFlags(fs, true)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	opts := app.AuditOptions{Target: *target, Environment: *env, Outside: true, Inside: true, Explain: true, Progress: progress(c.json)}
	run, err := bf.start(a, &opts, *paritySamples, c.json)
	if err != nil || !run {
		return err
	}
	r, err := a.Audit(ctx, opts)
	if err != nil {
		return err
	}
	return finish(a, r, c.json, *failOn)
}

func cmdRecon(ctx context.Context, args []string) error {
	fs, c := newFlags("recon")
	target := fs.String("target", "", "site to audit (default target_url)")
	bf := addBudgetFlags(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	opts := app.AuditOptions{Target: *target, Outside: true, Explain: true, Progress: progress(c.json)}
	if run, err := bf.start(a, &opts, 0, c.json); err != nil || !run {
		return err
	}
	r, err := a.Audit(ctx, opts)
	if err != nil {
		return err
	}
	return finish(a, r, c.json, "")
}

func cmdMap(ctx context.Context, args []string) error {
	fs, c := newFlags("map")
	env := fs.String("env", "", "environment to map")
	paritySamples := fs.Int("parity", 0, "engine-vs-live parity samples")
	bf := addBudgetFlags(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	opts := app.AuditOptions{Environment: *env, Inside: true, Explain: true, Progress: progress(c.json)}
	if run, err := bf.start(a, &opts, *paritySamples, c.json); err != nil || !run {
		return err
	}
	r, err := a.Audit(ctx, opts)
	if err != nil {
		return err
	}
	return finish(a, r, c.json, "")
}

func cmdCI(ctx context.Context, args []string) error {
	fs, c := newFlags("ci")
	env := fs.String("env", "", "environment to map")
	failOn := fs.String("fail-on", "high", "exit 1 when findings at/above this severity exist (none to never fail)")
	fromEnv := fs.Bool("from-env", false, "build the config from GC_* environment variables (used by the GitHub Action)")
	bf := addBudgetFlags(fs, false)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *fromEnv {
		path, in, err := writeCIConfigFromEnv()
		if err != nil {
			return err
		}
		c.config = path
		set := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if !set["env"] {
			*env = in.Environment
		}
		if !set["fail-on"] {
			*failOn = in.FailOn
		}
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	opts := app.AuditOptions{Environment: *env, Inside: true, Explain: true}
	if run, err := bf.start(a, &opts, 0, c.json); err != nil || !run {
		return err
	}
	r, err := a.Audit(ctx, opts)
	if err != nil {
		return err
	}
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			_ = report.WriteMarkdown(f, r)
			_ = f.Close()
		}
	}
	return finish(a, r, c.json, *failOn)
}

// finish saves every format, prints the summary and applies --fail-on.
func finish(a *app.App, r *model.Report, asJSON bool, failOn string) error {
	paths, err := a.SaveReport(r)
	if err != nil {
		return err
	}
	if asJSON {
		if err := report.WriteCompactJSON(os.Stdout, r); err != nil {
			return err
		}
	} else {
		printSummary(r, paths)
	}
	if failOn == "" || strings.EqualFold(failOn, "none") {
		return nil
	}
	min, err := model.ParseSeverity(failOn)
	if err != nil {
		return err
	}
	if n := openAtOrAbove(r, min); n > 0 {
		return findingsErr{n}
	}
	return nil
}

func openAtOrAbove(r *model.Report, min model.Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity >= min && f.Open() {
			n++
		}
	}
	return n
}

func printSummary(r *model.Report, paths []string) {
	fmt.Print(summaryText(r, paths))
}

// summaryText renders the audit summary: the headline "N ways in · M
// findings" (N = exploitable root causes, M = confirmed findings), then every
// finding under its root cause, highest severity first.
func summaryText(r *model.Report, paths []string) string {
	var b strings.Builder
	sum := report.Summarize(r)
	fmt.Fprintln(&b)
	head := "  " + report.HeadlineOf(sum.WaysIn, sum.Findings) + "  "
	switch {
	case sum.WaysIn > 0:
		fmt.Fprintln(&b, bgRed(head)+"  "+sevLine(r))
	case len(r.Stats.Incomplete) > 0:
		// Nothing found is not "safe" when stages did not finish.
		fmt.Fprintln(&b, bgYellow(head)+"  incomplete (budget): not everything was checked")
	default:
		fmt.Fprintln(&b, bgGreen(head)+"  no exploitable root cause")
	}
	reqs := fmt.Sprintf("%d requests", r.Stats.ProbesSent)
	if r.Stats.Budget > 0 {
		reqs = fmt.Sprintf("%d of %d requests", r.Stats.ProbesSent, r.Stats.Budget)
	}
	fmt.Fprintln(&b, dim(fmt.Sprintf("  target %s · env %s · AI %s · %s · %.1fs",
		nonEmpty(r.Target, "—"), nonEmpty(r.Environment, "—"), r.AIMode, reqs, float64(r.Stats.DurationMS)/1000)))
	if len(r.Stats.Incomplete) > 0 {
		fmt.Fprintln(&b, yellow("  "+report.IncompleteNote(r)))
	}
	if r.Stats.ParityChecked > 0 {
		fmt.Fprintln(&b, dim(fmt.Sprintf("  engine vs live parity: %d/%d agree", r.Stats.ParityAgreed, r.Stats.ParityChecked)))
	}
	for _, g := range report.GroupByRootCause(r) {
		if g.Kind == "control held" {
			continue
		}
		fmt.Fprintln(&b)
		fmt.Fprintf(&b, "  %s %s %s\n", sevTag(g.Cause.Severity), bold(safe(g.Cause.Title)), dim("("+g.Kind+" · "+g.Cause.ID+")"))
		for _, f := range g.Findings {
			proof := ""
			for _, m := range f.DetectedBy {
				if m == model.MethodProbe {
					proof = green(" ✓ reproduced live")
				}
			}
			status := ""
			switch f.Status {
			case model.StatusBlocked:
				status = green(" [BLOCKED]")
			case model.StatusHidden:
				status = yellow(" [HIDDEN: not served to client SDKs, still open]")
			case model.StatusUnknown:
				status = yellow(" [unconfirmed]")
			}
			fmt.Fprintf(&b, "     %s %s %s%s%s\n", sevTag(f.Severity), dim(f.ID), safe(f.Title), proof, status)
		}
	}
	var review []model.Finding
	for _, f := range r.Findings {
		if f.Status == model.StatusNeedsReview {
			review = append(review, f)
		}
	}
	if len(review) > 0 {
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, dim(fmt.Sprintf("  Claude suggests reviewing (%d) — not counted; confirm in the web UI if real", len(review))))
		for _, f := range review {
			fmt.Fprintf(&b, "   %s  %s %s\n", yellow("?"), dim(f.ID), safe(f.Title))
		}
	}
	fmt.Fprintln(&b)
	for _, p := range paths {
		if strings.Contains(filepath.Base(p), "latest") {
			fmt.Fprintln(&b, dim("  wrote "+p))
		}
	}
	fmt.Fprintln(&b, dim("  next: gatecrasher plan   (builds fix plans; nothing changes until a human approves)"))
	return b.String()
}

func sevLine(r *model.Report) string {
	var parts []string
	for _, s := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow} {
		if c := r.Stats.BySeverity[s.String()]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, s))
		}
	}
	return strings.Join(parts, " · ")
}

func progress(quiet bool) app.Progress {
	if quiet {
		return nil
	}
	return func(stage, msg string) {
		fmt.Fprintf(os.Stderr, "%s %s\n", cyan(fmt.Sprintf("%-9s", stage)), safe(msg))
	}
}

func cmdPlan(ctx context.Context, args []string) error {
	fs, c := newFlags("plan")
	finding := fs.String("finding", "", "plan only this finding ID")
	reportID := fs.String("report", "latest", "report to plan from")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	recs, err := a.MakePlans(ctx, *reportID, *finding)
	if err != nil {
		return err
	}
	if c.json {
		return json.NewEncoder(os.Stdout).Encode(planBriefs(recs))
	}
	for _, rec := range recs {
		printPlan(rec)
	}
	fmt.Println(dim("  approve with: gatecrasher approve <plan_id> --confirm <environment name>"))
	fmt.Println(dim("  protected environments (" + strings.Join(a.Cfg.Protected(), ", ") + "): a person approves in the web UI (gatecrasher serve) or with gatecrasher approve <plan_id> in a real terminal"))
	return nil
}

func cmdPlans(ctx context.Context, args []string) error {
	fs, c := newFlags("plans")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	recs, err := a.Store.List()
	if err != nil {
		return err
	}
	if c.json {
		return json.NewEncoder(os.Stdout).Encode(planBriefs(recs))
	}
	for _, rec := range recs {
		fmt.Printf("  %s  %-11s %-12s %s\n", bold(rec.Plan.ID), rec.State, rec.Plan.Environment, safe(rec.Plan.Title))
	}
	return nil
}

type planBrief struct {
	ID       string          `json:"id"`
	State    model.PlanState `json:"state"`
	Env      string          `json:"env"`
	Title    string          `json:"title"`
	Findings int             `json:"findings"`
	Auto     int             `json:"auto_ops"`
}

func planBriefs(recs []*model.PlanRecord) []planBrief {
	out := make([]planBrief, 0, len(recs))
	for _, r := range recs {
		auto := 0
		for _, op := range r.Plan.Operations {
			if op.Automatic {
				auto++
			}
		}
		out = append(out, planBrief{r.Plan.ID, r.State, r.Plan.Environment, redact.String(r.Plan.Title), len(r.Plan.FindingsAddressed), auto})
	}
	return out
}

func printPlan(rec *model.PlanRecord) {
	p := rec.Plan
	fmt.Println()
	fmt.Printf("  %s  %s  %s\n", bold(p.ID), envTag(p.Environment, p.Production), bold(safe(p.Title)))
	fmt.Printf("    fixes %d finding(s): %s\n", len(p.FindingsAddressed), dim(strings.Join(p.FindingsAddressed, ", ")))
	if len(p.PartiallyMitigated) > 0 {
		fmt.Printf("    %s %d finding(s), does not close them: %s\n", yellow("partially mitigates"), len(p.PartiallyMitigated), dim(strings.Join(p.PartiallyMitigated, ", ")))
	}
	for _, op := range p.Operations {
		mark := "  manual "
		if op.Automatic {
			mark = green("  change ")
		}
		fmt.Printf("  %s %s %s\n", mark, safe(op.Description), dim(diffLine(op)))
	}
	for _, im := range p.Impact {
		if im.Breaks {
			fmt.Printf("    %s %s:%d — %s\n", yellow("⚠ will break"), im.File, im.Line, safe(im.Message))
		}
	}
	if p.ExperimentWarning != "" {
		fmt.Printf("    %s %s\n", red("⚠ experiment"), safe(p.ExperimentWarning))
	}
	writeDrafts(os.Stdout, p)
}

func diffLine(op model.Operation) string {
	if len(op.Body) == 0 {
		return ""
	}
	var parts []string
	keys := make([]string, 0, len(op.Body))
	for k := range op.Body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s: %v → %v", k, op.Before[k], op.Body[k]))
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func cmdApprove(ctx context.Context, args []string) error { return approve(ctx, args, newGate()) }

// approve records an approval for one plan. A protected environment is
// approved only by a person at a real terminal who types the environment
// name and the end of the plan hash; --confirm works for the others.
func approve(ctx context.Context, args []string, g *gate) error {
	fs, c := newFlags("approve")
	confirm := fs.String("confirm", "", "the exact environment name (not accepted for protected environments)")
	contaminate := fs.String("contaminate", "", "type contaminate-experiment when the plan touches a running experiment")
	by := fs.String("by", currentUser(), "approver name for the audit log (recorded as claimed when it is not the OS user)")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if id == "" {
		return errors.New("usage: gatecrasher approve <plan_id> [--confirm <env>]")
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	pending, err := a.Store.Get(id)
	if err != nil {
		return err
	}
	typedEnv, typedContaminate := *confirm, *contaminate
	if isProtected(a, pending.Plan) {
		if err := passkeyRefusal(a, pending.Plan.Environment); err != nil {
			return refused(a, g, *by, id, err)
		}
		if err := g.refusal(pending.Plan.Environment, *confirm != ""); err != nil {
			return refused(a, g, *by, id, err)
		}
		printPlan(pending)
		if typedEnv, err = g.confirm(pending.Plan); err != nil {
			return refused(a, g, *by, id, err)
		}
		if pending.Plan.ExperimentWarning != "" && typedContaminate == "" {
			fmt.Fprintf(g.out, "    type %s to accept the experiment impact: ", fixes.ContaminateToken)
			if typedContaminate, err = g.readLine(); err != nil {
				return refused(a, g, *by, id, err)
			}
		}
	} else if *confirm != "" && *confirm != pending.Plan.Environment {
		return refused(a, g, *by, id, fmt.Errorf("--confirm %q does not match this plan's environment %q", *confirm, pending.Plan.Environment))
	}
	rec, err := a.Approve(id, *by, g.channel(), typedEnv, typedContaminate)
	if err != nil {
		return err
	}
	fmt.Printf("  %s approved by %s until %s (hash %s…)\n", bold(rec.Plan.ID), *by,
		rec.Approval.ExpiresAt.Local().Format("15:04"), rec.Plan.Hash[:12])
	return nil
}

// passkeyNeeded is the terminal's answer for a protected environment once a
// passkey is required.
const passkeyNeeded = "Production changes need a passkey: approve, apply and roll back in the web UI (gatecrasher serve)"

// passkeyRefusal is the terminal's answer once a passkey is registered (or
// required): a protected environment is then approved in the web UI with
// the passkey, not by typing in a terminal. It also refuses when the passkey
// requirement is recorded but no passkey can be loaded, or cannot be
// established.
func passkeyRefusal(a *app.App, env string) error {
	return passkeyRefusalFor(a, env, "approve")
}

// passkeyRefusalFor is passkeyRefusal for one terminal action: "approve",
// "apply" or "roll back".
func passkeyRefusalFor(a *app.App, env, verb string) error {
	err := a.PasskeyGate()
	switch {
	case err == nil:
		return nil
	case errors.Is(err, app.ErrPasskeyRequired):
		return fmt.Errorf("refusing to %s a change to the protected environment %q: %s", verb, env, passkeyNeeded)
	}
	return fmt.Errorf("refusing to %s a change to the protected environment %q: %w", verb, env, err)
}

// protectedWriteRefusal is the terminal gate of apply and rollback: for a
// plan that changes a protected environment, once a passkey is registered
// or required, the change is made in the web UI with the passkey. The
// refusal is written to the audit log. Unprotected plans, and installs with
// no passkey, are unaffected. The in-process App.Apply and App.Rollback
// below this gate are unchanged.
func protectedWriteRefusal(a *app.App, g *gate, id, stage string) error {
	rec, err := a.Store.Get(id)
	if err != nil || !isProtected(a, rec.Plan) {
		return nil // the action itself reports an unknown plan
	}
	verb := stage
	if stage == "rollback" {
		verb = "roll back"
	}
	if err := passkeyRefusalFor(a, rec.Plan.Environment, verb); err != nil {
		return refusedAt(a, g, currentUser(), id, stage, err)
	}
	return nil
}

// isProtected reports whether a plan changes a protected environment:
// either it was planned as one, or the configuration protects it now.
func isProtected(a *app.App, p model.Plan) bool {
	return p.Production || a.Cfg.IsProtected(p.Environment)
}

// refused writes a refused approval to the audit log and returns err.
func refused(a *app.App, g *gate, by, planID string, err error) error {
	return refusedAt(a, g, by, planID, "approve", err)
}

// refusedAt writes a refused action (stage) to the audit log and returns err.
func refusedAt(a *app.App, g *gate, by, planID, stage string, err error) error {
	if a.Log != nil {
		_, _ = a.Log.Append(by, audit.ActionRefuse, planID, map[string]any{
			"stage": stage, "channel": g.channel(), "os_user": fixes.OSUser(), "reason": err.Error(),
		})
	}
	return err
}

func cmdReject(ctx context.Context, args []string) error {
	fs, c := newFlags("reject")
	reason := fs.String("reason", "rejected from CLI", "reason for the audit log")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	_, err = a.Reject(id, currentUser(), *reason)
	return err
}

func cmdApply(ctx context.Context, args []string) error {
	fs, c := newFlags("apply")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	g := newGate()
	a, err := loadWriter(c, g)
	if err != nil {
		return err
	}
	if err := protectedWriteRefusal(a, g, id, "apply"); err != nil {
		return err
	}
	rec, err := a.Apply(ctx, id)
	if err != nil {
		return err
	}
	fmt.Printf("  %s applied; live in %.1fs\n", bold(rec.Plan.ID), float64(rec.TookMS)/1000)
	return nil
}

func cmdVerify(ctx context.Context, args []string) error {
	fs, c := newFlags("verify")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	rec, err := a.Verify(ctx, id, currentUser())
	if err != nil {
		return err
	}
	printVerify(rec.Verify, c.json)
	if !verify.AllBlocked(rec.Verify) {
		return findingsErr{len(rec.Verify)}
	}
	return nil
}

func printVerify(rows []model.VerifyRow, asJSON bool) {
	if asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(rows)
		return
	}
	for _, r := range rows {
		after := red(string(r.After))
		switch r.After {
		case model.StatusBlocked:
			after = green(string(r.After))
		case model.StatusHidden:
			after = yellow(string(r.After) + " (still open)")
		}
		fmt.Printf("  %s  %s → %s  %s\n", dim(r.FindingID), r.Before, after, safe(r.Title))
		fmt.Printf("      %s\n", dim(safe(r.Proof)))
	}
	if n := verify.StillOpen(rows); n > 0 {
		fmt.Printf("  %s\n", yellow(fmt.Sprintf("%d finding(s) still open after this plan", n)))
	}
}

func cmdRollback(ctx context.Context, args []string) error {
	fs, c := newFlags("rollback")
	id, rest := splitID(args)
	if err := fs.Parse(rest); err != nil {
		return err
	}
	g := newGate()
	a, err := loadWriter(c, g)
	if err != nil {
		return err
	}
	if err := protectedWriteRefusal(a, g, id, "rollback"); err != nil {
		return err
	}
	rec, err := a.Rollback(ctx, id, currentUser())
	if err != nil {
		return err
	}
	fmt.Printf("  %s rolled back (state: %s)\n", bold(rec.Plan.ID), rec.State)
	return nil
}

func cmdFixAll(ctx context.Context, args []string) error { return fixAll(ctx, args, newGate()) }

// fixAll walks every pending plan: show the card, ask a human to type
// the environment name, apply, then verify. Nothing is auto-approved, and
// plans for protected environments are refused unless a person is at a
// real terminal.
func fixAll(ctx context.Context, args []string, g *gate) error {
	fs, c := newFlags("fix-all")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := loadWriter(c, g)
	if err != nil {
		return err
	}
	recs, err := pendingPlans(a)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		if recs, err = a.MakePlans(ctx, "latest", ""); err != nil {
			return err
		}
	}
	var applied []string
	var gateErr error
	for _, rec := range recs {
		if !hasAutomatic(rec.Plan) {
			printPlan(rec)
			fmt.Println(dim("    guidance only (PR draft / manual step) — nothing to apply"))
			continue
		}
		printPlan(rec)
		var typed string
		if isProtected(a, rec.Plan) {
			if err := passkeyRefusal(a, rec.Plan.Environment); err != nil {
				gateErr = refused(a, g, currentUser(), rec.Plan.ID, err)
				fmt.Println("    " + red(safe(err.Error())))
				continue
			}
			if err := g.refusal(rec.Plan.Environment, false); err != nil {
				gateErr = refused(a, g, currentUser(), rec.Plan.ID, err)
				fmt.Println("    " + red(safe(err.Error())))
				continue
			}
			typed, err = g.confirm(rec.Plan)
			if errors.Is(err, errSkipped) {
				fmt.Println(dim("    skipped"))
				continue
			}
			if err != nil {
				_ = refused(a, g, currentUser(), rec.Plan.ID, err)
				fmt.Println("    " + red(safe(err.Error())))
				continue
			}
		} else {
			fmt.Fprintf(g.out, "    type %s to approve, or press Enter to skip: ", bold(rec.Plan.Environment))
			typed, _ = g.readLine()
			if typed == "" {
				fmt.Println(dim("    skipped"))
				continue
			}
			if typed != rec.Plan.Environment {
				fmt.Println("    " + red(fmt.Sprintf("that is not the environment name (expected %q); skipped", rec.Plan.Environment)))
				continue
			}
		}
		contaminate := ""
		if rec.Plan.ExperimentWarning != "" {
			fmt.Fprintf(g.out, "    type %s to accept the experiment impact: ", fixes.ContaminateToken)
			contaminate, _ = g.readLine()
		}
		if _, err := a.Approve(rec.Plan.ID, currentUser(), g.channel(), typed, contaminate); err != nil {
			fmt.Println("    " + red(safe(err.Error())))
			continue
		}
		done, err := a.Apply(ctx, rec.Plan.ID)
		if err != nil {
			fmt.Println("    " + red(safe(err.Error())))
			continue
		}
		fmt.Printf("    %s live in %.1fs\n", green("applied"), float64(done.TookMS)/1000)
		applied = append(applied, rec.Plan.ID)
	}
	allBlocked := true
	for _, id := range applied {
		rec, err := a.Verify(ctx, id, currentUser())
		if err != nil {
			return err
		}
		fmt.Println()
		fmt.Println(bold("  re-attack " + id))
		printVerify(rec.Verify, false)
		allBlocked = allBlocked && verify.AllBlocked(rec.Verify)
	}
	if gateErr != nil {
		return gateErr
	}
	if len(applied) > 0 && !allBlocked {
		return findingsErr{1}
	}
	return nil
}

// pendingPlans returns plans still waiting for a decision, so fix-all reuses
// plans built earlier (CLI or web UI) instead of duplicating them.
func pendingPlans(a *app.App) ([]*model.PlanRecord, error) {
	all, err := a.Store.List()
	if err != nil {
		return nil, err
	}
	var out []*model.PlanRecord
	for _, r := range all {
		if r.State == model.PlanPending {
			out = append(out, r)
		}
	}
	return out, nil
}

func hasAutomatic(p model.Plan) bool {
	for _, op := range p.Operations {
		if op.Automatic {
			return true
		}
	}
	return false
}

func cmdReport(ctx context.Context, args []string) error {
	fs, c := newFlags("report")
	format := fs.String("format", "html", "html|md|json|sarif")
	id := fs.String("id", "latest", "report id")
	out := fs.String("o", "", "write to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	r, err := a.LoadReport(*id)
	if err != nil {
		return err
	}
	var w io.Writer = os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "html":
		return report.WriteHTML(w, r)
	case "md", "markdown":
		return report.WriteMarkdown(w, r)
	case "json":
		if c.json {
			return report.WriteCompactJSON(w, r)
		}
		return report.WriteJSON(w, r)
	case "sarif":
		return report.WriteSARIF(w, r)
	}
	return fmt.Errorf("unknown format %q", *format)
}

func cmdParity(ctx context.Context, args []string) error {
	fs, c := newFlags("parity")
	env := fs.String("env", "", "environment")
	n := fs.Int("n", 1000, "random identities to compare")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	if *env == "" {
		*env = a.Cfg.Flagsmith.Environments[len(a.Cfg.Flagsmith.Environments)-1]
	}
	e, err := a.Environment(ctx, *env)
	if err != nil {
		return err
	}
	p, _, _ := a.Project(ctx)
	segs, err := a.Admin.Segments(ctx, p.ID)
	if err != nil {
		return err
	}
	doc, err := a.Admin.EnvironmentDocument(ctx, e.APIKey)
	if err != nil {
		return err
	}
	eng, err := flagsmith.NewEngine(doc)
	if err != nil {
		return err
	}
	fresh, err := a.Admin.Environment(ctx, e.APIKey)
	if err != nil {
		return err
	}
	feats, err := a.Admin.Features(ctx, p.ID)
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := parity.RunLive(ctx, eng, flagsmith.NewSDK(a.HTTP, a.Cfg.Flagsmith.APIURL, e.APIKey), *n, segs, parity.LiveFor(*fresh, feats))
	if err != nil {
		return err
	}
	if c.json {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	fmt.Printf("  engine vs live: %s agree (%d errors) in %.1fs — %s\n", bold(fmt.Sprintf("%d of %d", res.Agreed, res.Checked)),
		res.Errors, time.Since(start).Seconds(), app.EngineVersion())
	for i, m := range res.Mismatches {
		if i == 10 {
			break
		}
		fmt.Printf("    mismatch: %s\n", safe(fmt.Sprintf("%+v", m)))
	}
	if res.Agreed != res.Checked {
		return findingsErr{res.Checked - res.Agreed}
	}
	return nil
}

func cmdAuditLog(ctx context.Context, args []string) error {
	fs, c := newFlags("audit-log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := load(c)
	if err != nil {
		return err
	}
	es, err := a.Log.Entries()
	if err != nil {
		return err
	}
	ok, broken, err := a.Log.Verify()
	if c.json {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"valid": ok && err == nil, "broken_at": broken, "entries": len(es)})
	}
	for _, e := range es {
		fmt.Printf("  %4d %s %-12s %-10s %s %s\n", e.Seq, dim(e.Time), e.Action, e.Actor, e.PlanID, dim(e.Hash[:12]))
	}
	if ok && err == nil {
		fmt.Println(green(fmt.Sprintf("  chain valid: %d entries", len(es))))
		return nil
	}
	return fmt.Errorf("audit chain BROKEN at entry %d", broken)
}

func splitID(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func currentUser() string {
	for _, k := range []string{"GATECRASHER_USER", "USER", "USERNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "cli"
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
