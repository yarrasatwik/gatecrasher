package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/ai"
	"github.com/yarrasatwik/gatecrasher/internal/attacks"
	"github.com/yarrasatwik/gatecrasher/internal/flagsmith"
	"github.com/yarrasatwik/gatecrasher/internal/httpx"
	"github.com/yarrasatwik/gatecrasher/internal/mapper"
	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/parity"
	"github.com/yarrasatwik/gatecrasher/internal/recon"
	"github.com/yarrasatwik/gatecrasher/internal/redact"
	"github.com/yarrasatwik/gatecrasher/internal/report"
	"github.com/yarrasatwik/gatecrasher/internal/secrets"
	"github.com/yarrasatwik/gatecrasher/internal/severity"
)

// Progress receives stage updates ("recon", "classify", "map", ...).
type Progress func(stage, msg string)

// AuditOptions selects what an audit run does.
type AuditOptions struct {
	// Target overrides cfg.TargetURL; empty with Outside=false skips recon.
	Target string
	// Environment is the environment mapped from the inside.
	Environment string
	// Outside runs recon + classification against the target site.
	Outside bool
	// Inside runs the settings audit and the engine map (needs an org key).
	Inside bool
	// ParitySamples cross-checks N random identities engine vs live (0 = skip).
	ParitySamples int
	// Explain asks the AI (or templates) for plain-English explanations.
	Explain bool
	// Fast skips AI calls (deterministic classification only); watch-mode
	// re-checks use it so an alert never waits on a model round-trip.
	Fast bool
	// Budget caps the requests this run may send (0 = probes.max_requests
	// from the config, which is 0 = no cap). Stages the cap stops are
	// reported "incomplete (budget)", never safe.
	Budget int
	// Progress receives stage updates; may be nil.
	Progress Progress

	// budget, when set, replaces the one Audit builds from Budget (watch
	// re-checks share an hourly allowance).
	budget *httpx.Budget
}

// Audit runs the configured stages and returns the finalized report. It
// never writes to Flagsmith.
func (a *App) Audit(ctx context.Context, o AuditOptions) (*model.Report, error) {
	start := time.Now()
	say := o.Progress
	if say == nil {
		say = func(string, string) {}
	}
	if o.Target == "" {
		o.Target = a.Cfg.TargetURL
	}
	if o.Environment == "" {
		o.Environment = a.defaultEnv()
	}
	b := o.budget
	if b == nil {
		limit := int64(o.Budget)
		if limit <= 0 {
			limit = int64(a.Cfg.Probes.MaxRequests)
		}
		b = httpx.NewBudget(limit)
	}
	ctx = httpx.WithBudget(ctx, b)
	// Within this run an identical AI prompt is sent once and its reply shared.
	ctx = ai.WithCallCache(ctx)
	r := &model.Report{
		SchemaVersion: model.SchemaVersion, ID: newReportID(), Tool: report.ToolName, Version: Version,
		CreatedAt: time.Now().UTC(), Target: o.Target, Project: a.Cfg.Flagsmith.Project,
		Environment: o.Environment, AIMode: string(a.AI.Mode()), Scope: a.Cfg.Lock().Entries(),
		Stats: model.Stats{StageMS: map[string]int64{}, StageRequests: map[string]int64{}, Budget: b.Max()},
	}
	tr := &tracker{b: b, r: r}
	stage := func(name string, fn func() error) error {
		t := time.Now()
		err := fn()
		r.Stats.StageMS[name] = time.Since(t).Milliseconds()
		return err
	}
	cls := map[string]model.Category{}
	if o.Outside && o.Target != "" {
		if err := stage("recon", func() error { return a.outside(ctx, r, o.Target, cls, say, tr) }); err != nil {
			return nil, err
		}
	}
	if o.Inside {
		if a.Admin == nil {
			r.Notes = append(r.Notes, "Inside view skipped: no organisation API key (GATECRASHER_ORG_API_KEY).")
		} else if err := stage("map", func() error { return a.inside(ctx, r, o, cls, say, tr) }); err != nil {
			return nil, err
		}
	}
	say("severity", "applying deterministic severity rules")
	for i := range r.Findings {
		if r.Findings[i].Environment == "" {
			r.Findings[i].Environment = o.Environment
		}
	}
	dropLiveUnreleased(r, cls)
	dedupe(r)
	a.consolidate(r)
	severity.AssignAll(r.Findings)
	severity.Sort(r.Findings)
	if o.Explain {
		_ = stage("explain", func() error {
			say("explain", fmt.Sprintf("explaining %d findings · AI %s", len(r.Findings), a.AI.Mode()))
			// Parallel (ai.concurrency), index-aligned: output order never
			// depends on which call finishes first.
			exps := a.AI.ExplainAll(ctx, r.Findings, func(f model.Finding) bool {
				return f.Status == model.StatusNeedsReview // shown with the AI's reason, not explained as fact
			})
			for i, e := range exps {
				if e != nil {
					r.Findings[i].Explanation = e
				}
			}
			return nil
		})
	}
	r.Stats.ProbesSent = b.Used()
	if n := report.IncompleteNote(r); n != "" {
		r.Notes = append(r.Notes, fmt.Sprintf("%s (budget %d requests, %d used)", n, b.Max(), b.Used()))
	}
	if len(r.Stats.StageRequests) == 0 {
		r.Stats.StageRequests = nil
	}
	r.Stats.DurationMS = time.Since(start).Milliseconds()
	report.Finalize(r)
	say("done", report.Headline(r))
	return r, nil
}

func (a *App) defaultEnv() string {
	for _, e := range a.Cfg.Flagsmith.Environments {
		if a.Cfg.IsProduction(e) {
			return e
		}
	}
	if len(a.Cfg.Flagsmith.Environments) > 0 {
		return a.Cfg.Flagsmith.Environments[0]
	}
	return "Production"
}

// outside runs recon and classification: what any visitor can see.
func (a *App) outside(ctx context.Context, r *model.Report, target string, cls map[string]model.Category, say Progress, tr *tracker) error {
	say("recon", "fetching "+redact.String(target)+" and its scripts")
	var res *recon.Result
	err := tr.stage("recon", func() (err error) {
		if res, err = recon.Run(ctx, a.HTTP, recon.ReconConfig{TargetURL: target, APIURL: a.Cfg.Flagsmith.APIURL, MaxScripts: a.Cfg.Recon.MaxScripts, ChunkDepth: a.Cfg.Recon.ChunkDepth, SuppliedKeys: a.Cfg.ClientKeys}); err != nil {
			return fmt.Errorf("recon: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if res == nil || res.Inventory == nil || res.Inventory.Key == "" {
		tr.mark("attack") // the budget stopped recon: there is no key to probe with
		return nil
	}
	r.Inventory = res.Inventory
	r.Notes = append(r.Notes, res.Notes...)
	for _, l := range res.Leaks {
		r.Findings = append(r.Findings, model.Finding{
			ID: model.MakeFindingID(model.FSecretExposed, "", "bundle-server-key", fmt.Sprint(l)), Type: model.FSecretExposed,
			Severity: model.SevCritical, Title: "Server-side Flagsmith key shipped in the JavaScript bundle",
			Subject: "bundle", Category: model.CatSecret, DetectedBy: []model.Method{model.MethodDeterministic},
			Confirmed: true, Status: model.StatusExploitable,
			Evidence: []model.Evidence{{Kind: "bundle", Note: redact.String(fmt.Sprint(l))}},
		})
	}
	say("recon", fmt.Sprintf("client key found at %s; %d flags visible", strings.Join(res.Inventory.KeySources, ", "), len(res.Inventory.Flags)))
	// Trait hypotheses need only the inventory, not the classification, so
	// the model is asked for both at once. AI calls spend no probe budget,
	// so whether the attack stage will run is already known here.
	var hypo <-chan hypotheses
	if !tr.b.Exhausted() {
		hypo = a.startHypothesize(ctx, res.Inventory)
	}
	say("classify", "classifying flag names and values · AI "+string(a.AI.Mode()))
	classes, mode := a.AI.Classify(ctx, res.Inventory)
	r.AIMode = string(mode)
	// The AI suggests; deterministic rules or a human decide. Only confirmed
	// categories reach the severity rules and the settings audit.
	r.Classifications = adjudicate(classes, res.Inventory, r.Environment, r.CreatedAt, a.confirmedFindings())
	for flag, cat := range trustedCategories(r.Classifications) {
		cls[flag] = cat
	}
	r.Findings = append(r.Findings, leakFindings(r.Classifications, res.Inventory, r.Environment)...)
	if a.AI.Mode().On() {
		agree := 0
		for i, f := range res.Inventory.Flags {
			if i < len(classes) && secrets.Classify(f).Category == classes[i].Category {
				agree++
			}
		}
		if n := len(res.Inventory.Flags); n > 0 {
			v := float64(agree) / float64(n)
			r.Stats.AIHeuristicAgree = &v
		}
	}
	if err := tr.stage("attack", func() error { return a.outsideAttacks(ctx, r, cls, say, hypo) }); err != nil {
		return err
	}
	dropLiveUnreleased(r, cls)
	return nil
}

// hypotheses is the result of one Hypothesize call.
type hypotheses struct {
	hs   []ai.Hypothesis
	mode ai.Mode
}

// startHypothesize asks for trait hypotheses in the background. The channel
// is buffered, so the goroutine never blocks when nobody reads the result.
func (a *App) startHypothesize(ctx context.Context, inv *model.PublicInventory) <-chan hypotheses {
	ch := make(chan hypotheses, 1)
	go func() {
		names := make([]string, 0, len(inv.Flags))
		for _, f := range inv.Flags {
			names = append(names, f.Name)
		}
		u, _ := url.Parse(inv.TargetURL)
		host := ""
		if u != nil {
			host = u.Hostname()
		}
		hs, mode := a.AI.Hypothesize(ctx, names, inv.TraitKeys, host)
		ch <- hypotheses{hs, mode}
	}()
	return ch
}

// outsideAttacks consumes the classified public inventory using only the SDK.
// hypo carries the trait hypotheses started alongside classification; when
// it is nil they are asked for here.
func (a *App) outsideAttacks(ctx context.Context, r *model.Report, cls map[string]model.Category, say Progress, hypo <-chan hypotheses) error {
	inv := r.Inventory
	if hypo == nil {
		hypo = a.startHypothesize(ctx, inv)
	}
	sdk := flagsmith.NewSDK(a.HTTP, inv.APIURL, inv.Key)
	base, err := sdk.Identify(ctx, probeID(), nil)
	if err != nil {
		return fmt.Errorf("attack baseline: %w", err)
	}
	h := <-hypo
	hs, mode := h.hs, h.mode
	if !mode.On() {
		r.AIMode = string(mode)
	}
	say("attack", fmt.Sprintf("testing %d trait hypotheses and configured test identities", len(hs)))
	clientIDs := a.Cfg.ClientSetsIdentifier == nil || *a.Cfg.ClientSetsIdentifier
	runner := attacks.New(sdk, attacks.Options{Environment: r.Environment, TestIdentities: a.Cfg.TestIdentities,
		MaxHypotheses: a.Cfg.Probes.MaxHypotheses, MaxCombos: a.Cfg.Probes.MaxCombos,
		RerollSamples: a.Cfg.RerollSamples(), ClientSetsIdentifier: clientIDs})
	findings, err := runner.Run(ctx, base.Flags, hs)
	for i := range findings {
		if c, ok := cls[findings[i].Subject]; ok {
			findings[i].Category = c
		}
	}
	r.Findings = append(r.Findings, findings...)
	if err != nil {
		return fmt.Errorf("outside attacks: %w", err)
	}
	return nil
}

var leakTypes = map[model.Category]model.FindingType{
	model.CatSecret:            model.FSecretExposed,
	model.CatInternalURL:       model.FInternalURL,
	model.CatUnreleasedProduct: model.FUnreleasedProduct,
	model.CatPricing:           model.FPricingLeak,
	model.CatPII:               model.FPIILeak,
	model.CatPossibleSecret:    model.FPossibleSecret,
}

var leakTitles = map[model.FindingType]string{
	model.FSecretExposed:     "Secret in a client-visible flag value: %s",
	model.FInternalURL:       "Internal URL leaked to every browser: %s",
	model.FUnreleasedProduct: "Unreleased product leaked through flag: %s",
	model.FPricingLeak:       "Pricing data visible to every browser: %s",
	model.FPIILeak:           "Personal data in a client-visible flag: %s",
	model.FPossibleSecret:    "Possible secret in a client-visible flag (needs review): %s",
}

// configLeak turns a sensitive classification of a public flag into a finding.
func configLeak(c model.Classification, inv *model.PublicInventory, env string) model.Finding {
	t := leakTypes[c.Category]
	var view model.FlagView
	for _, f := range inv.Flags {
		if f.Name == c.Flag {
			view = f
		}
	}
	u := strings.TrimRight(inv.APIURL, "/") + "/flags/"
	return model.Finding{
		ID: model.MakeFindingID(t, env, c.Flag), Type: t, Title: fmt.Sprintf(leakTitles[t], c.Flag),
		Environment: env, Subject: c.Flag, Category: c.Category,
		DetectedBy: []model.Method{c.Method}, Confirmed: true, Status: model.StatusExploitable,
		Repro: flagsmith.Repro("GET", u, nil),
		Evidence: []model.Evidence{{Kind: "request", Request: flagsmith.Repro("GET", u, nil),
			Response: redact.String(fmt.Sprintf("%s = %s (%d bytes)", view.Name, view.Preview, view.Size)),
			Note:     redact.String(c.Rationale)}},
	}
}

// inside runs the read-only inside map: settings, segments, the official
// engine over the environment document, live cross-checks and parity.
func (a *App) inside(ctx context.Context, r *model.Report, o AuditOptions, cls map[string]model.Category, say Progress, tr *tracker) error {
	var (
		eng   *flagsmith.Engine
		env   flagsmith.Environment
		segs  []flagsmith.Segment
		feats []flagsmith.Feature
		reach []model.Reachable
		opts  mapper.Options
		sdk   *flagsmith.SDK
		run   map[string]string
		known bool
		sett  []model.EnvSettings

		idFindings []model.Finding
	)
	err := tr.stage("map", func() error {
		proj, _, err := a.Project(ctx)
		if err != nil {
			return fmt.Errorf("inside view: %w", err)
		}
		env, err = a.Environment(ctx, o.Environment)
		if err != nil {
			return err
		}
		say("map", fmt.Sprintf("reading settings, features and segments of %s / %s", proj.Name, env.Name))
		if feats, err = a.Admin.Features(ctx, proj.ID); err != nil {
			return fmt.Errorf("features: %w", err)
		}
		if segs, err = a.Admin.Segments(ctx, proj.ID); err != nil {
			return fmt.Errorf("segments: %w", err)
		}
		// Settings are security-relevant and change at runtime: always read them
		// fresh instead of trusting the cached environment list.
		fresh, err := a.Admin.Environment(ctx, env.APIKey)
		if err != nil {
			return fmt.Errorf("environment settings: %w", err)
		}
		env = *fresh
		envs := []flagsmith.Environment{env}
		var served map[string]bool
		servedProof := ""
		if len(cls) == 0 {
			served, servedProof = a.classifyFromAdmin(ctx, env, cls, o.Fast)
		}
		settings, setFindings := mapper.SettingsAudit(envs, feats, cls)
		for i := range setFindings {
			// The flag list was just read with the public client key: a sensitive
			// flag in it is reproduced exposure, not only a setting.
			if f := &setFindings[i]; f.Type == model.FFlagNotServerOnly && served[f.Subject] {
				f.DetectedBy = appendMethod(f.DetectedBy, model.MethodProbe)
				f.Evidence = append(f.Evidence, model.Evidence{Kind: "request", Request: servedProof,
					Note: redact.String(fmt.Sprintf("The public client key received %q.", f.Subject))})
			}
		}
		sett = settings
		r.Settings = settings
		r.Findings = append(r.Findings, setFindings...)

		say("map", "loading the environment document into Flagsmith's evaluation engine")
		doc, err := a.envDocument(ctx, env)
		if err != nil {
			return fmt.Errorf("environment document: %w", err)
		}
		e, err := flagsmith.NewEngine(doc)
		if err != nil {
			return err
		}
		eng = e
		opts = mapper.Options{Environment: env.Name, ServerOnlyTraits: a.Cfg.ServerOnlyTraits,
			ClientSetsIdentifier: *a.Cfg.ClientSetsIdentifier, Classifications: cls}
		reach = mapper.Map(eng, segs, feats, settings, opts)
		say("map", fmt.Sprintf("engine found %d reachable flag states", len(reach)))

		run, known = a.runningExperiments(ctx, env, feats)
		sdk = flagsmith.NewSDK(a.HTTP, a.Cfg.Flagsmith.APIURL, env.APIKey)
		idFindings = a.identityExposure(ctx, eng, env)
		return nil
	})
	if err != nil {
		return err
	}
	if eng == nil {
		// The budget stopped the map before the engine existed: nothing
		// after it can run, and none of it may read as "checked".
		tr.mark("verify")
		if o.ParitySamples > 0 {
			tr.mark("parity")
		}
		return nil
	}
	if !known && !tr.hit("map") {
		r.Notes = append(r.Notes, "Experiment status unknown: the Experimentation API could not be read in this environment.")
	}
	say("verify", "cross-checking every engine result against the live Flags API (transient identities)")
	var verified map[string]liveResult
	_ = tr.stage("verify", func() error {
		verified = a.crossCheck(ctx, sdk, reach)
		return nil
	})
	verifyCut := tr.hit("verify")
	r.Reachability = reach
	findings := mapper.ForgeableFindings(reach, opts)
	findings = append(findings, variantFindings(eng, reach, env.Name)...)
	serverOnly := serverOnlyFlags(sett, env.Name)
	for i := range findings {
		engineStatus := findings[i].Status
		if v, ok := verified[findingKey(findings[i])]; ok {
			markLive(&findings[i], v)
		} else if verifyCut {
			// Not cross-checked: the engine says so, the live API was never asked.
			findings[i].Notes = append(findings[i].Notes, budgetSkipNote)
			refine(&findings[i], eng, run, known)
			continue
		}
		refine(&findings[i], eng, run, known)
		markHidden(&findings[i], engineStatus, serverOnly)
	}
	r.Findings = append(r.Findings, findings...)
	r.Findings = append(r.Findings, idFindings...)

	if o.ParitySamples > 0 {
		say("parity", fmt.Sprintf("engine vs live parity over %d random identities", o.ParitySamples))
		_ = tr.stage("parity", func() error {
			pr, err := parity.RunLive(ctx, eng, sdk, o.ParitySamples, segs, parity.LiveFor(env, feats))
			if err != nil && !errors.Is(err, context.Canceled) {
				r.Notes = append(r.Notes, "parity: "+redact.String(err.Error()))
			}
			r.Stats.ParityChecked, r.Stats.ParityAgreed = pr.Checked, pr.Agreed
			return nil
		})
	}
	return nil
}

// envDocument prefers a configured server-side key and falls back to the
// admin document endpoint.
func (a *App) envDocument(ctx context.Context, env flagsmith.Environment) (json.RawMessage, error) {
	if k := a.Cfg.ServerKeys[env.Name]; k != "" {
		if d, err := flagsmith.EnvironmentDocumentServerKey(ctx, a.HTTP, a.Cfg.Flagsmith.APIURL, k); err == nil {
			return d, nil
		}
	}
	return a.Admin.EnvironmentDocument(ctx, env.APIKey)
}

// classifyFromAdmin classifies flag values from the environment's own
// /flags/ response when the audit has no outside stage (CI mode). It returns
// the flags the public client key received and the request that showed it.
func (a *App) classifyFromAdmin(ctx context.Context, env flagsmith.Environment, cls map[string]model.Category, fast bool) (served map[string]bool, request string) {
	sdk := flagsmith.NewSDK(a.HTTP, a.Cfg.Flagsmith.APIURL, env.APIKey)
	flags, ev, err := sdk.EnvironmentFlags(ctx)
	if err != nil {
		return nil, ""
	}
	served, request = map[string]bool{}, ev.Request
	for n := range flags {
		served[n] = true
	}
	inv := &model.PublicInventory{APIURL: a.Cfg.Flagsmith.APIURL}
	for _, n := range flags.Names() {
		f := flags[n]
		inv.Flags = append(inv.Flags, model.FlagView{Name: n, FeatureID: f.FeatureID, Enabled: f.Enabled, RawValue: f.Value,
			ValueType: valueType(f.Value), Preview: redact.String(trim(flagsmith.ValueString(f.Value), 80))})
	}
	if fast {
		det := make([]model.Classification, len(inv.Flags))
		for i, f := range inv.Flags {
			det[i] = secrets.Classify(f)
		}
		for flag, cat := range trustedCategories(adjudicate(det, inv, env.Name, time.Now().UTC(), nil)) {
			cls[flag] = cat
		}
		return served, request
	}
	classes, _ := a.AI.Classify(ctx, inv)
	for flag, cat := range trustedCategories(adjudicate(classes, inv, env.Name, time.Now().UTC(), a.confirmedFindings())) {
		cls[flag] = cat
	}
	return served, request
}

// runningExperiments maps flag name → running experiment. known=false when
// the Experimentation API is unavailable.
func (a *App) runningExperiments(ctx context.Context, env flagsmith.Environment, features []flagsmith.Feature) (map[string]string, bool) {
	exps, err := a.Admin.Experiments(ctx, env.APIKey)
	if err != nil {
		return nil, false
	}
	byID := map[int]string{}
	for _, f := range features {
		byID[f.ID] = f.Name
	}
	out := map[string]string{}
	for _, e := range exps {
		if e.Running() {
			if n := byID[e.FeatureID()]; n != "" {
				out[n] = e.Name
			}
		}
	}
	return out, true
}

type liveResult struct {
	ok       bool
	evidence model.Evidence
	repro    string
}

func reachKey(env, flag, seg string, traits map[string]string, id string) string {
	keys := make([]string, 0, len(traits))
	for k, v := range traits {
		keys = append(keys, k+"="+v)
	}
	sort.Strings(keys)
	return env + "|" + flag + "|" + seg + "|" + strings.Join(keys, "&") + "|" + id
}

func traitString(t map[string]string) string {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+t[k])
	}
	return strings.Join(parts, " + ")
}

func findingKey(f model.Finding) string {
	flag := ""
	if len(f.Unlocked) > 0 {
		flag = f.Unlocked[0].Flag
	}
	seg := f.Subject
	if f.Type == model.FVariantReroll || f.Type == model.FExperimentRigging {
		seg = ""
	}
	return reachKey(f.Environment, flag, seg, f.Traits, f.ProofID)
}

// crossCheck replays each engine-computed input against the live SDK API
// with a transient identity and records whether Flagsmith agrees.
func (a *App) crossCheck(ctx context.Context, sdk *flagsmith.SDK, reach []model.Reachable) map[string]liveResult {
	out := map[string]liveResult{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6) // bounded; the scoped client also rate-limits
	for i := range reach {
		wg.Add(1)
		sem <- struct{}{}
		go func(rc *model.Reachable) {
			defer func() { <-sem; wg.Done() }()
			id := rc.Identifier
			if id == "" {
				id = probeID()
			}
			res, err := sdk.Identify(ctx, id, rc.ForgedTraits)
			if err != nil {
				return
			}
			got, ok := res.Flags[rc.Flag]
			match := ok && got.Enabled == rc.Enabled && flagsmith.ValueString(got.Value) == rc.Value
			rc.LiveVerified = &match
			mu.Lock()
			out[reachKey(rc.Environment, rc.Flag, rc.Segment, rc.ForgedTraits, rc.Identifier)] = liveResult{ok: match, evidence: res.Evidence, repro: res.Evidence.Request}
			mu.Unlock()
		}(&reach[i])
	}
	wg.Wait()
	return out
}

// budgetSkipNote marks a finding whose live check was never sent.
const budgetSkipNote = "Not confirmed against the live API: the request budget was reached before it could be checked."

const liveMismatchNote = "Live Flags API did not reproduce the engine result; treated as unconfirmed."

func markLive(f *model.Finding, v liveResult) {
	f.Evidence = append(f.Evidence, v.evidence)
	f.Repro = v.repro
	if v.ok {
		f.DetectedBy = appendMethod(f.DetectedBy, model.MethodProbe)
		if f.Status == model.StatusExploitable {
			f.Confirmed = true
		}
		return
	}
	f.Notes = append(f.Notes, liveMismatchNote)
	f.Confirmed = false
	f.Status = model.StatusUnknown
}

// serverOnlyFlags returns the flags marked "Server-side only" in env.
func serverOnlyFlags(settings []model.EnvSettings, env string) map[string]bool {
	out := map[string]bool{}
	for _, s := range settings {
		if strings.EqualFold(s.Environment, env) {
			for _, n := range s.ServerOnlyFlags {
				out[n] = true
			}
		}
	}
	return out
}

// markHidden reports an engine-proven mechanism on a Server-side only flag
// as HIDDEN: client SDKs no longer receive the flag, so the live client
// probe cannot reproduce it, but the segment or percentage split still
// exists and a server evaluating the flag for browser-chosen input is still
// steered. HIDDEN is open, exactly as verify reports it after such a fix.
func markHidden(f *model.Finding, engineStatus model.Status, serverOnly map[string]bool) {
	if len(f.Unlocked) == 0 || !serverOnly[f.Unlocked[0].Flag] || engineStatus != model.StatusExploitable {
		return
	}
	if hasMethod(*f, model.MethodProbe) {
		return // reproduced through the client SDK after all
	}
	f.Status = model.StatusHidden
	kept := f.Notes[:0]
	for _, n := range f.Notes {
		if n != liveMismatchNote {
			kept = append(kept, n)
		}
	}
	f.Notes = append(kept, fmt.Sprintf("%q is Server-side only, so client SDKs no longer receive it, but the mechanism still exists in Flagsmith: a server that evaluates this flag for a browser-chosen identifier or client-written traits is still steered. Hidden is not fixed.", f.Unlocked[0].Flag))
}

// refine retypes identifier-only reachability as re-roll findings and
// escalates flags under a running experiment.
func refine(f *model.Finding, eng *flagsmith.Engine, running map[string]string, known bool) {
	if len(f.Unlocked) == 0 {
		return
	}
	flag := f.Unlocked[0].Flag
	if f.Type == model.FIdentifierForgery {
		// The mapper keeps the segment as subject for the live cross-check;
		// reports and fix plans are about the flag it unlocks.
		f.Subject = flag
	}
	if f.Type == model.FSegmentForgeable && len(f.Traits) > 0 && f.Status == model.StatusExploitable {
		f.Type = model.FTraitForgery
		f.ID = model.MakeFindingID(f.Type, f.Environment, flag, traitString(f.Traits))
		f.Title = fmt.Sprintf("Forging %s unlocks %s (segment %q)", traitString(f.Traits), flag, f.Subject)
	}
	if f.Type == model.FSegmentForgeable && len(f.Traits) == 0 && f.ProofID != "" {
		f.Type = model.FPercentageReroll
		f.Notes = append(f.Notes, fmt.Sprintf("Percentage-split segment %q; the browser chooses its own identifier.", f.Subject))
		f.Subject = flag
		f.HitRate = hitRate(eng, flag, f.Unlocked[0].After)
		if f.HitRate > 0 {
			f.Attempts = 1 / f.HitRate
		}
		f.Title = fmt.Sprintf("Re-rolling the identifier unlocks %s (≈%.0f%% rollout, ~%.0f tries)", flag, f.HitRate*100, f.Attempts)
		f.ID = model.MakeFindingID(f.Type, f.Environment, flag)
	}
	if f.Type == model.FVariantReroll || f.Type == model.FPercentageReroll {
		if name, ok := running[flag]; ok {
			f.Type = model.FExperimentRigging
			f.ID = model.MakeFindingID(f.Type, f.Environment, flag)
			f.Title = fmt.Sprintf("Users can pick their own group in experiment %q (%s)", name, flag)
			f.Notes = append(f.Notes,
				"Business impact: any user can choose the variant they prefer (for example the cheaper price).",
				"Data integrity: self-selected groups bias the results Flagsmith's Bayesian stats engine reports.")
		} else if !known && f.Type == model.FVariantReroll {
			f.Notes = append(f.Notes, "Experiment status unknown.")
		}
	}
}

// variantFindings builds VARIANT_REROLL findings from identifier-reachable
// multivariate values, with the spread measured by the engine.
func variantFindings(eng *flagsmith.Engine, reach []model.Reachable, env string) []model.Finding {
	byFlag := map[string][]model.Reachable{}
	for _, rc := range reach {
		if rc.Segment == "" && rc.Identifier != "" && len(rc.ForgedTraits) == 0 {
			byFlag[rc.Flag] = append(byFlag[rc.Flag], rc)
		}
	}
	var out []model.Finding
	for flag, rs := range byFlag {
		counts := variantSpread(eng, flag, 1000)
		var proofs []string
		for _, rc := range rs {
			proofs = append(proofs, fmt.Sprintf("identifier %s receives %q", rc.Identifier, rc.Value))
		}
		sort.Strings(proofs)
		f := model.Finding{
			ID: model.MakeFindingID(model.FVariantReroll, env, flag), Type: model.FVariantReroll,
			Title:       fmt.Sprintf("Users can choose their %s variant by re-rolling their identifier", flag),
			Environment: env, Subject: flag, DetectedBy: []model.Method{model.MethodEngine},
			Confirmed: true, Status: model.StatusExploitable, Variants: counts, ProofID: rs[0].Identifier,
			Unlocked: []model.FlagChange{{Flag: flag, Before: flagsmith.Flag{Enabled: rs[0].DefaultEnabled, Value: rs[0].DefaultValue}.State(),
				After: flagsmith.Flag{Enabled: rs[0].Enabled, Value: rs[0].Value}.State()}},
			Notes:    proofs,
			Evidence: []model.Evidence{{Kind: "engine", Note: fmt.Sprintf("Variant spread over 1000 identifiers: %v", counts)}},
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

func hitRate(eng *flagsmith.Engine, flag, wantState string) float64 {
	const n = 2000
	hits := 0
	for i := 0; i < n; i++ {
		fs := eng.Evaluate(fmt.Sprintf("gc-probe-rate-%d", i), nil)
		if f, ok := fs[flag]; ok && f.State() == wantState {
			hits++
		}
	}
	return float64(hits) / n
}

func variantSpread(eng *flagsmith.Engine, flag string, n int) map[string]int {
	out := map[string]int{}
	for i := 0; i < n; i++ {
		if f, ok := eng.Evaluate(fmt.Sprintf("gc-probe-spread-%d", i), nil)[flag]; ok {
			out[flagsmith.ValueString(f.Value)]++
		}
	}
	return out
}

func dedupe(r *model.Report) {
	seen := map[string]int{}
	out := r.Findings[:0]
	for _, f := range r.Findings {
		if i, ok := seen[f.ID]; ok {
			out[i] = merge(out[i], f)
			continue
		}
		seen[f.ID] = len(out)
		out = append(out, f)
	}
	r.Findings = out
}

func appendMethod(ms []model.Method, m model.Method) []model.Method {
	for _, x := range ms {
		if x == m {
			return ms
		}
	}
	return append(ms, m)
}

func mergeMethods(a, b []model.Method) []model.Method {
	for _, m := range b {
		a = appendMethod(a, m)
	}
	return a
}

func valueType(v any) string {
	switch t := v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		s := strings.TrimSpace(t)
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			return "json"
		}
		return "string"
	default:
		return "json"
	}
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func newReportID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return "r-" + time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

func probeID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return "gc-probe-" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// SaveReport writes every format to the report dir.
func (a *App) SaveReport(r *model.Report) ([]string, error) {
	return report.WriteAll(a.Cfg.ReportDir, r)
}

// LoadReport reads a canonical JSON report ("" or "latest" for the newest).
func (a *App) LoadReport(id string) (*model.Report, error) {
	p, err := a.reportPath(id)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("report %s: %w", id, err)
	}
	var r model.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("report %s: %w", id, err)
	}
	upgradeReport(&r)
	return &r, nil
}

// upgradeReport gives a report written before root causes existed the same
// grouping and counts a new audit gets, so every surface shows one headline.
func upgradeReport(r *model.Report) {
	for _, f := range r.Findings {
		if f.RootCause == "" {
			AssignRootCauses(r)
			break
		}
	}
	report.Finalize(r)
}
