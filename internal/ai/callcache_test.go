package ai

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yarrasatwik/gatecrasher/internal/model"
)

// sameFindings returns n findings that produce byte-identical explain prompts.
func sameFindings(n int) []model.Finding {
	out := make([]model.Finding, n)
	for i := range out {
		out[i] = model.Finding{Type: model.FTraitForgery, Subject: "flag_same", Title: "t", Status: model.StatusExploitable}
	}
	return out
}

func TestCallCacheSendsIdenticalPromptsOnce(t *testing.T) {
	p := newSlowProvider(t, time.Millisecond, explainReply)
	c := newClient(testAPIKey, "", p.url)
	c.SetConcurrency(4)
	fs := append(sameFindings(6), findings(2)...)

	// Without a cache every finding is its own call.
	plain := c.ExplainAll(context.Background(), fs, nil)
	if got := p.calls.Load(); got != int64(len(fs)) {
		t.Fatalf("calls without cache = %d, want %d", got, len(fs))
	}

	// With a cache the six identical prompts are sent once, in parallel or not.
	p.calls.Store(0)
	ctx := WithCallCache(context.Background())
	cached := c.ExplainAll(ctx, fs, nil)
	if got := p.calls.Load(); got != 3 {
		t.Fatalf("calls with cache = %d, want 3 (one shared + two distinct)", got)
	}
	for i := range fs {
		if cached[i] == nil || *cached[i] != *plain[i] {
			t.Fatalf("result %d differs with the cache: %+v vs %+v", i, cached[i], plain[i])
		}
	}

	// The same context reuses the replies; a new context (a new run) asks again.
	c.ExplainAll(ctx, fs, nil)
	if got := p.calls.Load(); got != 3 {
		t.Fatalf("calls after a repeat in the same run = %d, want 3", got)
	}
	c.ExplainAll(WithCallCache(context.Background()), sameFindings(2), nil)
	if got := p.calls.Load(); got != 4 {
		t.Fatalf("a new run must send again: calls = %d, want 4", got)
	}
}

func TestCallCacheDoesNotKeepFailures(t *testing.T) {
	c := newClient(testAPIKey, "", "http://127.0.0.1:1/v1/messages") // nothing listens
	ctx, cancel := context.WithTimeout(WithCallCache(context.Background()), 5*time.Second)
	defer cancel()
	if _, err := c.send(ctx, "s", "u"); err == nil {
		t.Fatal("expected a connection error")
	}
	cache := ctx.Value(callCacheKey{}).(*callCache)
	cache.mu.Lock()
	n := len(cache.m)
	cache.mu.Unlock()
	if n != 0 {
		t.Fatalf("failed call kept in the cache (%d entries)", n)
	}
}

// Classification and trait hypotheses run at the same time in an audit; the
// client still keeps at most Concurrency() calls in flight.
func TestCallSlotsBoundParallelStages(t *testing.T) {
	p := newSlowProvider(t, 3*time.Millisecond, func(user string) string {
		if strings.Contains(user, `"flag_names"`) {
			return `{"hypotheses":[{"trait_key":"plan","trait_value":"gold","why":"w"}]}`
		}
		return classifyReply(user)
	})
	c := newClient(testAPIKey, "", p.url)
	c.SetConcurrency(2)
	var wg sync.WaitGroup
	wg.Add(2)
	var cmode, hmode Mode
	go func() {
		defer wg.Done()
		_, cmode = c.Classify(context.Background(), bigInventory(4*classifyBatch))
	}()
	go func() {
		defer wg.Done()
		_, hmode = c.Hypothesize(context.Background(), []string{"premium"}, []string{"plan"}, "shop.test")
	}()
	wg.Wait()
	if !cmode.On() || !hmode.On() {
		t.Fatalf("modes = %s / %s", cmode, hmode)
	}
	if got := p.peak.Load(); got > 2 {
		t.Fatalf("peak in-flight = %d, limit 2", got)
	}
	if got := p.calls.Load(); got != 5 {
		t.Fatalf("calls = %d, want 4 batches + 1", got)
	}
}

func TestDefaultConcurrencyIsEight(t *testing.T) {
	if DefaultConcurrency != 8 {
		t.Fatalf("DefaultConcurrency = %d, want 8", DefaultConcurrency)
	}
	if got := New("", "").Concurrency(); got != 8 {
		t.Fatalf("unconfigured client concurrency = %d, want 8", got)
	}
}
