package app

import (
	"context"
	"reflect"
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/ai"
	"github.com/yarrasatwik/gatecrasher/internal/model"
)

// The audit asks for trait hypotheses while classification runs. The early
// call must give exactly what the attack stage used to ask for itself.
func TestStartHypothesizeMatchesTheDirectCall(t *testing.T) {
	a := &App{AI: ai.New("", "")}
	inv := &model.PublicInventory{TargetURL: "https://shop.test:3030/cart", TraitKeys: []string{"plan", "role"},
		Flags: []model.FlagView{{Name: "admin_panel"}, {Name: "gold_export"}}}
	h := <-a.startHypothesize(context.Background(), inv)
	want, wantMode := a.AI.Hypothesize(context.Background(), []string{"admin_panel", "gold_export"}, inv.TraitKeys, "shop.test")
	if h.mode != wantMode || !reflect.DeepEqual(h.hs, want) || len(h.hs) == 0 {
		t.Fatalf("early hypotheses differ:\n%v %s\n%v %s", h.hs, h.mode, want, wantMode)
	}
}
