package ai

import (
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/secrets"
)

// The AI answering HARMLESS (or a weaker category) never downgrades a
// deterministic SECRET.
func TestMergeKeepsDeterministicSecretOverAI(t *testing.T) {
	flag := model.FlagView{Name: "alert_hook", RawValue: "https://discord.com/api/" + "webhooks/1098765432109876543/aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9rS1tU3vW5x"}
	det := []model.Classification{secrets.Classify(flag)}
	if det[0].Category != model.CatSecret {
		t.Fatalf("deterministic = %s, want SECRET", det[0].Category)
	}
	for _, cat := range []model.Category{model.CatHarmless, model.CatPossibleSecret, model.CatInternalURL} {
		ai := map[string]model.Classification{"alert_hook": {Flag: "alert_hook", Category: cat, Confidence: 0.99, Method: model.MethodAI}}
		out := merge(det, ai)
		if out[0].Category != model.CatSecret || out[0].Method != model.MethodDeterministic {
			t.Fatalf("AI %s overrode the deterministic result: %+v", cat, out[0])
		}
	}
}
