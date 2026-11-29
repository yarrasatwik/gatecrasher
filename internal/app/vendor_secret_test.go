package app

import (
	"testing"

	"github.com/yarrasatwik/gatecrasher/internal/model"
	"github.com/yarrasatwik/gatecrasher/internal/secrets"
	"github.com/yarrasatwik/gatecrasher/internal/severity"
)

// Vendor credentials a client-visible flag can carry. The literals are split
// so no complete token appears in source.
const (
	discordTok = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9fG1hJ3kL5mN7pQ9rS1tU3vW5x"
	twilioSK   = "SK" + "9e107d9d372bb6826bd81d3542a419d6"
	twilioAC   = "AC" + "9e107d9d372bb6826bd81d3542a419d6"
)

var vendorFlags = map[string]any{
	"discord_alert_hook":     "https://discord.com/api/" + "webhooks/1098765432109876543/" + discordTok,
	"discordapp_hook":        "https://discordapp.com/api/" + "webhooks/1098765432109876543/" + discordTok,
	"discord_v10_hook":       "https://discord.com/api/v10/" + "webhooks/1098765432109876543/" + discordTok,
	"discord_ptb_hook":       "https://ptb.discord.com/api/" + "webhooks/1098765432109876543/" + discordTok,
	"discord_canary_hook":    "https://canary.discordapp.com/api/" + "webhooks/1098765432109876543/" + discordTok,
	"discord_short_hook":     "https://discord.com/api/" + "webhooks/1098765432109876543/" + discordTok[:30],
	"discord_nested_hook":    `{"notify":{"url":"https://discord.com/api/` + `webhooks/1098765432109876543/` + discordTok + `"}}`,
	"mail_provider_key":      "S" + "G.Xk3j9QpLm2Zr8TvNb4Wc7Y.dAeF5gH6iJ1kL2mN3oP4qR5sT6uV7wX8yZ9aB0cD1eF",
	"mail_provider_short":    "S" + "G.abcDEF123xyz4567.QRSTuvw98765432100",
	"sms_api_credentials":    `{"sid":"` + twilioSK + `","secret":"0f1e2d3c4b5a69788796a5b4c3d2e1f0"}`,
	"sms_api_credentials_v2": twilioSK + ":" + "Qx7Rk2Lm9Zp4Tv8Nb3Wc6Yd1Ae5Fg0Hj",
	"sms_account_auth":       `{"accountSid":"` + twilioAC + `","authToken":"0f1e2d3c4b5a69788796a5b4c3d2e1f0"}`,
}

// TestVendorSecretsAreCriticalThroughTheAuditPath follows a flag value through
// the steps the audit runs after recon: classify, adjudicate, build the leak
// finding, assign severity. Each must end as a SECRET_IN_CLIENT_VALUE rated
// CRITICAL, never HARMLESS and never a LOW possible secret.
func TestVendorSecretsAreCriticalThroughTheAuditPath(t *testing.T) {
	inv := &model.PublicInventory{APIURL: "http://flags.test/api/v1/"}
	for name, v := range vendorFlags {
		inv.Flags = append(inv.Flags, model.FlagView{Name: name, Enabled: true, RawValue: v, Preview: "[redacted]"})
	}
	classes := make([]model.Classification, len(inv.Flags))
	for i, f := range inv.Flags {
		classes[i] = secrets.Classify(f)
	}
	out := adjudicate(classes, inv, "Production", labAuditDay, nil)
	findings := leakFindings(out, inv, "Production")
	severity.AssignAll(findings)
	for name := range vendorFlags {
		f := findingFor(findings, name)
		switch {
		case f == nil:
			t.Errorf("%s: no finding (classified %s)", name, classOf(out, name).Category)
		case f.Type != model.FSecretExposed || f.Category != model.CatSecret || f.Severity != model.SevCritical:
			t.Errorf("%s: finding = %s %s %s, want SECRET_IN_CLIENT_VALUE SECRET CRITICAL", name, f.Type, f.Category, f.Severity)
		}
	}
}
