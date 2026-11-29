<div align="center">

# 🚪 Gatecrasher

### What if your users changed `plan=silver` to `plan=gold`?

**The AI red-team agent for Flagsmith. It finds every way past your flags, fixes each one after a person approves, and proves it is closed.**

**Built on open-source Flagsmith:** its evaluation engine, Flags and Identities APIs, Flagsmith CLI, webhooks and Experimentation power every step.

[![CI](https://github.com/yarrasatwik/gatecrasher/actions/workflows/ci.yml/badge.svg)](https://github.com/yarrasatwik/gatecrasher/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yarrasatwik/gatecrasher?color=0d9488)](https://github.com/yarrasatwik/gatecrasher/releases)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)
[![Built on Flagsmith](https://img.shields.io/badge/built%20on-Flagsmith-6633ff)](https://github.com/Flagsmith/flagsmith)
[![Toggle Wars](https://img.shields.io/badge/Toggle%20Wars-Track%2002%20·%20Track%2003-7c3aed)](https://www.wemakedevs.org/hackathons)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

<p align="center"><a href="https://youtu.be/o0g90a9k6co"><b>▶ Watch the video</b></a> · <a href="https://yarrasatwik.github.io/gatecrasher/try/"><b>Try it in your browser</b></a> · <a href="examples/acme-shop"><b>A real run</b></a> · <a href="https://github.com/yarrasatwik/gatecrasher/releases"><b>Download</b></a></p>

---

## The problem: Flagsmith flags are now access control

Feature flags now guard paid plans, admin tools, betas and pricing experiments. That makes them access control, and the user's browser takes part in every decision.

- Flagsmith's own security guide gives the example: a user changes their `plan` trait from `silver` to `gold` and gets features they did not pay for. **"Allow client SDKs to set user traits" is on by default** ([Flagsmith docs](https://docs.flagsmith.com/system-administration/security)).
- Client-side environment keys are public by design, so anyone can call Flagsmith the way your app does ([Flagsmith docs](https://docs.flagsmith.com/clients/overview)).
- Broken access control is **#1 in the OWASP Top 10**, found in every application OWASP tested ([OWASP Top 10](https://owasp.org/Top10/)).

Flagsmith already gives teams the controls: Server-side only flags, "Hide sensitive data", client-trait settings and identity overrides. Gatecrasher makes sure every Flagsmith project uses them right, and answers the question that matters most: **can your users get around the Flagsmith flags you already have?**

<p align="center"><img src="docs/screenshots/hero.gif" alt="A visitor on the Free plan sets plan=gold in the browser and Premium Export unlocks; Gatecrasher plans the fix, a person approves it, and the same forgery is blocked" width="760"></p>

## What Gatecrasher does (none of it works without Flagsmith)

| | What it does | Powered by Flagsmith |
|---|---|---|
| 🔎 **Recons like an outsider** | Starts from your public site only. Finds the Flagsmith client key in your JavaScript (Next.js, Nuxt, Vite and minified bundles) and lists every flag a visitor receives. | Client-side environment key · Flags API |
| 🧨 **Attacks safely** | Forges traits, re-rolls identifiers, reads test identities and looks for leaked secrets, internal URLs and unreleased product names. Nothing is stored. | Identities API with **transient identities** |
| 🧠 **Maps every rule exactly** | Loads the environment document into Flagsmith's own evaluation engine, solves every segment rule for the smallest forged input, and replays each answer against the live API: **1000/1000 parity**. | **Official Flagsmith SDK engine** · environment document |
| 🤖 **Thinks like an attacker, with Claude** | Claude suggests the trait values most likely to unlock a flag, explains each finding in plain English and writes the code fix. Deterministic code decides what is real. | Flagsmith segments, traits and flag values as input |
| ✅ **Fixes with a person in the loop** | Each plan shows the exact Flagsmith change and the lines of *your* code it affects, with a PR draft. A person approves with a **passkey**; Gatecrasher applies it, attacks again and proves **EXPLOITABLE → BLOCKED**. One-click rollback. | **Flagsmith CLI v2** · Admin API · Server-side only · Hide sensitive data |
| 📡 **Watches continuously** | Every flag or segment change in Flagsmith starts a new check, with an alert within seconds. | **Signed Flagsmith webhooks** |
| 🧪 **Protects experiments** | Finds users who can pick their own arm of a pricing experiment, and never changes a running experiment without a person's say-so. | **Flagsmith Experimentation** |
| 🧩 **Fits your workflow** | CLI, web UI, GitHub Action with code-scanning alerts, Slack alerts, and a read-only MCP server so Claude Code or Cursor can ask *"is my Flagsmith setup safe?"* | Flagsmith Cloud and self-hosted |

## Why Flagsmith (without it, Gatecrasher breaks)

Flagsmith is the core of every step. Without it, there is nothing to attack, map, fix or watch.

| Without Flagsmith | With Flagsmith |
|---|---|
| Guess which inputs unlock a flag | Flagsmith's own engine gives the **exact** inputs |
| Hope a hole is real | The Flagsmith live API **proves** each one |
| Edit settings by hand | The **Flagsmith CLI** applies each approved fix |
| Re-check on a schedule | **Flagsmith webhooks** start a new check in seconds |

| Flagsmith capability | What Gatecrasher does with it |
|---|---|
| **Official SDK evaluation engine** + environment document | Solves every segment rule offline and proves it with 1000/1000 live parity ([`engine.go`](internal/flagsmith/engine.go)) |
| **Flags and Identities APIs** with transient identities | Every probe, replay and parity check, with nothing stored ([`attacks`](internal/attacks)) |
| **Flagsmith CLI v2** | Applies every approved change ([`cli.go`](internal/fixes/cli.go)) |
| **Traits, segments, overrides, Server-side only, Hide sensitive data** | The attack surface and the fixes ([`mapper`](internal/mapper), [`fixes`](internal/fixes)) |
| **Flagsmith Experimentation** | Detects experiment rigging and protects running experiments during fixes |
| **Signed organisation webhooks** | Watch mode: a new check within seconds of a dashboard change ([`watch`](internal/watch)) |
| **v1 and v2 feature versioning** | Audit, fix and rollback proven on both |
| **Self-hosted Docker images** | A one-command lab, also run end to end in CI ([`lab/compose.yaml`](lab/compose.yaml)) |

Every endpoint was verified against a running Flagsmith before code relied on it, with 29 recorded responses in [`tests/fixtures`](tests/fixtures). Details in [`docs/how-gatecrasher-uses-flagsmith.md`](docs/how-gatecrasher-uses-flagsmith.md).

## See it work (a real run on open-source Flagsmith)

A real run against self-hosted Flagsmith 2.295.2 (full output in [`examples/acme-shop`](examples/acme-shop)):

```text
$ gatecrasher audit
recon     client key found at app.js:4; 12 flags visible
classify  classifying flag names and values · AI on (Claude)
attack    testing 40 trait hypotheses and configured test identities
map       engine found 6 reachable flag states
verify    cross-checking every engine result against the live Flags API
parity    engine vs live parity over 1000 random identities

  8 ways in · 17 findings    4 critical · 5 high · 6 medium · 2 low
  engine vs live parity: 1000/1000 agree

   CRIT  Production lets clients set traits (way in)
      CRIT  Forging role=admin unlocks admin_panel (segment "admins")              ✓ reproduced live
      CRIT  Forging email=a@acmeshop.dev unlocks staff_preview (segment "staff")   ✓ reproduced live
      HIGH  Forging plan=gold unlocks premium_export (segment "gold_plan")         ✓ reproduced live
   CRIT  payment_config is served to browsers and contains a live secret (way in)
   ...

# a person approves each plan in the web UI with a passkey
  4 plans applied through the Flagsmith CLI · 14 findings EXPLOITABLE → BLOCKED

$ gatecrasher audit
  3 ways in · 3 findings    (each one is a server-side change, drafted for you as a code diff)
```

<p align="center"><img src="docs/screenshots/approval.png" alt="A Gatecrasher fix plan: turn off client-set traits and hide sensitive data on Production, the findings it fixes, and the lines of app code it affects" width="860"></p>

| Every finding, explained and reproducible | Proof after the fix |
|---|---|
| <img src="docs/screenshots/report.png" alt="Report: severity groups, plain-English explanation and a copyable curl reproduction" width="420"> | <img src="docs/screenshots/after.png" alt="Verified plan: every finding moved from EXPLOITABLE to BLOCKED, with the replayed request as proof" width="420"> |

## How it works (Flagsmith at every step)

```mermaid
flowchart LR
  subgraph Outside["Outside view · public key only"]
    R[Recon<br/>key from JS bundle] --> C[Classify<br/>rules + Claude]
    C --> A[Attack<br/>transient probes]
  end
  subgraph Inside["Inside view · read-only admin key"]
    M[Settings + segments] --> E[Flagsmith engine<br/>over environment document]
    E --> X[Live replay<br/>+ parity]
  end
  A --> F[One finding per hole<br/>deterministic severity]
  X --> F
  F --> P[Fix plans<br/>+ code diffs]
  P --> H{{Person approves<br/>name + hash + passkey}}
  H --> W[Apply via<br/>Flagsmith CLI]
  W --> V[Re-attack<br/>EXPLOITABLE → BLOCKED]
  V --> L[(Hash-chained<br/>audit log)]
  WH[Signed Flagsmith<br/>webhook] --> M
```

| Stage | View | Writes to Flagsmith |
|---|---|---|
| **Recon → Attack** | Outside, public key only | Never |
| **Map** (engine + live replay + parity) | Inside, read-only key | Never |
| **Fix → Re-attack → Rollback** | Inside | Only after a person approves |
| **Watch** | Inside, signed webhook | Only after a person approves |

**Who decides what.** Claude suggests and explains. Deterministic code decides whether a finding is real and how severe it is. A person approves every change. Scripts, CI and AI agents cannot approve a Production change: it needs the environment name, the plan-hash suffix and the person's passkey (fingerprint or PIN), bound to that exact plan.

More in [`docs/architecture.md`](docs/architecture.md).

## Quick start (one command brings up Flagsmith)

**No install:** [try it in your browser](https://yarrasatwik.github.io/gatecrasher/try/), a replay of a recorded run.

**Full run** on the official self-hosted Flagsmith images (Docker and Go 1.26+):

```bash
git clone https://github.com/yarrasatwik/gatecrasher && cd gatecrasher
make install          # builds bin/gatecrasher
make lab-up           # official self-hosted Flagsmith
make lab-provision    # the Acme Shop project with 13 planted misconfigurations
make shop &           # the storefront on http://localhost:3030
make audit            # → reports/latest.{html,md,json,sarif}
bin/gatecrasher serve # review, approve with a passkey, apply and verify at http://localhost:8787
```

**60-second check, no Docker:** `make verify` runs vet, 600+ test cases and the build.

**On your own Flagsmith** (Cloud or self-hosted), **GitHub Action** and **MCP server**: see [`docs/setup.md`](docs/setup.md).

```yaml
- uses: yarrasatwik/gatecrasher@v1
  with:
    api-url: https://edge.api.flagsmith.com/api/v1/
    org-api-key: ${{ secrets.FLAGSMITH_ORG_API_KEY }}
    project: My Project
    environment: Production
    fail-on: high
```

## Measured results (on real Flagsmith 2.295.2)

From the recorded run in [`examples/acme-shop`](examples/acme-shop) against self-hosted Flagsmith 2.295.2. CI repeats the scenarios against real Flagsmith on every pull request.

| Measure | Result |
|---|---|
| Planted misconfigurations found | **13 / 13**, zero false positives |
| First audit | **8 ways in · 17 findings** (4 critical, 5 high, 6 medium, 2 low) |
| After approved fixes | **3 ways in · 3 findings**: 14 findings EXPLOITABLE → BLOCKED |
| The last three | Server-side changes, each drafted as a code diff that applies to the shop's `app.js` and `main.go` |
| Engine vs live API parity | **1000 / 1000** identities agree |
| Changes applied through the Flagsmith CLI | **5 / 5**, all re-verified |
| Fix live on the API | **1.2 s** for Server-side only · **5.4 s** for the client-traits setting |
| Watch alert after a dashboard change | **7.9 s** from the change to the alert |
| Request estimate before the run | 1,314 estimated · 1,421 sent |

## Engineering (proven against real Flagsmith on every PR)

- **Proven, not guessed.** Every finding is reproduced live on the Flagsmith API, and every fix is re-attacked before it counts.
- **Exact counts.** One root cause is one way in, however many findings it causes, and found − blocked = remaining is checked on every report.
- **Strong approvals.** Passkeys (WebAuthn) for Production, challenges bound to the plan hash, single use, 2-minute expiry. A 3-second review on every protected approval.
- **Keys stay safe.** Central redaction on every output, a read/write key split, and the write key encrypted at rest (scrypt + AES-256-GCM).
- **Scope lock.** Every request and redirect is checked against your allow-list. Key headers never follow redirects.
- **Tamper-evident history.** A hash-chained audit log, verified in the CLI and web UI.
- **Tested.** 600+ unit test cases, coverage gates, staticcheck, and 9 end-to-end scenarios against real Flagsmith on every PR.
- **Shipped.** Signed-checksum releases for Linux, macOS and Windows (x64 and ARM), and a GitHub Action.

## Tech stack

**Flagsmith** (official Go SDK engine · CLI v2 · Flags, Identities and Admin APIs · Experimentation · webhooks · self-hosted Docker images) · Go (single static binary) · Anthropic Claude · WebAuthn passkeys · `html/template` + HTMX web UI · SARIF 2.1.0 · Model Context Protocol · Docker Compose · GitHub Actions · GoReleaser.

## Project structure

```
cmd/gatecrasher/     CLI: lab, audit, plan, approve, apply, verify, rollback, serve, watch, ci, mcp
internal/app/        orchestrator: one finding per hole, live replay, fix loop, watch
internal/attacks/    outside probes with transient identities
internal/mapper/     settings audit, rule solver, engine reachability
internal/flagsmith/  Flags, Identities and Admin APIs, environment document, evaluation engine
internal/fixes/      fix plans, approvals, Flagsmith CLI apply, rollback, impact analysis
internal/passkey/    WebAuthn passkeys for Production approvals
internal/report/     HTML, Markdown, JSON and SARIF reports
internal/server/     web UI
lab/                 self-hosted Flagsmith, the Acme Shop project and storefront
tests/integration/   end-to-end suite against real Flagsmith
examples/acme-shop/  a recorded run: reports, fix plans, before and after
docs/                architecture, setup, Flagsmith usage, findings catalog
```

## Docs

- [Architecture](docs/architecture.md)
- [Setup: your own Flagsmith, GitHub Action, MCP](docs/setup.md)
- [How Gatecrasher uses Flagsmith](docs/how-gatecrasher-uses-flagsmith.md)
- [Findings catalog](docs/findings-catalog.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Built by

[**yarrasatwik**](https://github.com/yarrasatwik) for **Toggle Wars: The Flagsmith Experimentation Hackathon** (WeMakeDevs × Flagsmith), Track 02 · AI Agents and Feature Flags and Track 03 · Build on Open Source Flagsmith. [MIT License](LICENSE).
