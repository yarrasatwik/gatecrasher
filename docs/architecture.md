# Architecture

Gatecrasher is one Go binary. It looks at a Flagsmith setup from two sides, merges what it finds into one finding per hole, and fixes each hole only after a person approves.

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

## The pipeline

| Stage | Package | What happens |
|---|---|---|
| **Recon** | [`internal/recon`](../internal/recon) | Fetches the site, follows its scripts (Next.js and Nuxt data blocks, preloaded and imported chunks, minified bundles) and extracts the Flagsmith client key and API host. |
| **Classify** | [`internal/secrets`](../internal/secrets), [`internal/ai`](../internal/ai) | Deterministic detectors find secrets, internal URLs, PII and unreleased product names in flag values. Claude adds suggestions for a person to review. |
| **Attack** | [`internal/attacks`](../internal/attacks) | Forged traits (each confirmed twice, minimal trait sets only), identifier re-rolls, test-identity lookups and experiment rigging, all with transient identities. |
| **Map** | [`internal/mapper`](../internal/mapper), [`internal/flagsmith`](../internal/flagsmith) | Loads the environment document into the official SDK evaluation engine and solves every segment rule (REGEX, PERCENTAGE_SPLIT, nested ALL/ANY/NONE, semver, modulo) for the smallest input that reaches each flag value. |
| **Verify** | [`internal/verify`](../internal/verify), [`internal/parity`](../internal/parity) | Replays every engine answer against the live API and checks engine-vs-live parity over random identities. |
| **Consolidate** | [`internal/app`](../internal/app), [`internal/severity`](../internal/severity) | Merges outside and inside results into one finding per hole and groups findings by root cause ("8 ways in · 17 findings"). Severity comes from deterministic rules. |
| **Report** | [`internal/report`](../internal/report) | HTML, Markdown, JSON and SARIF. Every finding has a plain-English explanation and a copyable reproduction. |
| **Plan** | [`internal/fixes`](../internal/fixes), [`internal/patch`](../internal/patch) | One plan per root cause: the exact change, why, the lines of your code it affects, and a PR draft whose diff is checked to apply to your files. |
| **Approve** | [`internal/fixes`](../internal/fixes), [`internal/passkey`](../internal/passkey), [`internal/server`](../internal/server) | A person types the environment name and the plan-hash suffix, then confirms with a passkey. |
| **Apply → Re-attack → Rollback** | [`internal/fixes`](../internal/fixes), [`internal/verify`](../internal/verify) | Applies through the Flagsmith CLI, waits until the live API answers with the fix, runs the same attacks again, and records EXPLOITABLE → BLOCKED. Rollback restores the exact before-state. |
| **Watch** | [`internal/watch`](../internal/watch) | Receives signed Flagsmith webhooks, re-maps the change and alerts within seconds. |

## Who decides what

| Action | Decided by |
|---|---|
| Find the key, fetch flags, classify values | Gatecrasher, read-only, like any visitor |
| Suggest attack ideas, explain findings, draft code fixes | Claude |
| Whether a finding is real | Deterministic code: a live probe or the engine must confirm it |
| Severity | Deterministic rules |
| Any change to Flagsmith | A person |
| Production changes | A person with the environment name, the plan-hash suffix and a passkey |
| Changes under a running experiment | A person, typing `contaminate-experiment` |
| Code changes in your repository | A person reviews the PR draft; Gatecrasher never pushes code |

## Counting

- **Ways in and findings.** A way in is one fixable root cause, such as "Production lets clients set traits". It can cause many findings. The headline shows both.
- **Settings join their exploit.** "Allow client SDKs to set user traits" and "Hide sensitive data" are part of the root cause of the exploit they enable.
- **HIDDEN stays open.** Server-side only stops client SDKs from receiving a flag. Findings that a server path can still reach verify as HIDDEN and stay in every count, with their own plan.
- **found − blocked = remaining** is checked on every report.

## Approvals

- **Passkeys (WebAuthn).** Once a passkey is registered, approving, applying or rolling back a Production plan needs an assertion with user verification. Each challenge is bound to the action, plan ID, plan hash and render time, is single use and expires in 2 minutes. The first passkey needs a one-time code that `gatecrasher serve` prints.
- **The passkey requirement is durable.** Before the first passkey is stored, a `passkey-required` entry is written to the hash-chained audit log, and the next unlock of an encrypted write key records it in that file's AES-GCM additional data. Every protected approve, apply and rollback (web and terminal) reads the verified chain and the write key's record. When either says passkeys are required and no passkey can be loaded, the change is refused with the date the passkey was registered and how to restore it. A passkey store that cannot be parsed, or an audit log that does not verify, also refuses the change. Removing the last passkey in the web UI takes an assertion from that passkey and writes `passkey-requirement-removed`, which returns Production approvals to the typed confirmation.
- **Terminal.** Protected approvals need a real terminal outside agent and CI sessions, the environment name and the last 4 characters of the plan hash. Once a passkey is registered or required, Production approvals, applies and rollbacks all move to the web UI: the terminal `approve`, `apply` and `rollback` commands refuse protected plans with "Production changes need a passkey: approve, apply and roll back in the web UI (gatecrasher serve)", and `fix-all` skips them with the same message while still handling unprotected plans. Every refusal is written to the audit log.
- **Web UI.** Same-origin browser requests only, a 3-second review enforced on the server, and the same typed confirmation.
- **Bound to state.** A plan carries a hash and a live snapshot. Stale plans are refused and approvals expire after 30 minutes.

## Keys

- **Split.** Audits, `ci`, `watch`, `plan`, reports, parity and the MCP server load only the read key. `GATECRASHER_WRITE_API_KEY` is loaded only by `serve` and by terminal paths that already need a person.
- **Encrypted at rest.** `gatecrasher writekey set` stores the write key encrypted with your passphrase (scrypt + AES-256-GCM).
- **Redacted everywhere.** Terminal, reports, AI prompts, MCP, audit log. A guard blocks any AI prompt that contains key material.
- **Scope lock.** Every request and redirect is checked against your allow-list, with ports pinned. Key headers never follow redirects.

## The AI

Claude has no tools and no credentials. It receives redacted input and returns schema-checked output. It suggests secrets and roadmap leaks the rules may miss, proposes the trait values most likely to unlock something, explains each finding and drafts the PR. A suggestion becomes a finding only when a deterministic rule agrees or a person confirms it in the web UI. Use the Anthropic API or a signed-in Claude Code CLI; up to `ai.concurrency` calls run at once.

## Requests and budgets

Every Flagsmith and probe request counts against one budget per run. `audit --dry-run` prints the estimate per stage, and `--budget N` caps it. Profiles: `lab` for local hosts (parity 1000, re-roll 200) and `cloud` otherwise (200 and 100).
