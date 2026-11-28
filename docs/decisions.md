# Decisions

Choices made while hardening Gatecrasher, and what the real Flagsmith API taught us. Each entry says what we
decided and why.

## Counting and status

- **"N ways in · M findings".** N counts exploitable root causes, M counts confirmed findings. One fixable
  thing (for example "Production lets clients set traits") is one way in, however many findings it causes.
- **Settings are causes, not extra ways in.** "Allow client SDKs to set user traits" and "Hide sensitive data"
  join the root cause of the exploit they enable. With no live exploit they are listed as hardening.
- **HIDDEN is open.** Server-side only stops client SDKs from receiving a flag. It does not stop re-rolling an
  identifier or forging a trait on a server path, so those findings verify as HIDDEN and stay open in every
  count. Re-roll findings get their own plan: assign identifiers on the server.
- **UNKNOWN is never safe.** A finding whose re-check could not run keeps its root cause open.
- **`client_sets_identifier: false` closes re-rolling.** If your server assigns identifiers, the config says so
  and re-roll findings are blocked.
- **found − blocked = remaining** is checked by `report.CheckTally` on every report, including the recorded one.

## The AI

- **Claude never decides what is real.** A classification that only the AI makes is listed under "Claude
  suggests reviewing", is not counted and gets no fix plan. It becomes a finding only when a deterministic rule
  agrees or a person confirms it in the web UI; the confirmation is written to the audit log and later audits
  read it back. Confirmations are keyed by finding ID, so they apply per environment.
- **Unreleased-product names** are decided by rules: a future date in the name, codename patterns
  (`project_*`, `*_launch_*`, `*_codename_*`), or words like `unreleased` and `stealth`. A flag that is on by
  default or behind a live rollout is already released. `secret` inside credential-style keys such as
  `api_secret` is not a roadmap signal.

## Secrets

- **Entropy alone is LOW "needs review"** (`POSSIBLE_SECRET`). CRITICAL needs a known secret format, a
  secret-named key, or a password inside a URL (any scheme). A private host in that URL also raises
  `INTERNAL_URL`.
- **Public-by-design keys are not secrets:** Stripe publishable keys, Firebase web API keys (restrict them by
  HTTP referrer), Mapbox public tokens, reCAPTCHA/hCaptcha site keys, Sentry DSNs, Algolia search-only keys,
  commit hashes and checksums, UUIDs, data URIs and image URLs. Output still redacts `pk_live_`/`pk_test_`.
- `POSSIBLE_SECRET` counts as a LOW finding but is never a way in on its own.

## Approval

- **Protected environments** come from `protected_environments` (the older `flagsmith.production_environments`
  still works). An environment named `Production` is always protected.
- **A person, not an agent, approves them.** The CLI refuses unless stdin and stdout are terminals, and refuses
  inside agent and CI sessions (`CI`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CURSOR_TRACE_ID`,
  `GITHUB_ACTIONS`, `GATECRASHER_AGENT`). The person types the environment name and the last 4 characters of
  the plan hash. `--confirm` works only for unprotected environments.
- **Web approval** keeps the typed environment name, adds the last 4 characters of the plan hash (as in the
  terminal) and a 3-second review delay enforced on the server with a signed render time bound to the plan.
- **Browser requests only.** Protected approve, apply, rollback and "confirm finding" requests must carry a
  same-origin `Origin` or `Sec-Fetch-Site: same-origin`. Every browser sends one; curl and scripts do not, so
  they are refused. A local program that forges these headers, or an agent that drives a real browser, is not stopped by
  this check; a passkey (WebAuthn) approval would close that and is the next step.
- **Passkeys (WebAuthn) for protected environments.** Once a passkey is registered, approve, apply and rollback of a
  protected plan in the web UI need an assertion with user verification; the challenge is bound to the action, plan ID,
  plan hash and render time, single-use and valid for 2 minutes. The terminal refuses protected approvals then. The
  UI is served at `http://localhost:<port>` because WebAuthn needs a domain RP ID, while still binding to 127.0.0.1.
  The first passkey needs a one-time code printed by `serve`; register it yourself.
- **Keys are split.** Audits, `ci`, `watch`, `plan`, `report`, parity and the MCP server load only the read key.
  `GATECRASHER_WRITE_API_KEY` is loaded only by `serve` and by the terminal paths that already require a person.
  Self-hosted Flagsmith may not offer restricted organisation keys; the split still keeps the write key out of
  agent processes.
- **Audit log** records the channel (`tty`, `web`, or `cli` for unprotected environments), the OS user, and the
  claimed name when it differs.
- The integration suite approves in-process below the CLI gate, so CI exercises apply and rollback on
  Production without any bypass flag.

## Flagsmith behaviour we found

- **v2 feature versioning refuses `create-segment-override`.** New overrides go through
  `environments/<environment id>/features/<feature id>/versions/` with `publish_immediately`; the same path
  with the environment key returns 405.
- **After client traits are off, the live API ignores client-sent traits**, and Server-side only flags are never
  returned to client keys. Engine-vs-live parity models both, otherwise a locked-down environment reports 0/200.
- **Each Flagsmith API worker caches project segments for 5 minutes.** The cache is per process and cannot
  be configured, so after a segment is created or replaced, some workers still evaluate with the old segments.
  The lab runs one API worker (`GUNICORN_WORKERS: "1"`, 4 threads) so every answer matches the environment
  document it just wrote. On a multi-worker Flagsmith, parity can show mismatches for up to 5 minutes after a
  segment change; that is a real, temporary difference, and Gatecrasher reports it rather than hiding it.
  Applied fixes and lab resets also wait for several consecutive fresh answers before they count as live.
- **Identifier rules survive the client-traits fix.** A segment on `$.identity.identifier` stays forgeable while
  the browser chooses its own identifier; Gatecrasher reports it with a guidance plan.
- **Webhooks are retried by Flagsmith.** Deliveries are de-duplicated by body and event time for 10 minutes;
  events more than 10 minutes old are refused, and up to 1 minute of clock skew into the future is accepted
  because Docker and VM clocks drift.
- **`serve --watch` listens on `watch.listen`**, because that is where `watch.public_url` sends Flagsmith.

- **The write key is encrypted at rest** (`gatecrasher writekey set`, scrypt + AES-256-GCM), so reading `.env` or the
  state directory is not enough to write to Flagsmith. A person types the passphrase at `serve` start or in a
  terminal command. It is not a hardware module: a process running as the same user after unlock could read
  memory. Locked means writes are disabled, never an org-key fallback.

## Drafts, budgets and recon

- **PR drafts carry a real diff.** The drafter receives up to four affected files from `app_repo` (≤ 400 lines and
  24 KB each, redacted, never dotfiles or key files). Its diff is kept only if it touches those files and
  applies cleanly in memory; otherwise the draft says so and shows no diff.
- **Request budget.** Every Flagsmith and probe request counts against one budget per run (AI calls do not).
  Stages the budget stops are reported as incomplete and their findings stay unconfirmed, never blocked.
  Profiles: `lab` for local and private hosts (parity 1000, re-roll 200), `cloud` otherwise (200 and 100).
- **Recon** reads JSON data blocks (Next.js, Nuxt), follows preloaded and imported chunks one level deep on the
  same origin and in scope, and resolves a key passed to `init` through a variable. `GATECRASHER_CLIENT_KEYS`
  is used when a page has no key at all.

## Network

- **Key headers never follow redirects.** A request carrying `X-Environment-Key` or `Authorization` stops at a
  redirect with an error; any redirect that changes host or port also strips both headers.
- **Scope entries pin ports.** The lab allows `localhost:3030` and `localhost:8000`, not every port on
  localhost.
