# Recorded run: Acme Shop

A complete Gatecrasher session against the Acme Shop lab on self-hosted Flagsmith 2.295.2, captured unedited. Claude was on (through Claude Code), approvals were entered in the web UI with the environment name and the plan-hash suffix, and every change went through the official Flagsmith CLI.

| File | What it shows |
|---|---|
| [`audit.txt`](audit.txt) | The first audit: **8 ways in · 17 findings**, grouped by root cause, every exploit reproduced live, engine vs live parity 1000/1000, 1,421 requests (estimate printed first) |
| [`report.html`](report.html) | The self-contained HTML report after the fixes were verified (download and open in a browser) |
| [`report.md`](report.md) · [`report.json`](report.json) · [`report.sarif`](report.sarif) | The same report as Markdown, canonical JSON and SARIF for GitHub code scanning: 17 findings, 14 BLOCKED |
| [`plans.txt`](plans.txt) | The fix plans: four Flagsmith changes, approved and verified, and three server-side code changes, each with a PR draft whose diff applies to the shop's `app.js` and `main.go` |
| [`audit-after-fixes.txt`](audit-after-fixes.txt) | The re-audit: **3 ways in · 3 findings**, each a server-side change that the PR drafts above make, including the `internal_tools` identifier rule |

The hash-chained audit log for this run verified with 28 entries (plan, approve, apply, verify).

Keys and secrets never appear: the client key is shown as `<CLIENT_KEY>` and the payment secret as `[SECRET len=42 prefix=acme…]`.

Reproduce it: `make lab-up lab-provision`, `make shop &`, `bin/gatecrasher audit`, then approve the plans in `bin/gatecrasher serve` and run `bin/gatecrasher audit` again.

Or browse it without installing anything: [the replay on GitHub Pages](https://yarrasatwik.github.io/gatecrasher/try/).
