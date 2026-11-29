# Setup

## Install

Prebuilt binaries for Linux, macOS and Windows (x64 and ARM) are attached to each [release](https://github.com/yarrasatwik/gatecrasher/releases) with a SHA-256 `checksums.txt`:

```bash
v=v1.3.0; os=linux; arch=amd64   # os: linux|darwin|windows, arch: amd64|arm64
curl -fsSLO "https://github.com/yarrasatwik/gatecrasher/releases/download/$v/gatecrasher_${v}_${os}_${arch}"
curl -fsSLO "https://github.com/yarrasatwik/gatecrasher/releases/download/$v/checksums.txt"
grep " gatecrasher_${v}_${os}_${arch}$" checksums.txt | sha256sum -c -
```

Or with Go 1.26+:

```bash
go install github.com/yarrasatwik/gatecrasher/cmd/gatecrasher@latest
```

To apply fixes through the Flagsmith CLI, install it too: `curl -fsSL https://get.flagsmith.com | sh`.

## The Acme Shop lab

A self-hosted Flagsmith with a shop that has 13 planted misconfigurations. Needs Docker.

```bash
make install          # builds bin/gatecrasher
make lab-up           # official Flagsmith images: Postgres, API, task processor
make lab-provision    # creates the Acme Shop project; writes .env
make shop &           # the storefront on http://localhost:3030
make audit            # → reports/latest.{html,md,json,sarif}
bin/gatecrasher plan  # fix plans
bin/gatecrasher serve # web UI on http://localhost:8787
make lab-reset        # restore the lab to its starting state
```

In the web UI, open **Passkeys**, type the one-time code that `serve` printed, and register a passkey (Windows Hello, Touch ID or a security key). Then approve, apply and verify each plan.

## Your own Flagsmith

Works with Flagsmith Cloud and self-hosted.

1. Copy [`gatecrasher.example.yaml`](../gatecrasher.example.yaml) to `gatecrasher.yaml`: your site, its hosts, your Flagsmith API host, project and environments.
2. Add keys to `.env` (see [`.env.example`](../.env.example)):
   - **Outside view:** none. Gatecrasher finds your public client key itself. For mobile apps or server-rendered pages, set `GATECRASHER_CLIENT_KEYS=Production=<key>`.
   - **Inside view:** `GATECRASHER_ORG_API_KEY`, a dedicated organisation key. Read-only is enough for audits and CI.
   - **AI:** `ANTHROPIC_API_KEY`, or set `ai: claude-code` to use a signed-in Claude Code CLI with every tool disabled.
   - **Writes:** `GATECRASHER_WRITE_API_KEY`, used only to apply and roll back, and loaded only by `gatecrasher serve` and a person at a real terminal.
3. Store the write key encrypted: `gatecrasher writekey set` (scrypt + AES-256-GCM). `serve` asks for the passphrase and keeps the key in memory.
4. Run it:

```bash
gatecrasher audit --dry-run   # request estimate per stage
gatecrasher audit             # add --budget N to cap requests
gatecrasher plan
gatecrasher serve             # approve with a passkey, apply, verify, roll back
```

`--confirm` approves unprotected environments such as Development from the command line.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  flagsmith-security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: yarrasatwik/gatecrasher@v1
        with:
          api-url: https://edge.api.flagsmith.com/api/v1/
          org-api-key: ${{ secrets.FLAGSMITH_ORG_API_KEY }}
          project: My Project
          environment: Production
          fail-on: high
```

Findings appear in **Security → Code scanning**, with a job summary and a configurable failure threshold. The Action downloads the release binary for the runner and verifies its checksum.

## MCP server for coding agents

```bash
claude mcp add gatecrasher -- gatecrasher mcp -config /path/to/gatecrasher.yaml
```

Tools: `gatecrasher_audit`, `gatecrasher_findings` and `gatecrasher_explain`, all read-only. Changes always go through the approval flow.

## Watch mode

```bash
gatecrasher serve --watch
```

Gatecrasher registers a signed Flagsmith organisation webhook at `watch.public_url` and listens on `watch.listen`. Every flag or segment change starts a new check, and new holes appear as alerts in the web UI and in Slack.

## Commands

| Command | What it does |
|---|---|
| `audit` | Recon, attack, map and report (read-only) |
| `recon` / `map` | The outside view or the inside view only |
| `plan` / `plans` | Build fix plans from the latest report / list them |
| `approve` / `reject` | Decide on a plan |
| `apply` / `verify` / `rollback` | Apply an approved plan, re-attack it, restore the before-state |
| `fix-all` | Plan, approve, apply and verify every open finding |
| `serve` | Web UI, with optional `--watch` |
| `ci` | Inside-view audit for CI: SARIF and job summary |
| `parity` | Engine vs live agreement over N random identities |
| `passkeys list` | Registered passkeys |
| `writekey set / status / remove` | The encrypted write key |
| `audit-log` | Show and verify the hash-chained audit log |
| `mcp` | Read-only MCP server |
| `lab up / provision / reset / down / nuke` | The self-hosted lab |
