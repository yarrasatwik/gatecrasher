# Contributing to Gatecrasher

## Setup

- Go (version from `go.mod`)
- Docker, for the self-hosted Flagsmith lab and the integration suite

```sh
git clone https://github.com/yarrasatwik/gatecrasher
cd gatecrasher
make build      # bin/gatecrasher
make verify     # vet, all unit tests, build
```

Other targets: `make check` (staticcheck and coverage gates), `make lab-up lab-provision` then `make test-lab` (end-to-end suite against real Flagsmith), `make lab-reset`.

## Branch and PR flow

1. Branch from `main`: `git switch -c feat/short-description`.
2. Keep changes focused; add or update tests.
3. Run `make verify` before pushing.
4. Open a PR against `main` and fill in the template. CI, including the end-to-end run against self-hosted Flagsmith, must be green before merge.

## Commit style

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `chore:`, with an optional scope, e.g. `feat(recon): read Vite manifests`.

## Keys

Never commit `.env*`, `lab/.state.json` or `.gatecrasher/`. They are git-ignored, and every output Gatecrasher writes is redacted.
