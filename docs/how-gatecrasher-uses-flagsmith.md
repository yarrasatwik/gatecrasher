# How Gatecrasher uses Flagsmith

Flagsmith is the core of Gatecrasher. Its engine gives the exact inputs that unlock each flag, its live API proves each hole, its CLI applies each fix, and its webhooks start a new check within seconds.

## Capabilities

| Flagsmith capability | What Gatecrasher does with it | Code |
|---|---|---|
| Client-side environment key | Finds it in the JS bundle, exactly as an outsider would | [`recon`](../internal/recon) |
| Flags API | Public flag inventory, leak detection, Server-side only checks | [`sdk.go`](../internal/flagsmith/sdk.go) |
| Identities API with **transient identities** | Every probe, live replay and parity check, with nothing stored | [`attacks`](../internal/attacks) |
| Traits and "Allow client SDKs to set user traits" | Trait forgery tests, the settings audit and the primary fix | [`mapper`](../internal/mapper), [`fixes`](../internal/fixes) |
| "Hide sensitive data" | Identity trait exposure and its fix | [`identities.go`](../internal/app/identities.go) |
| Server-side only features | Finds sensitive values that reach browsers and marks them server-only | [`planner.go`](../internal/fixes/planner.go) |
| Segments, rules, overrides, priorities | A constraint solver for every rule operator | [`mapper`](../internal/mapper) |
| Environment document + **official SDK evaluation engine** | Offline evaluation with the `flagsmith-go-client/v5` engine and 1000/1000 parity with the live API | [`engine.go`](../internal/flagsmith/engine.go), [`parity`](../internal/parity) |
| **Flagsmith Experimentation** | Detects running experiments and rigging, and protects them during fixes | [`audit.go`](../internal/app/audit.go) |
| Organisation webhooks (HMAC-signed) | Watch mode, with the signature checked exactly as Flagsmith signs it | [`watch`](../internal/watch) |
| **Flagsmith CLI v2** | Applies every approved change (`flagsmith environment update`, `flagsmith api`) | [`cli.go`](../internal/fixes/cli.go) |
| v1 and v2 feature versioning | The lab runs Production on v1 and Development on v2; audit, fix and rollback work on both | [`lab_data.yaml`](../lab/lab_data.yaml) |
| Admin API | The inside view, apply and rollback | [`admin.go`](../internal/flagsmith/admin.go) |
| Official Docker images | A one-command lab that also runs end to end in CI | [`compose.yaml`](../lab/compose.yaml) |

## Endpoints

Every endpoint was verified against self-hosted Flagsmith 2.295.2 before code relied on it. Redacted real responses are in [`tests/fixtures`](../tests/fixtures).

Auth: **client** = `X-Environment-Key: <client key>`, **server** = `X-Environment-Key: ser.<key>`, **org** = `Authorization: Api-Key <org key>`.

| Purpose | Method and path | Auth |
|---|---|---|
| Public flags | `GET flags/` | client |
| Identity flags and traits | `GET identities/?identifier=<id>` (configured test identities only) | client |
| Probe with traits | `POST identities/` with top-level `transient: true` | client |
| Environment document | `GET environment-document/` | server |
| Environment document (admin) | `GET environments/{key}/document/` | org |
| Organisations, projects, environments | `GET organisations/`, `GET projects/?organisation=<id>`, `GET environments/?project=<id>` | org |
| Environment settings | `GET/PATCH environments/{key}/` (`allow_client_traits`, `hide_sensitive_data`) | org |
| Features | `GET/PATCH projects/{p}/features/{id}/` (`is_server_key_only`) | org |
| Feature states | `GET/PATCH environments/{key}/featurestates/` | org |
| Segments and rules | `GET/POST/PUT projects/{p}/segments/` | org |
| Segment overrides | `POST environments/{key}/features/{fid}/create-segment-override/` | org |
| v2 feature versions | `environments/{env id}/features/{fid}/versions/`, `.../publish/` | org |
| Identity overrides | `environments/{key}/identities/{iid}/featurestates/` | org |
| Experiments | `environments/{key}/experiments/`, `.../start`, `.../results/` | org |
| Organisation webhooks | `GET/POST/DELETE organisations/{id}/webhooks/` | org |

## What Flagsmith taught us

- **Transient probes.** A top-level `transient: true` on `POST identities/` stores nothing, so every attack leaves Flagsmith clean.
- **Client traits off.** With "Allow client SDKs to set user traits" off, Flagsmith accepts the request and drops the traits. Gatecrasher's engine models this, so parity stays exact on hardened environments.
- **Experiments.** Starting an experiment moves the split into a hidden percentage-split segment in the environment document. Gatecrasher reads it there and protects running experiments during fixes.
- **v2 versioning.** New segment overrides go through `versions/` with `publish_immediately`, using the numeric environment id.
- **Webhooks.** Every change arrives as `AUDIT_LOG_CREATED`, signed with `X-Flagsmith-Signature` (HMAC-SHA256 of the raw body). Gatecrasher de-duplicates retries and refuses stale events.
- **Fast on self-hosted.** A flag change is visible to the Flags API in about 0.02 s and in the environment document in about 0.1 s. A webhook arrives about 1.7 s after a dashboard write.
- **Live means live.** After each fix, Gatecrasher waits for several consecutive fresh answers from the live API before it counts the fix, then runs the same attacks again.
