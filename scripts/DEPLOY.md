# Deploying the Xero MCP server

The shared `xero-mcp` Cloud Run service is what every SwiftOtter teammate's Claude Desktop connector talks to. This doc covers how it's wired up, how to ship updates, and how to troubleshoot the failure modes we've already hit.

For the *user-facing* onboarding flow (what teammates do once the service is live), see `scripts/README-onboarding.md`.

## What's deployed today

Everything below is declared in [`infra/`](../infra/) (OpenTofu) and applied by the Deploy workflow; read it there for the exact settings. Don't change any of it with `gcloud`: the next deploy reverts it.

- **GCP project:** `internal-mcps-496022` (shared with other internal MCPs), region `us-central1`
- **Cloud Run services**, same image:
  - `xero-mcp`: all tools. `https://xero-mcp-1074937591843.us-central1.run.app`. 1 instance always (min = max = 1), 2Gi, runs as `xero-mcp-runner`.
  - `xero-mcp-ro`: `READ_ONLY=1`, 8 read-only tools, allowlisted sign-in. `https://xero-mcp-ro-1074937591843.us-central1.run.app`. 0 to 1 instances, 1Gi, runs as `xero-ro-mcp-runner`.
  - On each: MCP endpoint `<URL>/mcp`, OAuth discovery `<URL>/.well-known/oauth-authorization-server`, status `<URL>/status` (`/healthz` is reserved by Cloud Run's frontend and 404s).
- **Container image:** `us-central1-docker.pkg.dev/internal-mcps-496022/xero-mcp/server`, deployed by digest.
- **Runner accounts and grants** ([gcp-infrastructure](https://github.com/swiftotter/gcp-infrastructure/blob/main/internal-mcps-xero.tf); this repo's CI can't change IAM):
  - Each reads `xero-app-id`, `xero-app-secret` and its own signing key (`mcp-jwt-secret` or `xero-ro-mcp-jwt-secret`), never the other's.
  - Each administers only its own per-user refresh-token secrets (`xero-refresh-token-` or `xero-ro-refresh-token-`) and reads only its own revocation secrets (`mcp-revoke-xero-` or `mcp-revoke-xero-ro-`), by project-number name conditions. Both may create secrets (a custom role holding only `secretmanager.secrets.create`).
  - `xero-mcp-runner`'s old unconditional `roles/secretmanager.admin` on the whole project (from `deploy-shared.sh`) is removed there, after the conditional grants are in place.
  - Anyone may invoke both services (`allUsers` run.invoker); each is an OAuth server and checks its own tokens.
- **CI accounts** (gcp-infrastructure), both keyless through Workload Identity Federation:
  - `xero-mcp-tofu-plan`: read-only; plans every pull request.
  - `xero-mcp-deployer`: applies `infra/`; only from the `production` environment on `main`. It can roll the two services as their runners, push images and update the named secrets' settings. It holds no IAM permission.
- **Secrets in Secret Manager:**
  - `xero-app-id`, `xero-app-secret`: the SwiftOtter Web app credentials from developer.xero.com (one app, both services)
  - `mcp-jwt-secret`, `xero-ro-mcp-jwt-secret`: HS256 signing keys for the tokens each service issues
  - `xero-refresh-token-<xero_userid>`, `xero-ro-refresh-token-<xero_userid>`: per user; created on first sign-in
  - `mcp-revoke-xero-<xero_userid>`, `mcp-revoke-xero-ro-<xero_userid>`: per user, written by an operator to revoke (README > Revoking a user)
- **Xero Web app:** "SwiftOtter MCP Web" at developer.xero.com
  - Redirect URIs: `https://xero-mcp-1074937591843.us-central1.run.app/callback` and `https://xero-mcp-ro-1074937591843.us-central1.run.app/callback`
  - Granular accounting scopes only (see [granular scopes FAQ](https://developer.xero.com/faq/granular-scopes))

## Deploying an update

1. Open a PR. CI lints, builds, runs every verify script and smoke-tests the image. The Plan workflow comments the `tofu plan` the merge would apply; read it.
2. Merge into `main`.
3. Deploy builds and pushes the image, plans `infra/` with its digest, runs the plan guard, applies, verifies both services serve the new digest at 100%, and smoke-tests both. If a smoke fails, it rolls each service back to the image it last ran.

To redeploy or roll back to an image that already exists, run the Deploy workflow by hand on `main` with `image_tag`. That moves `xero-mcp` only; `xero-mcp-ro` stays on the image it runs. There is no manual `gcloud` deploy path.

## Verifying a deploy worked

The deploy workflow runs `scripts/smoke-deploy.mjs` against the live service after every rollout (OAuth metadata, `/register`, `/authorize` → Xero, the JWT verifier on `/mcp`, `/callback`) and, if it fails, redeploys the previously serving image and fails the job. Run the same checks from a workstation (no credentials, no Claude):

```bash
URL=https://xero-mcp-1074937591843.us-central1.run.app
npm run smoke:deploy -- $URL                                     # → All smoke checks passed.
```

The smoke never calls Xero or a tool. For that, mint a JWT by hand:

```bash
# Full end-to-end with a hand-minted JWT (proves both signing and the
# Streamable HTTP bridge to the stdio child)
PROJECT=internal-mcps-496022
JWT_SECRET=$(gcloud secrets versions access latest --secret=mcp-jwt-secret --project=$PROJECT)
SUB=$(gcloud secrets list --project=$PROJECT --filter='name:xero-refresh-token-' --format='value(name.basename())' | head -1 | sed 's/xero-refresh-token-//')
TOKEN=$(JWT_SECRET="$JWT_SECRET" SUB="$SUB" node --input-type=module -e '
  import jwt from "jsonwebtoken";
  const t = jwt.sign(
    { sub: process.env.SUB, typ: "access", client_id: "test",
      iat: Math.floor(Date.now()/1000), exp: Math.floor(Date.now()/1000)+600 },
    process.env.JWT_SECRET.trim(),
    { algorithm: "HS256", issuer: "xero-mcp-server", audience: "xero-mcp-server" });
  process.stdout.write(t);
')
curl -sS -X POST $URL/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}'
# Expect: HTTP 200, SSE chunk containing `serverInfo: { name: "Xero MCP Server" }`
```

For `xero-mcp-ro`, run the smoke with `SMOKE_EXPECT_READ_ONLY=1` (it also checks the read-only scope request), and mint the token with `MCP_RO_JWT_SECRET`'s secret `xero-ro-mcp-jwt-secret`, a `mode: "ro"` claim and a `xero-ro-refresh-token-` subject. Note the hand-minted token is subject to revocation like any other.

If both are green, the new revision is healthy and Claude Desktop traffic will work.

## Rotating credentials

- **JWT signing key (`mcp-jwt-secret`).** Rotating invalidates every active session — every teammate has to remove + re-add the connector. Don't rotate unless you suspect compromise.
  ```bash
  openssl rand -hex 32 | tr -d '\n' | \
    gcloud secrets versions add mcp-jwt-secret --project=internal-mcps-496022 --data-file=-
  gcloud run services update xero-mcp --project=internal-mcps-496022 --region=us-central1
  ```
  Note the `tr -d '\n'` — `openssl rand -hex` emits a trailing newline by default, and the server does its own `.trim()` defensively, but it's cleaner to strip it at write time.
- **Xero app client secret.** Generate a new one in developer.xero.com (under your app's Configuration tab → Generate a secret), then:
  ```bash
  printf '%s' '<new Xero client_secret>' | \
    gcloud secrets versions add xero-app-secret --project=internal-mcps-496022 --data-file=-
  gcloud run services update xero-mcp --project=internal-mcps-496022 --region=us-central1
  ```
  All current Claude sessions stay valid (JWT signing key unchanged); but in-flight Xero token refreshes will fail until users re-authorize.
- **Read-only signing key (`xero-ro-mcp-jwt-secret`).** Same as above, with that secret name and service `xero-mcp-ro`. Signs out every read-only session only.
- **Per-user refresh token (`xero-refresh-token-<sub>`).** Don't rotate by hand. Either the user re-runs the OAuth flow (Settings → Connectors → remove + add) or you delete their secret and they re-authorize on next use.

## Offboarding a teammate

```bash
# Find their Xero user id (xero_userid) — either from Cloud Run logs around
# their /authorize → /callback events, or from the Xero org Users page.
SUB=<their-xero-userid>
gcloud secrets delete "xero-refresh-token-${SUB}" --project=internal-mcps-496022
```

To end their sessions now rather than when the access token expires (up to 1 hour), also revoke them: see README > Revoking a user. That refuses every token issued to them before the revocation within 60 seconds, on `/mcp` as well as on refresh. For `xero-mcp-ro`, use the `xero-ro-refresh-token-` and `mcp-revoke-xero-ro-` names, and remove them from `ro_allowed_emails` / `ro_allowed_xero_user_ids` in `infra/variables.tf` by PR. The read-only service re-checks that list on every refresh and `/mcp` call, so the PR alone also ends their access once it deploys.

Without a revocation their access token keeps working until it expires. The next refresh tries to read the deleted secret, fails, and Claude Desktop has to re-authorize, at which point Xero rejects them (assuming you also revoked their Xero org access, which is the real source of truth).

## Troubleshooting (failures we've actually hit)

| Symptom | Root cause | Fix |
|---|---|---|
| `gcloud run deploy` succeeds but Cloud Run reports "container failed to start and listen on PORT=8080" | Two-step deploy script set `PUBLIC_URL=__placeholder__`; entrypoint called `new URL(publicUrl)` which threw | `infra/main.tf` sets `PUBLIC_URL` to the deterministic Cloud Run URL `https://<service>-<project-number>.<region>.run.app` |
| `/healthz` returns Google-branded 404 | Cloud Run's HTTP frontend reserves the `/healthz` path before requests reach the container | Hit `/status` instead |
| Claude shows `McpEndpointNotFound: no MCP server was found at the provided URL` after OAuth | Server's resource URL wasn't advertised, so Claude POSTed to `/` | Set `resourceServerUrl: <URL>/mcp` on `mcpAuthRouter`; advertised at `/.well-known/oauth-protected-resource/mcp` |
| Every MCP call returns `{"error":"server_error","error_description":"Internal Server Error"}` | JWT signature verification rejected because the env var has a trailing newline | `.trim()` `MCP_JWT_SECRET`, `XERO_APP_CLIENT_ID`, `XERO_APP_CLIENT_SECRET` at startup. Existing tokens invalidated — users re-add the connector once |
| Every MCP call returns 400 with no useful body | `mcp-session-id` header carried over from a previous container; new container's session map is empty | Return 404 for unknown session ids so Claude drops the stale id and re-initializes |
| `/token` returns `invalid_client` after the service auto-scales | DCR clients store is in-memory and Cloud Run scaled to zero | `min-instances=1` keeps the container warm; `getClient` also synthesizes a client object for unknown client_ids (security gate is PKCE + JWT + redirect_uri allowlist, not client_id) |
| Cloud Run logs show repeated `ERR_ERL_UNEXPECTED_X_FORWARDED_FOR` warnings from express-rate-limit | App didn't trust the proxy in front of it | `app.set("trust proxy", 1)` in the entrypoint |
| Xero audit log shows "System Generated, MCP for Accounting Software" not the real user name | Xero attributes API actions to the OAuth client (app), not to the user who authorized — **by design** | Either (a) live with it + rely on Cloud Logging for user-level audit, (b) register one Xero Web app per teammate, or (c) auto-post a History note on every write naming the user. Open question. |

## Reading logs

```bash
# Tail recent requests (HTTP status + path)
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="xero-mcp"' \
  --project=internal-mcps-496022 --limit=50 \
  --format='value(timestamp,severity,httpRequest.requestMethod,httpRequest.requestUrl,httpRequest.status)'

# Application stderr/stdout (the [oauth] / [mcp-handler] / [entrypoint] lines)
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name="xero-mcp" AND textPayload!=""' \
  --project=internal-mcps-496022 --limit=50 \
  --format='value(timestamp,severity,textPayload)'
```

Or hit the Cloud Console Log Explorer with the filter `resource.type="cloud_run_revision" AND resource.labels.service_name="xero-mcp"`.

## Cost

At SwiftOtter's scale (~20 teammates, sporadic MCP usage), Cloud Run + Cloud Build + Artifact Registry + Secret Manager comes to **single-digit dollars per month**. `xero-mcp`'s `min-instances=1` is the biggest line item (one always-on vCPU + 2Gi memory); `xero-mcp-ro` scales to zero when idle. The rest is rounding.

## Files

- `Dockerfile` — multi-stage build, final stage runs `node /app/dist/cloud-run-entrypoint.js`
- `src/cloud-run-entrypoint.ts` — Express wiring; mounts OAuth + MCP routers, CORS, `/status`, `/favicon.ico`
- `src/oauth-server.ts` — OAuth 2.1 authorization server: `/authorize` (consent page, then Xero), `/callback`, `/token`, `/register`, JWT issue/verify
- `src/mcp-handler.ts` — JWT-gated `/mcp` Streamable HTTP transport with per-session stdio children
- `src/clients/auth/authorization-code-xero-client.ts` — runtime Xero refresh-token grant, used inside the per-session child
- `infra/` — OpenTofu for both services and the named secrets' metadata (no IAM)
- gcp-infrastructure `internal-mcps-xero.tf` — every IAM grant and account (runners' grants, invokers, CI accounts, keyless sign-in, state bucket); applied by its pipeline
- `.github/scripts/check-tofu-plan.mjs` — the source guard (before sign-in) and plan guard (before apply): no IAM in `infra/`
- `src/consent.ts`, `src/revocation.ts`, `src/server-mode.ts` — consent page, revocation check, read-only mode
- `scripts/README-onboarding.md` — admin runbook (one-time GCP setup + per-user onboarding)
- `.github/workflows/{ci,plan,deploy}.yaml` — CI, the PR plan, and deploy
