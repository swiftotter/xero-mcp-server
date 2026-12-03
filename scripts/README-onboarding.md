# SwiftOtter team hosting — onboarding runbook

Goal: every teammate connects to the **shared** `xero-mcp` Cloud Run service from Claude Desktop as a custom connector. The first time they click Connect, Claude opens a browser tab and they sign in at Xero. From then on it Just Works.

> Looking for how to **deploy updates** or **troubleshoot** the running service? See [`DEPLOY.md`](./DEPLOY.md). This doc covers the one-time setup and per-teammate onboarding flow only.

## Pieces

- **One Xero "Web app"** at developer.xero.com — used by everyone. The redirect URI is the Cloud Run service's `/callback`.
- **One shared Cloud Run service** named `xero-mcp` — public (`--allow-unauthenticated`), but every MCP route is JWT-gated. The JWTs are minted by the service itself after a successful Xero OAuth flow.
- **Per-user refresh tokens** stored in Secret Manager as `xero-refresh-token-<xero_userid>`. Created on the fly the first time a teammate signs in. Rotated automatically on every Xero refresh.

## One-time admin setup (~1 hour, only on first run)

1. **Register the Xero app** at https://developer.xero.com:
   - Type: **Web app**
   - Integration: OAuth 2.0
   - **OAuth 2.0 redirect URI:** *leave blank for now*; you'll add the Cloud Run callback URL after step 5
   - Generate a client secret. Note the `client_id` and `client_secret`.

2. **Create the GCP project** and enable APIs (if not already done):
   ```bash
   PROJECT=internal-mcps-496022
   gcloud config set project "$PROJECT"
   gcloud services enable run.googleapis.com secretmanager.googleapis.com \
     artifactregistry.googleapis.com cloudbuild.googleapis.com
   ```

3. **Store the Xero app credentials in Secret Manager:**
   ```bash
   printf "%s" "<XERO_CLIENT_ID>"     | gcloud secrets create xero-app-id     --data-file=-
   printf "%s" "<XERO_CLIENT_SECRET>" | gcloud secrets create xero-app-secret --data-file=-
   ```

4. **Set up the pipeline:** run `scripts/bootstrap-ci.sh` (it prints its commands; `--execute` runs them) as a person with IAM admin on the project. It creates the tofu state bucket, the CI accounts and their keyless sign-in, the runner accounts and every grant they hold, the custom roles and the read-only service's signing key, and prints the GitHub settings to apply. It is the only place IAM changes: CI can't. The Artifact Registry repo `xero-mcp` and the full service's `mcp-jwt-secret` predate it.

5. **Deploy:** merge to `main`. The Deploy workflow applies `infra/` (both services and the secrets' metadata) with the built image. See README > Infrastructure.

6. **Add both callback URLs to the Xero app:** back in developer.xero.com → your Web app → Configuration → OAuth 2.0 redirect URIs → add `https://xero-mcp-1074937591843.us-central1.run.app/callback` and `https://xero-mcp-ro-1074937591843.us-central1.run.app/callback`. Save.

## Per-user onboarding (~30 seconds per person)

Send the team a single message:

> Open Claude Desktop → **Settings → Connectors → Add custom connector**. Paste this URL: `https://xero-mcp-1074937591843.us-central1.run.app/mcp`. Click **Connect**. A browser pops open — sign in to Xero as yourself, approve the SwiftOtter MCP app, done.

That's the entire setup. No CLI, no config files, no shared tokens.

## Verification (first time only)

- [ ] `curl https://xero-mcp-1074937591843.us-central1.run.app/status` returns `{"status":"ok"}` — confirms the service is up (note: `/healthz` is reserved by Cloud Run's frontend and 404s, use `/status` instead)
- [ ] `curl https://xero-mcp-1074937591843.us-central1.run.app/.well-known/oauth-authorization-server | jq` returns the OAuth metadata document
- [ ] Add the connector in Claude Desktop yourself, walk the OAuth flow, run `list_contacts` — should return SwiftOtter contacts
- [ ] Ask Claude to create a test invoice. Then look at Xero → History & Notes on that invoice. **Known limitation:** the History row will show `System Generated, MCP for Accounting Software (Xr)` rather than the teammate's name. Xero attributes API actions to the OAuth app, not to the user who authorized — this is by design on Xero's side, not a server bug. See [`DEPLOY.md`](./DEPLOY.md) for the three options (live with it, one-app-per-user, or auto-post a History note naming the user).

## Rotating credentials

- **JWT signing key (`mcp-jwt-secret`)**: rotating it invalidates every active session — every teammate has to reconnect via Settings → Connectors. Rotate only on suspected compromise.
  ```bash
  openssl rand -hex 32 | gcloud secrets versions add mcp-jwt-secret --data-file=-
  gcloud run services update xero-mcp --region=us-central1  # force new revision
  ```
- **Xero app client secret**: rotate by adding a new secret in developer.xero.com, then:
  ```bash
  printf "%s" "<new Xero client_secret>" | gcloud secrets versions add xero-app-secret --data-file=-
  gcloud run services update xero-mcp --region=us-central1
  ```

## Offboarding a teammate

When someone leaves SwiftOtter:

```bash
# Find their xero_userid from the Cloud Run logs (look for /authorize → /callback flow)
# or from Xero's user list.
SUB=<their-xero-userid>
gcloud secrets delete "xero-refresh-token-${SUB}"
```

Their JWT will continue to work until it expires (max 1 hour), but as soon as it tries to refresh Xero rejects (refresh token gone). Total worst case: 1 hour of stale access.

Additionally, remove their Xero org membership in developer.xero.com / Xero org settings — that's the source of truth.

## Security posture summary

- **Transport:** HTTPS (Cloud Run terminates TLS, HSTS on by default)
- **Outer auth (Claude Desktop ↔ Cloud Run):** OAuth 2.1 with PKCE S256, JWT bearer tokens (HS256, 1 h access, 30 d refresh), Dynamic Client Registration per the MCP spec
- **Inner auth (Cloud Run ↔ Xero):** OAuth 2.0 Authorization Code with PKCE — refresh tokens persist in Secret Manager
- **Audit trail:** every Xero API call uses the caller's own refresh token, BUT Xero attributes API actions to the app name (`MCP for Accounting Software`) in History & Notes — not the OAuth user. This is a Xero platform behavior, not a server bug. Cloud Logging records `sub → tool` calls as a workaround for server-side audit. See [`DEPLOY.md`](./DEPLOY.md) for options to get real-name attribution if needed.
- **Tenant isolation:** each MCP session spawns a fresh child process with only that user's env vars; sessions cannot read each other's data
- **Token storage on user laptops:** Claude Desktop's encrypted credential store (per Anthropic's MCP spec, never written to plain config files)
- **Consent:** our own consent page before every new client/redirect pair (signed `__Host-` cookie, CSRF-protected, can't be framed)
- **Revocation:** write a not-before time to `mcp-revoke-xero-<sub>`; their tokens are refused within 60 s (README > Revoking a user). Deleting their `xero-refresh-token-<sub>` secret alone leaves up to 1 h of access.
- **Read-only service:** `xero-mcp-ro` asks for read scopes only, refuses a broader grant, exposes 8 read tools and admits only allowlisted users (README > Read-only service)
- Full threat model in the plan file

## CI / CD

Three GitHub Actions workflows ship in `.github/workflows/`:

- **`ci.yaml`**: every PR and push to `main`. Lint, build, every verify script, and a Docker build with the deploy smoke run against it.
- **`plan.yml`**: every PR. `tofu fmt`/`validate` and the plan guard's tests without credentials, then `tofu plan` as the read-only plan account, posted as a comment.
- **`deploy.yaml`**: push to `main` (or by hand with `image_tag`). Builds and pushes the image, then plans, guards and applies `infra/`, verifies and smoke-tests both services, and rolls back the image on failure.

No stored GCP credential: both workflows that touch GCP sign in through Workload Identity Federation, set up by `scripts/bootstrap-ci.sh`, and read `GCP_WIF_PROVIDER`, `GCP_PLAN_SA` and `GCP_DEPLOYER_SA` from repository variables.
