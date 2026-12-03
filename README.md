# Xero MCP Server (SwiftOtter fork)

A Model Context Protocol server for Xero. This is SwiftOtter's fork of [XeroAPI/xero-mcp-server](https://github.com/XeroAPI/xero-mcp-server) with a **hosted remote-MCP mode** added on top of the upstream stdio modes.

## Two ways to run it

### 1. SwiftOtter team — remote MCP connector (recommended)

The server is deployed at `https://xero-mcp-1074937591843.us-central1.run.app/mcp`. Every teammate gets there via Claude Desktop's native OAuth connector UI:

> Claude Desktop → **Settings → Connectors → Add custom connector** → paste `https://xero-mcp-1074937591843.us-central1.run.app/mcp` → **Connect** → sign in to Xero in the browser → done.

No CLI, no config-file editing, no tokens to share. Every Xero write is auto-annotated with a History note crediting the real user (since Xero's API attribution always shows the app name in the platform's own audit log).

Operational docs:
- [`scripts/README-onboarding.md`](scripts/README-onboarding.md) — admin runbook for first-time GCP setup and per-user onboarding
- [`scripts/DEPLOY.md`](scripts/DEPLOY.md) — what's deployed today, how to ship updates, verification snippets, troubleshooting
- [Infrastructure](#infrastructure) — `infra/` (OpenTofu), the plan and deploy workflows, and one-time setup

#### Read-only service (`xero-mcp-ro`)

A second Cloud Run service, `xero-mcp-ro`, runs the same image with `READ_ONLY=1`, at `https://xero-mcp-ro-1074937591843.us-central1.run.app/mcp`. It is for agents that only need to look things up (for example the ops agents signing in as `ops-agents@swiftotter.com`), and it can't change anything in Xero:

- **It asks Xero for read scopes only, and refuses anything more.** Exactly `openid profile email offline_access accounting.contacts.read accounting.settings.read accounting.invoices.read accounting.manualjournals.read accounting.reports.balancesheet.read`. If the grant Xero returns at `/callback` contains any other scope, or doesn't say which scopes it holds, sign-in is refused and nothing is stored. Scope names per [Xero's scopes guide](https://developer.xero.com/documentation/guides/oauth2/scopes/): credit notes are read under `accounting.invoices.read`, accounts and tracking categories under `accounting.settings.read`.
- **It has 8 tools, all read-only:** `get-contact`, `list-contacts`, `list-accounts`, `list-tracking-categories`, `list-invoices`, `list-credit-notes`, `list-manual-journals`, `list-report-balance-sheet`.
- **Only allowlisted Xero users can sign in, and it fails closed.** The allowlist is checked at `/callback`, before any token is stored or issued, and again on every refresh and every `/mcp` call, so taking someone off it ends their access as soon as the change deploys. It is set in `infra/variables.tf` and starts empty, so nobody can sign in until an id is pinned.
  - The primary gate is `READ_ONLY_ALLOWED_XERO_USER_IDS` (`ro_allowed_xero_user_ids`). Xero assigns the id, and nobody signing in can choose it.
  - `READ_ONLY_ALLOWED_EMAILS` matches only when Xero reports `email_verified` as `true`, which Xero doesn't appear to send. Anyone can create a Xero login with any address.

  **To admit a user** (ops-agents@swiftotter.com first):
  1. They Connect, and the sign-in is refused.
  2. The refusal page in their browser shows their Xero user id and the email Xero reported. They send you that page, or a screenshot of it.
  3. Check that the email is who you expect, then add the id to `ro_allowed_xero_user_ids` by pull request. The `[oauth] read-only sign-in refused` log line carries the same id and a sha256 of the email, never the email itself, so you can confirm the id from the logs: compare `email_sha256` with `printf %s 'their@email' | tr A-Z a-z | shasum -a 256`.
  4. After the merge deploys, they Connect again.
- **Its tokens and the full service's tokens can't be swapped.** It signs with its own key (`xero-ro-mcp-jwt-secret`, which its runner can read and the full service's can't), puts `mode: "ro"` in every token, and stores refresh tokens as `xero-ro-refresh-token-<xero_userid>`. Each service refuses the other's tokens even if the keys matched.

Add it in Claude the same way as the full service, with the `-ro` URL.

#### Consent page

Every time a client connects, both services show a page naming the client, its exact redirect URI and the Xero scopes it will get, with Approve and Deny buttons. The page is shown on every sign-in; no approval is remembered, so a crafted sign-in link can never skip it. Claude's vault refreshes tokens without coming back to this page, so the cost is one click per interactive sign-in. The form is CSRF-protected and the page can't be framed. This follows the MCP security guidance on [confused-deputy attacks](https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices#confused-deputy-problem): a client can't use our Xero app's earlier approval to get a token silently.

Redirect URIs allowed: Claude's own callbacks, loopback (for local clients), and any listed in `EXTRA_ALLOWED_REDIRECTS` (comma-separated `https://` URLs, matched exactly).

#### Revoking a user

Our tokens are stateless (1-hour access, 30-day refresh). To cut one user off without signing out everyone else, write a "not before" time for them. Every token issued to them before it is refused, on refresh and on every `/mcp` request, within 60 seconds.

```bash
SUB=<their xero_userid>          # from the [oauth] log lines, or the Xero org's Users page
PREFIX=mcp-revoke-xero-          # the full service; mcp-revoke-xero-ro- for xero-mcp-ro
# First time for this user:
date -u +%Y-%m-%dT%H:%M:%SZ | gcloud secrets create "${PREFIX}${SUB}" \
  --project=internal-mcps-496022 --replication-policy=automatic --data-file=-
# Already has one (revoking again):
date -u +%Y-%m-%dT%H:%M:%SZ | gcloud secrets versions add "${PREFIX}${SUB}" \
  --project=internal-mcps-496022 --data-file=-
```

The value is a UTC time (or epoch seconds), read from stdin, so nothing lands in shell history. Revoking ends their current sessions. They can sign in again afterwards unless you also remove their Xero access or, for `xero-mcp-ro`, take them off the allowlist. On `xero-mcp-ro`, taking them off the allowlist alone also ends their sessions once it deploys; revoke as well when you can't wait for the deploy. To lift a revocation, delete the secret (`gcloud secrets delete "${PREFIX}${SUB}" --project=internal-mcps-496022`). Don't disable its version: a revocation that can't be read fails closed, so the user would get errors rather than access.

Each runner can read only its own service's revocation secrets. If Secret Manager can't answer (anything but "no such secret"), the request is refused rather than allowed.

### 2. Local stdio (upstream pattern)

Run the server directly inside Claude Desktop via `npx`, talking to Xero with your own Custom Connection or bearer token. See the "Custom Connections" / "Bearer Token" sections below. This is the right path if you're not on SwiftOtter or you want to develop against the server locally.

## Features

- **Hosted remote MCP server** (SwiftOtter fork) with OAuth 2.1 authorization-code flow for Claude Desktop, chained through Xero's OAuth so every user authenticates as themselves
- **Three auth modes** for the stdio path: Custom Connection (`client_credentials`), bearer token, or authorization-code via Secret Manager (used by the hosted remote-MCP mode)
- **Per-user audit notes** posted to Xero's History tab on every successful write, naming the authenticated teammate
- Contact, invoice, credit note, payment, manual journal, quote, item, bank transaction, repeating invoice, attachment, tax rate, tracking category, and read-only reports (P&L, balance sheet, trial balance)
- MCP protocol compliance (Streamable HTTP + stdio transports)

## Prerequisites

- Node.js (v18 or higher)
- npm or pnpm
- A Xero developer account with API credentials

## Docs and Links

- [Xero Public API Documentation](https://developer.xero.com/documentation/api/)
- [Xero API Explorer](https://api-explorer.xero.com/)
- [Xero OpenAPI Specs](https://github.com/XeroAPI/Xero-OpenAPI)
- [Xero-Node Public API SDK Docs](https://xeroapi.github.io/xero-node/accounting)
- [Developer Documentation](https://developer.xero.com/)

## Setup

### Create a Xero Account

If you don't already have a Xero account and organisation already, can create one by signing up [here](https://www.xero.com/au/signup/) using the free trial.

We recommend using a Demo Company to start with because it comes with some pre-loaded sample data. Once you are logged in, switch to it by using the top left-hand dropdown and selecting "Demo Company". You can reset the data on a Demo Company, or change the country, at any time by using the top left-hand dropdown and navigating to [My Xero](https://my.xero.com).

NOTE: To use Payroll-specific queries, the region should be either NZ or UK.

### Authentication

There are 3 modes of authentication supported in the Xero MCP server. The hosted remote-MCP service uses mode 3 internally — modes 1 and 2 are for the upstream stdio pattern (running the server directly inside Claude Desktop via `npx`).

#### 1. Custom Connections

This is a better choice for testing and development which allows you to specify client id and secrets for a specific organisation.
It is also the recommended approach if you are integrating this into 3rd party MCP clients such as Claude Desktop.

##### Configuring your Xero Developer account

Set up a Custom Connection following these instructions: https://developer.xero.com/documentation/guides/oauth2/custom-connections/

Currently the following scopes are required for all sessions: [scopes](src/clients/xero-client.ts#L91-L92)

##### Integrating the MCP server with Claude Desktop

To add the MCP server to Claude go to Settings > Developer > Edit config and add the following to your claude_desktop_config.json file:

```json
{
  "mcpServers": {
    "xero": {
      "command": "npx",
      "args": ["-y", "@xeroapi/xero-mcp-server@latest"],
      "env": {
        "XERO_CLIENT_ID": "your_client_id_here",
        "XERO_CLIENT_SECRET": "your_client_secret_here"
      }
    }
  }
}
```

NOTE: If you are using [Node Version Manager](https://github.com/nvm-sh/nvm) `"command": "npx"` section change it to be the full path to the executable, ie: `your_home_directory/.nvm/versions/node/v22.14.0/bin/npx` on Mac / Linux or `"your_home_directory\\.nvm\\versions\\node\\v22.14.0\\bin\\npx"` on Windows

#### 2. Bearer Token

This is a better choice if you are to support multiple Xero accounts at runtime and allow the MCP client to execute an auth flow (such as PKCE) as required.
In this case, use the following configuration:

```json
{
  "mcpServers": {
    "xero": {
      "command": "npx",
      "args": ["-y", "@xeroapi/xero-mcp-server@latest"],
      "env": {
        "XERO_CLIENT_BEARER_TOKEN": "your_bearer_token"
      }
    }
  }
}
```

NOTE: The `XERO_CLIENT_BEARER_TOKEN` will take precedence over the `XERO_CLIENT_ID` if defined.

#### 3. Authorization Code (used by the hosted remote-MCP mode)

When `XERO_APP_CLIENT_ID`, `XERO_APP_CLIENT_SECRET`, and `XERO_REFRESH_TOKEN_SECRET_NAME` are all set, the server uses Xero's full OAuth 2.0 Authorization Code grant with refresh-token rotation. The refresh token is read from (and written back to) GCP Secret Manager at the resource named in `XERO_REFRESH_TOKEN_SECRET_NAME`. This is how the hosted Cloud Run service authenticates each request as the right user — each per-session child gets the caller's secret name in env.

You won't typically configure this mode by hand. It's wired up automatically by `src/cloud-run-entrypoint.ts` + `src/mcp-handler.ts` when the server runs as the shared Cloud Run service. See [`scripts/DEPLOY.md`](scripts/DEPLOY.md) for the deploy.

##### Required Scopes for Bearer Token

When obtaining a bearer token, you must request the appropriate scopes. The scopes you request should be:

> **Note:** Some scopes are being deprecated in favour of more granular scopes. See the [Xero OAuth 2.0 Scopes documentation](https://developer.xero.com/documentation/guides/oauth2/scopes/) for details on deprecation timelines.

```
accounting.transactions (Deprecated)
accounting.transactions.read (Deprecated)
accounting.invoices
accounting.invoices.read
accounting.payments
accounting.payments.read
accounting.banktransactions
accounting.banktransactions.read
accounting.manualjournals
accounting.manualjournals.read
accounting.reports.read (Deprecated)
accounting.reports.aged.read
accounting.reports.balancesheet.read
accounting.reports.profitandloss.read
accounting.reports.trialbalance.read
accounting.contacts 
accounting.settings 
payroll.settings 
payroll.employees 
payroll.timesheets
```


### Available MCP Commands

- `list-accounts`: Retrieve a list of accounts
- `list-contacts`: Retrieve a list of contacts from Xero
- `list-credit-notes`: Retrieve a list of credit notes
- `list-invoices`: Retrieve a list of invoices
- `list-items`: Retrieve a list of items
- `list-manual-journals`: Retrieve a list of manual journals
- `list-organisation-details`: Retrieve details about an organisation
- `list-profit-and-loss`: Retrieve a profit and loss report
- `list-quotes`: Retrieve a list of quotes
- `list-tax-rates`: Retrieve a list of tax rates
- `list-payments`: Retrieve a list of payments
- `list-trial-balance`: Retrieve a trial balance report
- `list-bank-transactions`: Retrieve a list of bank account transactions
- `list-payroll-employees`: Retrieve a list of Payroll Employees
- `list-report-balance-sheet`: Retrieve a balance sheet report
- `list-payroll-employee-leave`: Retrieve a Payroll Employee's leave records
- `list-payroll-employee-leave-balances`: Retrieve a Payroll Employee's leave balances
- `list-payroll-employee-leave-types`: Retrieve a list of Payroll leave types
- `list-payroll-leave-periods`: Retrieve a list of a Payroll Employee's leave periods
- `list-payroll-leave-types`: Retrieve a list of all available leave types in Xero Payroll
- `list-timesheets`: Retrieve a list of Payroll Timesheets
- `list-aged-receivables-by-contact`: Retrieves aged receivables for a contact
- `list-aged-payables-by-contact`: Retrieves aged payables for a contact
- `list-contact-groups`: Retrieve a list of contact groups
- `list-tracking-categories`: Retrieve a list of tracking categories
- `create-bank-transaction`: Create a new bank transaction
- `create-contact`: Create a new contact
- `create-credit-note`: Create a new credit note
- `create-invoice`: Create a new invoice
- `create-item`: Create a new item
- `create-manual-journal`: Create a new manual journal
- `create-payment`: Create a new payment
- `create-quote`: Create a new quote
- `create-payroll-timesheet`: Create a new Payroll Timesheet
- `create-tracking-category`: Create a new tracking category
- `create-tracking-option`: Create a new tracking option
- `update-bank-transaction`: Update an existing bank transaction
- `update-contact`: Update an existing contact
- `update-invoice`: Update an existing draft invoice
- `update-item`: Update an existing item
- `update-manual-journal`: Update an existing manual journal
- `update-quote`: Update an existing draft quote
- `update-credit-note`: Update an existing draft credit note
- `update-tracking-category`: Update an existing tracking category
- `update-tracking-options`: Update tracking options
- `update-payroll-timesheet-line`: Update a line on an existing Payroll Timesheet
- `approve-payroll-timesheet`: Approve a Payroll Timesheet
- `revert-payroll-timesheet`: Revert an approved Payroll Timesheet
- `add-payroll-timesheet-line`: Add new line on an existing Payroll Timesheet
- `delete-payroll-timesheet`: Delete an existing Payroll Timesheet
- `get-payroll-timesheet`: Retrieve an existing Payroll Timesheet

For detailed API documentation, please refer to the [MCP Protocol Specification](https://modelcontextprotocol.io/).

## For Developers

### Installation

```bash
# Using npm
npm install

# Using pnpm
pnpm install
```

### Run a build

```bash
# Using npm
npm run build

# Using pnpm
pnpm build
```

### Integrating with Claude Desktop

To link your Xero MCP server in development to Claude Desktop go to Settings > Developer > Edit config and add the following to your `claude_desktop_config.json` file:

NOTE: For Windows ensure the `args` path escapes the `\` between folders ie. `"C:\\projects\xero-mcp-server\\dist\\index.js"`

```json
{
  "mcpServers": {
    "xero": {
      "command": "node",
      "args": ["insert-your-file-path-here/xero-mcp-server/dist/index.js"],
      "env": {
        "XERO_CLIENT_ID": "your_client_id_here",
        "XERO_CLIENT_SECRET": "your_client_secret_here"
      }
    }
  }
}
```

## Infrastructure

The pipeline is zero trust: **CI can't change IAM at all.** It is split in two:

- **[`infra/`](infra/) (OpenTofu, applied by CI)** holds only the two Cloud Run services and the four named secrets' metadata (never a value, never who can read one).
- **[`scripts/bootstrap-ci.sh`](scripts/bootstrap-ci.sh) (run by a person)** holds every grant and account:
  - the runner accounts (`xero-mcp-runner`, `xero-ro-mcp-runner`), the named secrets each reads, and their per-user secret grants, conditioned on a name prefix using the project number as Secret Manager requires;
  - who may invoke the two services;
  - who may act as the runners;
  - the CI accounts, their keyless sign-in, the custom roles and the state bucket.

  It prints its commands by default; `--execute` runs them, and it is safe to re-run. Change IAM by changing this script in a pull request, then running it.

How CI applies `infra/`:

- **On a pull request**, `.github/workflows/plan.yml` runs `tofu plan` against the images production runs now and posts it as a comment. Read the plan before approving.
- **Two guards in `.github/scripts/check-tofu-plan.mjs`:**
  - **The plan guard** refuses any IAM change, any delete or replacement, a service running as anything but its own runner, and a secret outside the four.
  - **The source guard** (`--source`) runs before anything signs in, because `tofu plan` runs the configuration with real credentials. It refuses an `infra/` with any IAM or account resource, any provider but google, a data source, a module, a function that reads the runner's files, a `terraform` block that sets anything but the version, the google provider and the gcs backend (so no state encryption, whose `external` key provider runs a command), or a committed `infra/.terraform`.
- **CODEOWNERS:** `infra/`, `.github/`, `scripts/smoke-deploy.mjs` and `scripts/bootstrap-ci.sh` need the security team's review.
- **On merge to main**, `.github/workflows/deploy.yaml` builds the image, plans with it, runs the guard again and applies. It then smoke-tests both services, and if either fails, rolls each back to the image it last ran.
- **Both sign in keylessly** through Workload Identity Federation: the plan as a read-only account, the deploy as `xero-mcp-deployer` and only from the `production` environment on main. No JSON key is stored.
  - The deployer can roll the two services (as their runners), push images, and update the four secrets' settings.
  - Neither account holds any IAM permission.

`scripts/deploy-shared.sh` is retired; it now only points here.

## License

MIT

## Security

Please do not commit your `.env` file or any sensitive credentials to version control (it is included in `.gitignore` as a safe default.)
