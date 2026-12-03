/**
 * Which of the two deployments this process is: the full read/write service
 * (`xero-mcp`) or the read-only service (`xero-mcp-ro`). Same image, switched by
 * `READ_ONLY=1`.
 *
 * Everything that differs between the two lives here, so a reader can see the
 * whole difference in one place: the Xero scopes asked for at sign-in, the tools
 * registered in the child, the Secret Manager prefixes, and the JWT `mode` claim.
 */

export type ServerMode = "full" | "ro";

/** The JWT claim value carried by every token the read-only service issues. */
export const READ_ONLY_MODE_CLAIM = "ro";

/**
 * Xero scopes the full service asks for. Unchanged from before the read-only
 * mode existed.
 */
export const FULL_XERO_SCOPES: readonly string[] = [
  "openid",
  "profile",
  "email",
  "offline_access",
  "accounting.contacts",
  "accounting.settings",
  "accounting.attachments",
  "accounting.invoices",
  "accounting.payments",
  "accounting.banktransactions",
  "accounting.manualjournals",
  "accounting.reports.profitandloss.read",
  "accounting.reports.balancesheet.read",
  "accounting.reports.trialbalance.read",
];

/**
 * Xero scopes the read-only service asks for, and the only ones it accepts back.
 * Names checked against https://developer.xero.com/documentation/guides/oauth2/scopes/
 * (December 2026):
 *   accounting.contacts.read             Contacts, ContactGroups (get-contact, list-contacts)
 *   accounting.settings.read             Accounts, TrackingCategories (list-accounts,
 *                                        list-tracking-categories, account names in renderers)
 *   accounting.invoices.read             Invoices and CreditNotes (list-invoices, list-credit-notes)
 *   accounting.manualjournals.read       ManualJournals (list-manual-journals)
 *   accounting.reports.balancesheet.read BalanceSheet (list-report-balance-sheet)
 */
export const READ_ONLY_XERO_SCOPES: readonly string[] = [
  "openid",
  "profile",
  "email",
  "offline_access",
  "accounting.contacts.read",
  "accounting.settings.read",
  "accounting.invoices.read",
  "accounting.manualjournals.read",
  "accounting.reports.balancesheet.read",
];

/** The only tools the read-only child registers. Every one is a GET against Xero. */
export const READ_ONLY_TOOL_NAMES: readonly string[] = [
  "get-contact",
  "list-contacts",
  "list-accounts",
  "list-tracking-categories",
  "list-invoices",
  "list-credit-notes",
  "list-manual-journals",
  "list-report-balance-sheet",
];

export const FULL_REFRESH_TOKEN_PREFIX = "xero-refresh-token-";
export const READ_ONLY_REFRESH_TOKEN_PREFIX = "xero-ro-refresh-token-";

/**
 * Read the mode from `READ_ONLY`. Only "1" turns read-only on; unset, "" and "0"
 * mean full. Anything else is refused: `READ_ONLY=true` silently starting the
 * full read/write server is exactly the mistake this must not allow.
 */
export function serverModeFromEnv(env: NodeJS.ProcessEnv = process.env): ServerMode {
  const raw = env.READ_ONLY;
  if (raw === undefined || raw === "" || raw === "0") return "full";
  if (raw === "1") return "ro";
  throw new Error(`READ_ONLY must be "1" or unset, not ${JSON.stringify(raw)}`);
}

export function xeroScopesFor(mode: ServerMode): readonly string[] {
  return mode === "ro" ? READ_ONLY_XERO_SCOPES : FULL_XERO_SCOPES;
}

/**
 * Secret Manager prefix of the per-user Xero refresh-token secrets
 * (`<prefix><xero_userid>`). `XERO_REFRESH_TOKEN_SECRET_PREFIX` overrides the
 * default, but the read-only service may never point at the full service's
 * secrets: those hold refresh tokens with write scopes.
 */
export function refreshTokenSecretPrefix(
  mode: ServerMode,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const override = env.XERO_REFRESH_TOKEN_SECRET_PREFIX;
  const prefix =
    override && override.length > 0
      ? override
      : mode === "ro"
        ? READ_ONLY_REFRESH_TOKEN_PREFIX
        : FULL_REFRESH_TOKEN_PREFIX;
  if (!/^[a-z][a-z0-9-]{0,200}-$/.test(prefix)) {
    throw new Error(
      `XERO_REFRESH_TOKEN_SECRET_PREFIX must be lower-case letters, digits and hyphens ending in "-", got ${JSON.stringify(prefix)}`,
    );
  }
  if (mode === "ro" && prefix === FULL_REFRESH_TOKEN_PREFIX) {
    throw new Error(
      `read-only mode must not use the full service's refresh-token prefix ${FULL_REFRESH_TOKEN_PREFIX}`,
    );
  }
  return prefix;
}

/**
 * Secret Manager prefix of the per-user "not before" secrets an operator sets to
 * revoke a user's tokens (`<prefix><sub>`; README > Revoking a user).
 */
export function revocationSecretPrefix(mode: ServerMode): string {
  return mode === "ro" ? "mcp-revoke-xero-ro-" : "mcp-revoke-xero-";
}
