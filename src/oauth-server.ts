/**
 * OAuth 2.1 authorization server that chains user authentication through Xero.
 *
 * Wired up to the MCP SDK's `mcpAuthRouter`, which mounts the standard
 * /.well-known, /authorize, /token, /register, and /revoke endpoints.
 * This file provides:
 *  - the `OAuthServerProvider` implementation that shows our consent page on
 *    /authorize, redirects to Xero once the user approves, captures Xero's
 *    callback, stores the refresh token in Secret Manager, and issues our own
 *    JWT-based access/refresh tokens.
 *  - the `/consent` and `/callback` Express routes.
 *
 * The same code serves two deployments (src/server-mode.ts): the full service
 * and the read-only one. In read-only mode it asks Xero for read scopes only,
 * refuses a sign-in that comes back with anything more or from a user not on the
 * allowlist, and marks every token it issues with `mode: "ro"`.
 */
import { SecretManagerServiceClient } from "@google-cloud/secret-manager";
import { Request, RequestHandler, Response, Router } from "express";
import jwt from "jsonwebtoken";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

import { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import {
  InvalidGrantError,
  InvalidTokenError,
  ServerError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import {
  AuthorizationParams,
  OAuthServerProvider,
} from "@modelcontextprotocol/sdk/server/auth/provider.js";
import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import { destroySupersededVersions } from "./clients/auth/token-recovery.js";
import {
  OAuthClientInformationFull,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  CSRF_COOKIE,
  STATE_COOKIE,
  clearCookie,
  deriveConsentKey,
  hasConsent,
  readCookies,
  rememberConsent,
  renderConsentPage,
  safeEqual,
  setConsentPageHeaders,
  setCsrfCookie,
  setStateCookie,
  sha256Hex,
} from "./consent.js";
import { RevocationChecker } from "./revocation.js";
import {
  READ_ONLY_MODE_CLAIM,
  ServerMode,
  refreshTokenSecretPrefix,
  revocationSecretPrefix,
  xeroScopesFor,
} from "./server-mode.js";

const XERO_AUTHORIZE_URL = "https://login.xero.com/identity/connect/authorize";
const XERO_TOKEN_URL = "https://identity.xero.com/connect/token";
const XERO_USERINFO_URL = "https://identity.xero.com/connect/userinfo";

const ISSUER = "xero-mcp-server";
const AUDIENCE = "xero-mcp-server";
const ACCESS_TOKEN_TTL_SEC = 3600;
const REFRESH_TOKEN_TTL_SEC = 30 * 24 * 3600;
const CODE_TTL_MS = 60_000;
const STATE_TTL_MS = 10 * 60_000;
const CONSENT_TTL_MS = 10 * 60_000;
// Every jwt.verify in this file pins this list. Never widen it: HS256 is the
// only algorithm we sign with, and accepting others invites alg-confusion.
const JWT_ALGORITHMS: jwt.Algorithm[] = ["HS256"];

const ALLOWED_CLAUDE_REDIRECTS: readonly string[] = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

type ClaudePending = {
  claudeClientId: string;
  claudeRedirectUri: string;
  claudeCodeChallenge: string;
  claudeState?: string;
  claudeScopes?: string[];
  createdAt: number;
};

type PendingConsent = {
  clientId: string;
  params: AuthorizationParams;
  csrfHash: string;
  createdAt: number;
};

type IssuedCode = {
  clientId: string;
  sub: string;
  name: string;
  codeChallenge: string;
  redirectUri: string;
  scopes?: string[];
  /** Read-only mode, admitted by a verified email: its hash, carried into the tokens. */
  roEmailHash?: string;
  createdAt: number;
};

/** The allowlist's form of an email in a token: sha256 of the trimmed, lower-cased address. */
function emailHash(email: string): string {
  return createHash("sha256").update(email.trim().toLowerCase()).digest("hex");
}

/** An email from Xero, safe to put in a text/plain page and a log line: one line, bounded. */
function displayableEmail(email: unknown): string {
  if (typeof email !== "string" || !email.trim()) return "(none reported)";
  // eslint-disable-next-line no-control-regex
  return email.trim().replace(/[\u0000-\u001f\u007f]/g, "").slice(0, 254);
}

/** A sign-in we refuse on purpose. Shown to the person in the browser as-is. */
export class SignInRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignInRefusedError";
  }
}

function base64url(buf: Buffer): string {
  return buf
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function randomTokenString(): string {
  return base64url(randomBytes(32));
}

function isValidSub(sub: string): boolean {
  return /^[a-zA-Z0-9_.-]{1,128}$/.test(sub);
}

// Loopback redirects (RFC 8252 §7.3) for native / CLI OAuth clients such as
// Claude Code (host terminal), which listens on http://localhost:<port>/callback
// with an ephemeral port assigned at runtime. The port can't be a fixed
// allowlist entry, so we validate the shape (http + loopback host) and rely on
// the per-client redirect_uri exact-match in /authorize + PKCE + our JWT
// signature as the security boundary. A loopback redirect is safe regardless of
// port or path: only a process on the user's own machine can receive the code.
function isLoopbackRedirect(uri: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:") return false;
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

/**
 * Parse `EXTRA_ALLOWED_REDIRECTS` (comma-separated). Each entry is matched
 * exactly, like the Claude callbacks, so it must be a complete https URL with no
 * fragment or credentials. A bad entry stops startup rather than being skipped.
 */
export function parseExtraAllowedRedirects(raw: string | undefined): string[] {
  if (!raw) return [];
  const out: string[] = [];
  for (const entry of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    let url: URL;
    try {
      url = new URL(entry);
    } catch {
      throw new Error(`EXTRA_ALLOWED_REDIRECTS: not a URL: ${entry}`);
    }
    if (url.protocol !== "https:") {
      throw new Error(`EXTRA_ALLOWED_REDIRECTS: must be https: ${entry}`);
    }
    if (url.hash || url.username || url.password) {
      throw new Error(`EXTRA_ALLOWED_REDIRECTS: no fragment or credentials allowed: ${entry}`);
    }
    out.push(entry);
  }
  return out;
}

export class RedirectPolicy {
  readonly exact: ReadonlySet<string>;

  constructor(extra: readonly string[] = []) {
    this.exact = new Set([...ALLOWED_CLAUDE_REDIRECTS, ...extra]);
  }

  allows(uri: string): boolean {
    return this.exact.has(uri) || isLoopbackRedirect(uri);
  }
}

function resolveDisplayName(ui: {
  given_name?: string;
  family_name?: string;
  name?: string;
  preferred_username?: string;
  email?: string;
}): string {
  const composed = [ui.given_name, ui.family_name].filter(Boolean).join(" ").trim();
  return composed || ui.name || ui.preferred_username || ui.email || "Unknown user";
}

function constantTimeEqual(a: string, b: string): boolean {
  const aBuf = Buffer.from(a, "utf8");
  const bBuf = Buffer.from(b, "utf8");
  if (aBuf.length !== bBuf.length) return false;
  return timingSafeEqual(aBuf, bBuf);
}

/**
 * The scopes Xero actually granted: the token response's `scope`, or failing
 * that the `scope` claim of the access token (a JWT Xero just handed us over
 * TLS, so its claims are read, not verified). Null if neither says.
 */
export function grantedXeroScopes(tokens: {
  scope?: unknown;
  access_token?: unknown;
}): string[] | null {
  const fromValue = (v: unknown): string[] | null => {
    if (typeof v === "string") return v.split(/\s+/).filter(Boolean);
    if (Array.isArray(v) && v.every((x) => typeof x === "string")) return v as string[];
    return null;
  };
  const direct = fromValue(tokens.scope);
  if (direct) return direct;
  if (typeof tokens.access_token === "string") {
    const parts = tokens.access_token.split(".");
    if (parts.length === 3) {
      try {
        const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as {
          scope?: unknown;
        };
        return fromValue(claims.scope);
      } catch {
        return null;
      }
    }
  }
  return null;
}

class InMemoryClientsStore implements OAuthRegisteredClientsStore {
  private readonly store = new Map<string, OAuthClientInformationFull>();

  constructor(private readonly redirects: RedirectPolicy) {}

  isRegistered(clientId: string): boolean {
    return this.store.has(clientId);
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    const known = this.store.get(clientId);
    if (known) return known;
    // Stateless fallback: Cloud Run scales to zero and wipes this map. When
    // Claude comes back with a client_id from a previous container, we
    // synthesize a client object with the allowlisted callback URLs.
    // Security gate is the redirect_uri allowlist + the consent page + PKCE +
    // our JWT signature, not the client_id value itself.
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(clientId)) return undefined;
    return {
      client_id: clientId,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      redirect_uris: [...this.redirects.exact],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    };
  }

  registerClient(
    client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">,
  ): OAuthClientInformationFull {
    const requestedRedirects = client.redirect_uris ?? [];
    if (
      requestedRedirects.length === 0 ||
      !requestedRedirects.every((u) => this.redirects.allows(u))
    ) {
      throw new Error(
        "redirect_uri must be one of the Claude MCP callback URLs",
      );
    }
    const full: OAuthClientInformationFull = {
      ...client,
      client_id: randomTokenString(),
      client_id_issued_at: Math.floor(Date.now() / 1000),
    };
    this.store.set(full.client_id, full);
    return full;
  }
}

export type ReadOnlyAllowlist = {
  /** Xero user ids (`xero_userid`) allowed to sign in. */
  xeroUserIds: readonly string[];
  /** Emails allowed to sign in, matched case-insensitively against Xero userinfo. */
  emails: readonly string[];
};

export type XeroOAuthProviderConfig = {
  xeroClientId: string;
  xeroClientSecret: string;
  callbackUrl: string;
  jwtSecret: string;
  projectId: string;
  secretManager: SecretManagerServiceClient;
  /** Defaults to "full". */
  mode?: ServerMode;
  /** Defaults to the mode's prefix (src/server-mode.ts). */
  refreshTokenSecretPrefix?: string;
  /** Exact-match redirect URIs allowed in addition to the Claude callbacks. */
  extraAllowedRedirects?: readonly string[];
  /** Read-only mode only. Empty lists refuse everyone. */
  readOnlyAllowlist?: ReadOnlyAllowlist;
  /**
   * Per-user revocation check. Defaults to one reading Secret Manager. `null`
   * turns it off, which the entrypoint allows only off Cloud Run, for tests.
   */
  revocation?: RevocationChecker | null;
  /** Injectable for tests; defaults to global fetch. */
  fetchImpl?: typeof fetch;
  /** Shown on the consent page. */
  serviceName?: string;
};

export class XeroChainedOAuthProvider implements OAuthServerProvider {
  public readonly clientsStore: InMemoryClientsStore;
  public readonly mode: ServerMode;
  public readonly refreshTokenPrefix: string;
  private readonly pendingState = new Map<string, ClaudePending & { xeroVerifier: string }>();
  private readonly pendingConsent = new Map<string, PendingConsent>();
  private readonly issuedCodes = new Map<string, IssuedCode>();
  private readonly redirects: RedirectPolicy;
  private readonly consentKey: Buffer;
  private readonly revocation: RevocationChecker | null;
  private readonly allowedUserIds: ReadonlySet<string>;
  private readonly allowedEmails: ReadonlySet<string>;
  private readonly allowedEmailHashes: ReadonlySet<string>;
  private readonly fetchImpl: typeof fetch;
  private readonly xeroScopes: readonly string[];

  constructor(private readonly config: XeroOAuthProviderConfig) {
    this.mode = config.mode ?? "full";
    this.refreshTokenPrefix =
      config.refreshTokenSecretPrefix ?? refreshTokenSecretPrefix(this.mode, {});
    this.redirects = new RedirectPolicy(config.extraAllowedRedirects ?? []);
    this.clientsStore = new InMemoryClientsStore(this.redirects);
    this.consentKey = deriveConsentKey(config.jwtSecret);
    this.revocation =
      config.revocation === undefined
        ? new RevocationChecker({
            secretManager: config.secretManager,
            projectId: config.projectId,
            prefix: revocationSecretPrefix(this.mode),
          })
        : config.revocation;
    this.allowedUserIds = new Set(config.readOnlyAllowlist?.xeroUserIds ?? []);
    this.allowedEmails = new Set(
      (config.readOnlyAllowlist?.emails ?? []).map((e) => e.trim().toLowerCase()),
    );
    this.allowedEmailHashes = new Set([...this.allowedEmails].map(emailHash));
    this.fetchImpl = config.fetchImpl ?? fetch;
    this.xeroScopes = xeroScopesFor(this.mode);
    setInterval(() => this.evictExpired(), 60_000).unref();
  }

  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response,
  ): Promise<void> {
    if (!this.redirects.allows(params.redirectUri)) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "redirect_uri not allowlisted",
      });
      return;
    }
    if (
      !client.redirect_uris.some((u) => constantTimeEqual(u, params.redirectUri))
    ) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "redirect_uri not registered for this client",
      });
      return;
    }
    if (!params.codeChallenge) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "code_challenge required (PKCE S256)",
      });
      return;
    }

    // A client this browser already approved, for this exact redirect_uri,
    // goes straight to Xero. Anything else gets our consent page first.
    const nowSec = Math.floor(Date.now() / 1000);
    if (hasConsent(this.consentKey, res.req, client.client_id, params.redirectUri, nowSec)) {
      this.redirectToXero(client.client_id, params, res);
      return;
    }

    const consentId = randomTokenString();
    const csrfToken = randomTokenString();
    this.pendingConsent.set(consentId, {
      clientId: client.client_id,
      params,
      csrfHash: sha256Hex(csrfToken),
      createdAt: Date.now(),
    });
    setCsrfCookie(res, csrfToken);
    setConsentPageHeaders(res);
    res
      .status(200)
      .type("html")
      .send(
        renderConsentPage({
          serviceName: this.config.serviceName ?? "Xero MCP",
          clientId: client.client_id,
          clientName: client.client_name,
          clientRegistered: this.clientsStore.isRegistered(client.client_id),
          redirectUri: params.redirectUri,
          xeroScopes: this.xeroScopes,
          consentId,
          csrfToken,
        }),
      );
  }

  /** POST /consent: the user's Approve or Deny from the consent page. */
  handleConsentDecision(req: Request, res: Response): void {
    setConsentPageHeaders(res);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const consentId = typeof body.consent_id === "string" ? body.consent_id : "";
    const csrf = typeof body.csrf === "string" ? body.csrf : "";
    const decision = body.decision;

    const pending = consentId ? this.pendingConsent.get(consentId) : undefined;
    // Single use, whatever happens next.
    if (pending) this.pendingConsent.delete(consentId);
    if (!pending || Date.now() - pending.createdAt > CONSENT_TTL_MS) {
      res
        .status(400)
        .type("text")
        .send("This approval request expired or was already used. Start connecting again from your client.");
      return;
    }

    // CSRF: the form's token, the browser's CSRF cookie and the token this
    // consent was issued with must all be the same value.
    const cookieCsrf = readCookies(req)[CSRF_COOKIE] ?? "";
    clearCookie(res, CSRF_COOKIE);
    if (
      !csrf ||
      !cookieCsrf ||
      !safeEqual(csrf, cookieCsrf) ||
      !safeEqual(sha256Hex(csrf), pending.csrfHash)
    ) {
      console.error("[oauth] consent: CSRF check failed", { clientId: pending.clientId });
      res
        .status(403)
        .type("text")
        .send("This approval could not be verified (it did not come from the page this server showed you). Start connecting again from your client.");
      return;
    }

    if (decision === "approve") {
      rememberConsent(
        this.consentKey,
        req,
        res,
        pending.clientId,
        pending.params.redirectUri,
        Math.floor(Date.now() / 1000),
      );
      this.redirectToXero(pending.clientId, pending.params, res);
      return;
    }
    if (decision === "deny") {
      const url = new URL(pending.params.redirectUri);
      url.searchParams.set("error", "access_denied");
      url.searchParams.set("error_description", "The user denied the request");
      if (pending.params.state) url.searchParams.set("state", pending.params.state);
      res.redirect(url.toString());
      return;
    }
    res.status(400).type("text").send("Unknown decision.");
  }

  /**
   * Store the pending sign-in and send the browser to Xero. Runs only once the
   * user has approved this client, so the state only ever exists for an approved
   * request, and the state cookie is set on this same response, immediately
   * before the redirect.
   */
  private redirectToXero(
    clientId: string,
    params: AuthorizationParams,
    res: Response,
  ): void {
    const xeroVerifier = base64url(randomBytes(32));
    const xeroChallenge = base64url(
      createHash("sha256").update(xeroVerifier).digest(),
    );
    const state = randomTokenString();

    this.pendingState.set(state, {
      claudeClientId: clientId,
      claudeRedirectUri: params.redirectUri,
      claudeCodeChallenge: params.codeChallenge,
      claudeState: params.state,
      claudeScopes: params.scopes,
      xeroVerifier,
      createdAt: Date.now(),
    });

    const xeroUrl = new URL(XERO_AUTHORIZE_URL);
    xeroUrl.searchParams.set("response_type", "code");
    xeroUrl.searchParams.set("client_id", this.config.xeroClientId);
    xeroUrl.searchParams.set("redirect_uri", this.config.callbackUrl);
    xeroUrl.searchParams.set("scope", this.xeroScopes.join(" "));
    xeroUrl.searchParams.set("state", state);
    xeroUrl.searchParams.set("code_challenge", xeroChallenge);
    xeroUrl.searchParams.set("code_challenge_method", "S256");

    setStateCookie(res, state);
    res.redirect(xeroUrl.toString());
  }

  async challengeForAuthorizationCode(
    _client: OAuthClientInformationFull,
    authorizationCode: string,
  ): Promise<string> {
    const issued = this.issuedCodes.get(authorizationCode);
    if (!issued) throw new Error("invalid_grant");
    return issued.codeChallenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    _codeVerifier?: string,
    redirectUri?: string,
  ): Promise<OAuthTokens> {
    const issued = this.issuedCodes.get(authorizationCode);
    if (!issued) throw new Error("invalid_grant");
    // Delete first so any concurrent re-use lands on the !issued branch and is
    // rejected, instead of relying on a `consumed` flag that lives in the map.
    this.issuedCodes.delete(authorizationCode);
    if (Date.now() - issued.createdAt > CODE_TTL_MS) {
      throw new Error("invalid_grant");
    }
    if (!constantTimeEqual(issued.clientId, client.client_id)) {
      throw new Error("invalid_grant");
    }
    if (redirectUri && !constantTimeEqual(issued.redirectUri, redirectUri)) {
      throw new Error("invalid_grant");
    }

    return this.issueTokens(client.client_id, issued.sub, issued.name, issued.roEmailHash);
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
  ): Promise<OAuthTokens> {
    let payload: jwt.JwtPayload;
    try {
      payload = jwt.verify(refreshToken, this.config.jwtSecret, {
        algorithms: JWT_ALGORITHMS,
        issuer: ISSUER,
        audience: AUDIENCE,
      }) as jwt.JwtPayload;
    } catch {
      throw new Error("invalid_grant");
    }
    if (payload.typ !== "refresh") throw new Error("invalid_grant");
    if (typeof payload.sub !== "string" || !isValidSub(payload.sub)) {
      throw new Error("invalid_grant");
    }
    if (!this.modeClaimMatches(payload)) {
      throw new InvalidGrantError("Refresh token was issued by a different service");
    }
    if (this.revocation) {
      let verdict;
      try {
        verdict = await this.revocation.check(payload.sub, payload.iat);
      } catch (e) {
        // Fail closed: a refresh we can't check is a refresh we don't grant.
        console.error("[oauth] exchangeRefreshToken: revocation check failed", {
          sub: payload.sub,
          error: (e as Error).message,
        });
        throw new ServerError("Could not confirm this sign-in is still valid; try again shortly");
      }
      if (verdict === "revoked") {
        console.error("[oauth] exchangeRefreshToken: refused revoked token", { sub: payload.sub });
        throw new InvalidGrantError("Refresh token has been revoked");
      }
    }
    if (!this.stillAllowedReadOnly(payload)) {
      console.error("[oauth] exchangeRefreshToken: refused, no longer on the read-only allowlist", { sub: payload.sub });
      throw new InvalidGrantError("This Xero user is no longer allowed to use the read-only service");
    }
    const name = typeof payload.name === "string" ? payload.name : "Unknown user";
    const roEmailHash = typeof payload.ro_email_sha256 === "string" ? payload.ro_email_sha256 : undefined;
    return this.issueTokens(client.client_id, payload.sub, name, roEmailHash);
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    let payload: jwt.JwtPayload;
    try {
      payload = jwt.verify(token, this.config.jwtSecret, {
        algorithms: JWT_ALGORITHMS,
        issuer: ISSUER,
        audience: AUDIENCE,
      }) as jwt.JwtPayload;
    } catch (e) {
      const msg = (e as Error).message ?? "verify failed";
      console.error("[oauth] verifyAccessToken: jwt.verify rejected:", msg);
      throw new InvalidTokenError(`Invalid bearer token: ${msg}`);
    }
    if (payload.typ !== "access") {
      console.error("[oauth] verifyAccessToken: wrong typ:", payload.typ);
      throw new InvalidTokenError("Wrong token type (expected access)");
    }
    if (typeof payload.sub !== "string" || !isValidSub(payload.sub)) {
      console.error("[oauth] verifyAccessToken: bad sub:", payload.sub);
      throw new InvalidTokenError("Token sub is missing or malformed");
    }
    if (typeof payload.exp !== "number") {
      console.error("[oauth] verifyAccessToken: missing exp claim");
      throw new InvalidTokenError("Token has no exp claim");
    }
    if (!this.modeClaimMatches(payload)) {
      console.error("[oauth] verifyAccessToken: mode claim mismatch", { mode: this.mode });
      throw new InvalidTokenError("Token was issued by a different service");
    }
    if (!this.stillAllowedReadOnly(payload)) {
      console.error("[oauth] verifyAccessToken: refused, no longer on the read-only allowlist", { sub: payload.sub });
      throw new InvalidTokenError("This Xero user is no longer allowed to use the read-only service");
    }
    if (this.revocation) {
      let verdict;
      try {
        verdict = await this.revocation.check(payload.sub, payload.iat);
      } catch (e) {
        // Fail closed (500, not 401): a 401 would send the client to refresh,
        // which is refused for the same reason. Nothing useful is lost: if
        // Secret Manager is down, the child cannot read the user's Xero refresh
        // token either.
        console.error("[oauth] verifyAccessToken: revocation check failed", {
          sub: payload.sub,
          error: (e as Error).message,
        });
        throw new ServerError("Could not confirm this token is still valid; try again shortly");
      }
      if (verdict === "revoked") {
        console.error("[oauth] verifyAccessToken: refused revoked token", { sub: payload.sub });
        throw new InvalidTokenError("Token has been revoked");
      }
    }
    return {
      token,
      clientId: typeof payload.client_id === "string" ? payload.client_id : "",
      scopes: [],
      expiresAt: payload.exp,
      extra: {
        sub: payload.sub,
        name: typeof payload.name === "string" ? payload.name : "Unknown user",
      },
    };
  }

  /**
   * Read-only mode re-checks the allowlist on every refresh and every /mcp call, not only at
   * sign-in, so removing a user from it by pull request ends their access on the next deploy
   * (within the access token's lifetime at most). The token's xero_userid must still be listed,
   * or, for a user admitted by a verified email, that email (carried as a hash) must still be.
   * The full server has no allowlist and always passes.
   */
  private stillAllowedReadOnly(payload: jwt.JwtPayload): boolean {
    if (this.mode !== "ro") return true;
    if (typeof payload.sub === "string" && this.allowedUserIds.has(payload.sub)) return true;
    const hash = payload.ro_email_sha256;
    return typeof hash === "string" && this.allowedEmailHashes.has(hash);
  }

  /**
   * A read-only server accepts only tokens carrying `mode: "ro"`; the full
   * server accepts only tokens with no `mode` at all. The services already sign
   * with different keys, so this is defence in depth against a key mix-up.
   */
  private modeClaimMatches(payload: jwt.JwtPayload): boolean {
    if (this.mode === "ro") return payload.mode === READ_ONLY_MODE_CLAIM;
    return !("mode" in payload);
  }

  /**
   * Called by the `/callback` route after Xero redirects the user back.
   * Exchanges Xero's code for tokens, identifies the user via userinfo,
   * persists the refresh token in Secret Manager, mints our auth code,
   * and returns the URL we should redirect the user to (Claude's redirect).
   *
   * `stateCookie` is the state cookie set when this browser was sent to Xero; it
   * must match `state`, so a callback only completes in the browser that
   * approved the client.
   */
  async handleXeroCallback(
    state: string,
    code: string | undefined,
    errorParam?: string,
    stateCookie?: string,
  ): Promise<string> {
    const pending = this.pendingState.get(state);
    if (!pending) throw new Error("Unknown state");
    this.pendingState.delete(state);
    if (Date.now() - pending.createdAt > STATE_TTL_MS) {
      throw new Error("Expired state");
    }
    if (!stateCookie || !safeEqual(stateCookie, state)) {
      throw new Error(
        "This sign-in was not started in this browser. Start connecting again from your client.",
      );
    }

    if (errorParam) {
      const url = new URL(pending.claudeRedirectUri);
      url.searchParams.set("error", errorParam);
      if (pending.claudeState) url.searchParams.set("state", pending.claudeState);
      return url.toString();
    }
    if (!code) throw new Error("Missing code from Xero");

    // Exchange Xero code for tokens
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.config.callbackUrl,
      code_verifier: pending.xeroVerifier,
    });
    const basicCreds = Buffer.from(
      `${this.config.xeroClientId}:${this.config.xeroClientSecret}`,
    ).toString("base64");
    const tokenResp = await this.fetchImpl(XERO_TOKEN_URL, {
      method: "POST",
      headers: {
        Authorization: `Basic ${basicCreds}`,
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: body.toString(),
    });
    if (!tokenResp.ok) {
      const text = await tokenResp.text();
      throw new Error(`Xero token exchange failed (${tokenResp.status}): ${text}`);
    }
    const tokens = (await tokenResp.json()) as {
      access_token: string;
      refresh_token: string;
      scope?: unknown;
    };
    if (!tokens.access_token || !tokens.refresh_token) {
      throw new Error("Xero token response missing access_token or refresh_token");
    }

    // Read-only: refuse a grant wider than what we asked for, before anything
    // is stored or issued. A grant we can't read the scopes of is refused too.
    if (this.mode === "ro") {
      const granted = grantedXeroScopes(tokens);
      if (!granted) {
        throw new SignInRefusedError(
          "Sign-in refused: Xero did not say which scopes it granted, so this read-only service cannot confirm the connection is read-only.",
        );
      }
      const allowed = new Set(this.xeroScopes);
      const extra = granted.filter((s) => !allowed.has(s));
      if (extra.length > 0) {
        console.error("[oauth] read-only sign-in refused: extra scopes granted", { extra });
        throw new SignInRefusedError(
          `Sign-in refused: Xero granted scopes this read-only service does not accept (${extra.join(", ")}). Nothing was stored.`,
        );
      }
    }

    // Resolve the user identity (xero_userid is the stable per-user UUID)
    const uiResp = await this.fetchImpl(XERO_USERINFO_URL, {
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    if (!uiResp.ok) throw new Error("Xero /connect/userinfo failed");
    const userinfo = (await uiResp.json()) as {
      xero_userid?: string;
      sub?: string;
      given_name?: string;
      family_name?: string;
      name?: string;
      preferred_username?: string;
      email?: string;
      email_verified?: boolean | string;
    };
    const sub = userinfo.xero_userid ?? userinfo.sub;
    if (!sub || !isValidSub(sub)) {
      throw new Error("Xero userinfo did not return a valid xero_userid/sub");
    }

    if (this.mode === "ro" && !this.isAllowedReadOnlyUser(sub, userinfo)) {
      // Fails closed, and says exactly who was refused, on the page and in the log: that is
      // how a new user is admitted. Their first Connect is refused, and an operator pins the
      // xero_userid shown here in READ_ONLY_ALLOWED_XERO_USER_IDS by pull request. The email
      // is printed as Xero reported it, so the operator can tell who the id belongs to; it is
      // never trusted unless Xero says it is verified.
      const email = displayableEmail(userinfo.email);
      const verified = userinfo.email_verified === true ? "verified" : "not verified by Xero";
      console.error("[oauth] read-only sign-in refused: not on the allowlist", {
        xero_userid: sub,
        email,
        email_verified: userinfo.email_verified ?? null,
      });
      throw new SignInRefusedError(
        [
          "Sign-in refused: this Xero user is not allowed to use the read-only service. Nothing was stored.",
          "",
          `Xero user id: ${sub}`,
          `Email: ${email} (${verified})`,
          "",
          "To allow this user, an operator adds the Xero user id above to ro_allowed_xero_user_ids in infra/variables.tf by pull request.",
        ].join("\n"),
      );
    }

    const name = resolveDisplayName(userinfo);
    // Admitted by email, not id: carry the email's hash so refresh and /mcp can re-check it.
    const roEmailHash =
      this.mode === "ro" && !this.allowedUserIds.has(sub) && typeof userinfo.email === "string"
        ? emailHash(userinfo.email)
        : undefined;

    await this.persistXeroRefreshToken(sub, tokens.refresh_token);

    // Mint our auth code for Claude
    const ourCode = randomTokenString();
    this.issuedCodes.set(ourCode, {
      clientId: pending.claudeClientId,
      sub,
      name,
      codeChallenge: pending.claudeCodeChallenge,
      redirectUri: pending.claudeRedirectUri,
      scopes: pending.claudeScopes,
      roEmailHash,
      createdAt: Date.now(),
    });

    const redirect = new URL(pending.claudeRedirectUri);
    redirect.searchParams.set("code", ourCode);
    if (pending.claudeState) redirect.searchParams.set("state", pending.claudeState);
    return redirect.toString();
  }

  /**
   * Fails closed. The primary gate is READ_ONLY_ALLOWED_XERO_USER_IDS: the
   * xero_userid is assigned by Xero and can't be chosen by whoever signs in.
   * READ_ONLY_ALLOWED_EMAILS matches only when Xero's userinfo says, as the
   * boolean `true`, that the email is verified; a missing, false or string
   * value never matches, because anyone can create a Xero login with any
   * address. Both lists empty: nobody.
   */
  private isAllowedReadOnlyUser(
    sub: string,
    userinfo: { email?: string; email_verified?: boolean | string },
  ): boolean {
    if (this.allowedUserIds.has(sub)) return true;
    if (userinfo.email_verified !== true) return false;
    const email = userinfo.email?.trim().toLowerCase();
    if (!email) return false;
    return this.allowedEmails.has(email);
  }

  private async persistXeroRefreshToken(
    sub: string,
    refreshToken: string,
  ): Promise<void> {
    const secretId = `${this.refreshTokenPrefix}${sub}`;
    const parent = `projects/${this.config.projectId}`;
    const secretName = `${parent}/secrets/${secretId}`;
    try {
      await this.config.secretManager.createSecret({
        parent,
        secretId,
        secret: { replication: { automatic: {} } },
      });
    } catch (e) {
      const msg = (e as Error).message ?? "";
      if (!/already exists/i.test(msg) && !/6 ALREADY_EXISTS/.test(msg)) {
        throw e;
      }
    }
    const [created] = await this.config.secretManager.addSecretVersion({
      parent: secretName,
      payload: { data: Buffer.from(refreshToken, "utf8") },
    });

    // Retire the versions this connect just superseded. Every reconnect lands a new
    // version here and this path had no cleanup at all, so each one was a permanent
    // monthly charge. Best effort and not awaited into the failure path: a connect that
    // already stored its token must report success even if cleanup fails.
    void destroySupersededVersions(
      this.config.secretManager,
      secretName,
      created.name ?? null,
    ).catch((e) =>
      console.error("[oauth] persistXeroRefreshToken: cleanup failed", e),
    );
  }

  private issueTokens(
    clientId: string,
    sub: string,
    name: string,
    roEmailHash?: string,
  ): OAuthTokens {
    const now = Math.floor(Date.now() / 1000);
    const modeClaim =
      this.mode === "ro"
        ? { mode: READ_ONLY_MODE_CLAIM, ...(roEmailHash ? { ro_email_sha256: roEmailHash } : {}) }
        : {};
    const accessToken = jwt.sign(
      {
        sub,
        name,
        typ: "access",
        client_id: clientId,
        ...modeClaim,
        iat: now,
        exp: now + ACCESS_TOKEN_TTL_SEC,
      },
      this.config.jwtSecret,
      { algorithm: "HS256", issuer: ISSUER, audience: AUDIENCE },
    );
    const refreshToken = jwt.sign(
      {
        sub,
        name,
        typ: "refresh",
        client_id: clientId,
        ...modeClaim,
        iat: now,
        exp: now + REFRESH_TOKEN_TTL_SEC,
      },
      this.config.jwtSecret,
      { algorithm: "HS256", issuer: ISSUER, audience: AUDIENCE },
    );
    return {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL_SEC,
      refresh_token: refreshToken,
      scope: "",
    };
  }

  private evictExpired(): void {
    const now = Date.now();
    for (const [k, v] of this.issuedCodes) {
      if (now - v.createdAt > CODE_TTL_MS) this.issuedCodes.delete(k);
    }
    for (const [k, v] of this.pendingState) {
      if (now - v.createdAt > STATE_TTL_MS) this.pendingState.delete(k);
    }
    for (const [k, v] of this.pendingConsent) {
      if (now - v.createdAt > CONSENT_TTL_MS) this.pendingConsent.delete(k);
    }
  }
}

export function createXeroCallbackRouter(
  provider: XeroChainedOAuthProvider,
): Router {
  const router = Router();
  router.post("/consent", (req: Request, res: Response) => {
    provider.handleConsentDecision(req, res);
  });
  router.get("/callback", async (req: Request, res: Response) => {
    const stateRaw = req.query.state;
    const codeRaw = req.query.code;
    const errorRaw = req.query.error;
    if (typeof stateRaw !== "string") {
      res.status(400).send("Missing state");
      return;
    }
    const stateCookie = readCookies(req)[STATE_COOKIE];
    // Single use: the cookie goes whatever the outcome.
    clearCookie(res, STATE_COOKIE);
    try {
      const redirect = await provider.handleXeroCallback(
        stateRaw,
        typeof codeRaw === "string" ? codeRaw : undefined,
        typeof errorRaw === "string" ? errorRaw : undefined,
        stateCookie,
      );
      res.redirect(redirect);
    } catch (e) {
      if (e instanceof SignInRefusedError) {
        // text/plain + nosniff: the message can carry the email Xero reported, which the
        // person signing in controls; it must never be rendered as HTML.
        res.setHeader("Cache-Control", "no-store");
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.status(403).type("text/plain; charset=utf-8").send(e.message);
        return;
      }
      const msg = (e as Error).message ?? "callback failed";
      res.status(400).json({
        error: "invalid_request",
        error_description: msg,
      });
    }
  });
  return router;
}

export function buildMcpAuthRouter(
  provider: XeroChainedOAuthProvider,
  issuerUrl: URL,
  resourceServerUrl: URL,
): RequestHandler {
  return mcpAuthRouter({
    provider,
    issuerUrl,
    resourceServerUrl,
    scopesSupported: ["xero"],
  });
}
