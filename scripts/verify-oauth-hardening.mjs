#!/usr/bin/env node
// Verifies the OAuth hardening that applies to both the full and the read-only
// service. Run after `npm run build`. Offline: Secret Manager, Xero and the
// per-user child are stubbed (scripts/fixtures/oauth-harness.mjs).
//
// Pass criteria:
//   Consent (MCP security best practices, "Confused Deputy Problem")
//   1. The first /authorize from a client shows our consent page, not a redirect
//      to Xero. The page names the client (name and client_id), the exact
//      redirect_uri and the Xero scopes, cannot be framed, and sets a __Host-
//      CSRF cookie (HttpOnly, Secure, SameSite=Lax).
//   2. Approving sets a signed __Host- consent cookie and the state cookie, and
//      redirects to Xero. A repeat /authorize from the same client with that
//      cookie skips the page.
//   3. The consent cookie is per client and per redirect_uri, and a tampered or
//      foreign-key cookie is ignored.
//   4. Deny redirects to the client with error=access_denied and its state.
//   CSRF
//   5. A POST /consent whose form token doesn't match the CSRF cookie, or with
//      no cookie, gets 403 and no Xero redirect; a consent id can't be replayed.
//   6. /callback refuses a state that doesn't match the browser's state cookie,
//      and stores nothing.
//   Redirect allowlist
//   7. EXTRA_ALLOWED_REDIRECTS parsing accepts exact https URLs and rejects the
//      rest; a listed URI can register and authorize, an unlisted one can't.
//   Mode claim
//   8. A full-mode server refuses access and refresh tokens that carry
//      mode:"ro"; a read-only server refuses tokens without it, even signed with
//      the same key; each accepts its own.
//   Revocation
//   9. parseNotBefore reads ISO times and epoch seconds/milliseconds and refuses
//      anything else.
//  10. A "not before" later than a token's iat refuses /token refresh (400
//      invalid_grant) and /mcp (401); tokens issued after it work.
//  11. No revocation secret: not revoked. A Secret Manager error fails closed
//      (/mcp 500, /token 500) and is not cached.
//  12. Answers are cached for at most 60 s: one read per user per minute, and a
//      new "not before" takes effect once the cache expires.
//   Algorithm pinning
//  13. Tokens signed HS512 or alg "none" are refused, and every jwt.verify in
//      src/ pins the HS256-only list.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import jwt from "jsonwebtoken";

import {
  LOOPBACK_REDIRECT,
  RevocationChecker,
  authorizeUrl,
  checklist,
  cookieHeader,
  distImport,
  fakeSecretManager,
  fullSignIn,
  grpcError,
  hiddenField,
  pkcePair,
  register,
  req,
  setCookies,
  signInToXeroRedirect,
  startHarness,
} from "./fixtures/oauth-harness.mjs";

const { parseExtraAllowedRedirects } = await distImport("oauth-server.js");
const { parseNotBefore } = await distImport("revocation.js");
const { deriveConsentKey, readConsentCookie } = await distImport("consent.js");

const c = checklist();
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SECRET = "harness-jwt-secret-0123456789"; // gitleaks:allow (test fixture, not a credential)

function sign(payload, opts = {}) {
  return jwt.sign(payload, SECRET, {
    algorithm: "HS256",
    issuer: "xero-mcp-server",
    audience: "xero-mcp-server",
    ...opts,
  });
}
const nowSec = () => Math.floor(Date.now() / 1000);

async function mcpCall(base, token) {
  return req(`${base}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "whoami", arguments: {} } }),
  });
}

async function refresh(base, clientId, refreshToken) {
  return req(`${base}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: clientId }).toString(),
  });
}

// ---------------------------------------------------------------- consent + CSRF
{
  const h = await startHarness({ revocation: null });
  try {
    const { body } = await register(h.base, LOOPBACK_REDIRECT, "Harness <Client>");
    const clientId = body.client_id;
    const { challenge } = pkcePair();

    const first = await req(authorizeUrl(h.base, clientId, challenge));
    const html = await first.text();
    const cookies = setCookies(first);
    c.assert(first.status === 200 && !first.headers.get("location"), "1. first /authorize shows the consent page, not a Xero redirect", `${first.status}`);
    c.assert(html.includes(clientId), "1. consent page shows the client_id");
    c.assert(html.includes("Harness &lt;Client&gt;") && !html.includes("Harness <Client>"), "1. consent page shows the client name, HTML-escaped");
    c.assert(html.includes(LOOPBACK_REDIRECT), "1. consent page shows the exact redirect_uri");
    c.assert(html.includes("accounting.invoices"), "1. consent page lists the Xero scopes");
    c.assert(/frame-ancestors 'none'/.test(first.headers.get("content-security-policy") ?? "") && first.headers.get("x-frame-options") === "DENY", "1. consent page cannot be framed (CSP frame-ancestors + X-Frame-Options)");
    const csrfRaw = cookies["__Host-xero-mcp-csrf"]?.raw ?? "";
    c.assert(/HttpOnly/.test(csrfRaw) && /Secure/.test(csrfRaw) && /SameSite=Lax/.test(csrfRaw) && /Path=\//.test(csrfRaw), "1. CSRF cookie is __Host-, HttpOnly, Secure, SameSite=Lax", csrfRaw);
    c.assert(h.provider["pendingState"].size === 0, "1. no OAuth state exists before the user approves");

    // 5. CSRF failures.
    const consentId = hiddenField(html, "consent_id");
    const csrf = hiddenField(html, "csrf");
    const wrongToken = await req(`${h.base}/consent`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookieHeader(cookies) },
      body: new URLSearchParams({ consent_id: consentId, csrf: "not-the-token", decision: "approve" }).toString(),
    });
    c.assert(wrongToken.status === 403 && !wrongToken.headers.get("location"), "5. CSRF: a form token that doesn't match the cookie gets 403, no redirect", `${wrongToken.status}`);
    const replay = await req(`${h.base}/consent`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookieHeader(cookies) },
      body: new URLSearchParams({ consent_id: consentId, csrf, decision: "approve" }).toString(),
    });
    c.assert(replay.status === 400 && !replay.headers.get("location"), "5. CSRF: a consent id can't be used twice", `${replay.status}`);

    const again = await req(authorizeUrl(h.base, clientId, challenge));
    const againHtml = await again.text();
    const noCookie = await req(`${h.base}/consent`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        consent_id: hiddenField(againHtml, "consent_id"),
        csrf: hiddenField(againHtml, "csrf"),
        decision: "approve",
      }).toString(),
    });
    c.assert(noCookie.status === 403 && !noCookie.headers.get("location"), "5. CSRF: the right token without the browser's cookie (cross-site POST) gets 403", `${noCookie.status}`);
    c.assert(h.provider["pendingState"].size === 0, "5. failed CSRF checks create no OAuth state");

    // 2. Approve, then skip.
    const { xeroUrl, jar } = await signInToXeroRedirect(h.base, clientId, challenge);
    c.assert(xeroUrl.origin === "https://login.xero.com", "2. approving redirects to Xero");
    const consentRaw = jar["__Host-xero-mcp-consent"]?.raw ?? "";
    c.assert(/HttpOnly/.test(consentRaw) && /Secure/.test(consentRaw) && /SameSite=Lax/.test(consentRaw) && /Path=\//.test(consentRaw), "2. consent cookie is __Host-, HttpOnly, Secure, SameSite=Lax", consentRaw);
    c.assert(jar["__Host-xero-mcp-state"]?.value === xeroUrl.searchParams.get("state"), "2. state cookie set with the redirect to Xero carries the same state");
    const consentOnly = { "__Host-xero-mcp-consent": jar["__Host-xero-mcp-consent"] };
    const repeat = await req(authorizeUrl(h.base, clientId, challenge), { headers: { Cookie: cookieHeader(consentOnly) } });
    c.assert(repeat.status === 302 && (repeat.headers.get("location") ?? "").startsWith("https://login.xero.com/"), "2. a repeat sign-in from the same client skips the consent page", `${repeat.status}`);

    // 3. Per client, per redirect_uri, signed.
    const other = await register(h.base, LOOPBACK_REDIRECT, "Other Client");
    const otherAuth = await req(authorizeUrl(h.base, other.body.client_id, challenge), { headers: { Cookie: cookieHeader(consentOnly) } });
    c.assert(otherAuth.status === 200, "3. another client's sign-in still gets the consent page", `${otherAuth.status}`);
    const otherPort = "http://127.0.0.1:10/callback";
    const portClient = await register(h.base, otherPort, "Port Client");
    const portAuth = await req(authorizeUrl(h.base, portClient.body.client_id, challenge, otherPort), { headers: { Cookie: cookieHeader(consentOnly) } });
    c.assert(portAuth.status === 200, "3. consent is bound to the redirect_uri as well as the client", `${portAuth.status}`);
    const value = consentOnly["__Host-xero-mcp-consent"].value;
    const tampered = value.slice(0, -2) + (value.endsWith("A") ? "BB" : "AA");
    const tamperedAuth = await req(authorizeUrl(h.base, clientId, challenge), { headers: { Cookie: `__Host-xero-mcp-consent=${encodeURIComponent(tampered)}` } });
    c.assert(tamperedAuth.status === 200, "3. a tampered consent cookie is ignored", `${tamperedAuth.status}`);
    const ownKey = deriveConsentKey("harness-jwt-secret-0123456789");
    const otherKey = deriveConsentKey("a-different-signing-secret-xyz");
    const t = Math.floor(Date.now() / 1000);
    c.assert(readConsentCookie(ownKey, value, t).length === 1 && readConsentCookie(otherKey, value, t).length === 0, "3. a consent cookie only verifies under the issuing service's key");
    c.assert(readConsentCookie(ownKey, value, t + 31 * 24 * 3600).length === 0, "3. a consent cookie expires after 30 days");

    // 4. Deny.
    const denyPage = await req(authorizeUrl(h.base, clientId, challenge, LOOPBACK_REDIRECT, "deny-state"));
    const denyHtml = await denyPage.text();
    const deny = await req(`${h.base}/consent`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookieHeader(setCookies(denyPage)) },
      body: new URLSearchParams({ consent_id: hiddenField(denyHtml, "consent_id"), csrf: hiddenField(denyHtml, "csrf"), decision: "deny" }).toString(),
    });
    const denyTo = new URL(deny.headers.get("location") ?? "http://invalid/");
    c.assert(deny.status === 302 && `${denyTo.origin}${denyTo.pathname}` === LOOPBACK_REDIRECT && denyTo.searchParams.get("error") === "access_denied" && denyTo.searchParams.get("state") === "deny-state", "4. deny returns access_denied and the client's state to the client", deny.headers.get("location"));

    // 6. State cookie at /callback.
    const { state } = await signInToXeroRedirect(h.base, clientId, challenge, { ...consentOnly });
    const writesBefore = h.sm.writes.length;
    const noState = await req(`${h.base}/callback?state=${encodeURIComponent(state)}&code=x`);
    c.assert(noState.status === 400 && h.sm.writes.length === writesBefore && h.xero.calls.length === 0, "6. /callback without the browser's state cookie is refused before Xero is called or anything stored", `${noState.status}`);
  } finally {
    await h.close();
  }
}

// ---------------------------------------------------------------- redirect allowlist
{
  const ok = parseExtraAllowedRedirects(" https://console.anthropic.com/oauth/callback , https://example.org/cb ");
  c.assert(ok.length === 2 && ok[0] === "https://console.anthropic.com/oauth/callback", "7. EXTRA_ALLOWED_REDIRECTS parses a comma-separated list", JSON.stringify(ok));
  c.assert(parseExtraAllowedRedirects("").length === 0 && parseExtraAllowedRedirects(undefined).length === 0, "7. empty EXTRA_ALLOWED_REDIRECTS adds nothing");
  for (const bad of ["http://example.org/cb", "https://example.org/cb#frag", "https://user:pw@example.org/cb", "not a url"]) {
    let threw = false;
    try {
      parseExtraAllowedRedirects(bad);
    } catch {
      threw = true;
    }
    c.assert(threw, `7. EXTRA_ALLOWED_REDIRECTS rejects ${bad}`);
  }
  const extra = "https://vault.example.com/oauth/callback";
  const plain = await startHarness({ revocation: null });
  const withExtra = await startHarness({ revocation: null, extraAllowedRedirects: [extra] });
  try {
    const refused = await register(plain.base, extra);
    c.assert(refused.status >= 400, "7. without the env, an unlisted https redirect can't register", `${refused.status}`);
    const accepted = await register(withExtra.base, extra);
    c.assert(accepted.status === 201, "7. with the env, the listed redirect registers", `${accepted.status}`);
    const stillRefused = await register(withExtra.base, "https://vault.example.com/oauth/other");
    c.assert(stillRefused.status >= 400, "7. matching is exact: a different path on the same host is refused", `${stillRefused.status}`);
    const page = await req(authorizeUrl(withExtra.base, accepted.body.client_id, pkcePair().challenge, extra));
    c.assert(page.status === 200, "7. a listed redirect reaches the consent page", `${page.status}`);
    const synthesized = withExtra.provider.clientsStore.getClient("unknown-client-after-restart");
    c.assert(synthesized.redirect_uris.includes(extra) && synthesized.redirect_uris.includes("https://claude.ai/api/mcp/auth_callback"), "7. a client re-created after a restart gets the Claude callbacks plus the listed ones");
    const claude = await register(plain.base, "https://claude.ai/api/mcp/auth_callback");
    c.assert(claude.status === 201, "7. the Claude callbacks stay allowed", `${claude.status}`);
  } finally {
    await plain.close();
    await withExtra.close();
  }
}

// ---------------------------------------------------------------- mode claim
{
  const full = await startHarness({ revocation: null, mode: "full" });
  const ro = await startHarness({
    revocation: null,
    mode: "ro",
    readOnlyAllowlist: { xeroUserIds: ["user-1"], emails: [] },
  });
  try {
    const base = { sub: "user-1", name: "U", client_id: "c" };
    const fullAccess = sign({ ...base, typ: "access" }, { expiresIn: "5m" });
    const roAccess = sign({ ...base, typ: "access", mode: "ro" }, { expiresIn: "5m" });
    const fullRefresh = sign({ ...base, typ: "refresh" }, { expiresIn: "5m" });
    const roRefresh = sign({ ...base, typ: "refresh", mode: "ro" }, { expiresIn: "5m" });
    const rejects = async (p) => p.then(() => false, () => true);

    c.assert(!(await rejects(full.provider.verifyAccessToken(fullAccess))), "8. full server accepts its own access token");
    c.assert(await rejects(full.provider.verifyAccessToken(roAccess)), "8. full server refuses an access token with mode:\"ro\"");
    c.assert(await rejects(full.provider.verifyAccessToken(sign({ ...base, typ: "access", mode: "full" }, { expiresIn: "5m" }))), "8. full server refuses any mode claim at all");
    c.assert(!(await rejects(ro.provider.verifyAccessToken(roAccess))), "8. read-only server accepts its own access token");
    c.assert(await rejects(ro.provider.verifyAccessToken(fullAccess)), "8. read-only server refuses an access token without mode:\"ro\"");
    const client = { client_id: "c" };
    c.assert(await rejects(full.provider.exchangeRefreshToken(client, roRefresh)), "8. full server refuses a read-only refresh token");
    c.assert(await rejects(ro.provider.exchangeRefreshToken(client, fullRefresh)), "8. read-only server refuses a full refresh token");
    const roTokens = await ro.provider.exchangeRefreshToken(client, roRefresh);
    c.assert(jwt.decode(roTokens.access_token).mode === "ro" && jwt.decode(roTokens.refresh_token).mode === "ro", "8. read-only tokens are issued with mode:\"ro\"");
    const fullTokens = await full.provider.exchangeRefreshToken(client, fullRefresh);
    c.assert(!("mode" in jwt.decode(fullTokens.access_token)), "8. full tokens are issued with no mode claim");
  } finally {
    await full.close();
    await ro.close();
  }
}

// ---------------------------------------------------------------- revocation
{
  c.assert(parseNotBefore("2026-12-01T00:00:00Z") === Date.parse("2026-12-01T00:00:00Z") / 1000, "9. parseNotBefore reads an ISO time");
  c.assert(parseNotBefore("1764547200\n") === 1764547200, "9. parseNotBefore reads epoch seconds (trailing newline ok)");
  c.assert(parseNotBefore("1764547200000") === 1764547200, "9. parseNotBefore reads epoch milliseconds");
  let threw = false;
  try {
    parseNotBefore("yesterday");
  } catch {
    threw = true;
  }
  c.assert(threw, "9. parseNotBefore refuses anything else");

  const h = await startHarness({ withMcp: true, revocation: "default" });
  try {
    // A real sign-in, so the tokens are the server's own.
    const signIn = await fullSignIn(h);
    const { access_token, refresh_token } = signIn.tokens;
    const iat = jwt.decode(access_token).iat;

    const ok = await mcpCall(h.base, access_token);
    c.assert(ok.status === 200, "11. no revocation secret: /mcp works", `${ok.status}`);
    const readsAfterFirst = h.sm.reads.length;
    await mcpCall(h.base, access_token);
    c.assert(h.sm.reads.length === readsAfterFirst, "12. a second request within 60 s reads Secret Manager no more", `${h.sm.reads.length - readsAfterFirst} extra reads`);
    c.assert(h.sm.reads.every((n) => n.includes("/secrets/mcp-revoke-xero-user-1/versions/latest")), "10. full mode reads mcp-revoke-xero-<sub>", h.sm.reads[0]);

    // Revoke via a fresh checker so the cache doesn't hide it (cache timing is 12).
    h.provider["revocation"] = new RevocationChecker({ secretManager: h.sm, projectId: "harness-project", prefix: "mcp-revoke-xero-" });
    h.sm.revocations["mcp-revoke-xero-user-1"] = new Date((iat + 1) * 1000).toISOString();
    const revokedMcp = await mcpCall(h.base, access_token);
    c.assert(revokedMcp.status === 401, "10. a token issued before the user's not-before is refused at /mcp (401)", `${revokedMcp.status}`);
    const revokedRefresh = await refresh(h.base, signIn.clientId, refresh_token);
    const rrBody = await revokedRefresh.json().catch(() => ({}));
    c.assert(revokedRefresh.status === 400 && rrBody.error === "invalid_grant", "10. its refresh token is refused at /token (400 invalid_grant)", `${revokedRefresh.status} ${JSON.stringify(rrBody)}`);
    const fresh = sign({ sub: "user-1", name: "U", typ: "access", client_id: "c", iat: iat + 5 }, { expiresIn: "5m" });
    c.assert((await mcpCall(h.base, fresh)).status === 200, "10. a token issued after the not-before works");

    // 11. Fail closed on a Secret Manager error, and don't cache it.
    h.provider["revocation"] = new RevocationChecker({ secretManager: h.sm, projectId: "harness-project", prefix: "mcp-revoke-xero-" });
    h.sm.revocations["mcp-revoke-xero-user-1"] = grpcError(7, "PERMISSION_DENIED: denied");
    const errMcp = await mcpCall(h.base, fresh);
    c.assert(errMcp.status === 500, "11. a Secret Manager error refuses /mcp (fail closed, 500)", `${errMcp.status}`);
    const errRefresh = await refresh(h.base, signIn.clientId, sign({ sub: "user-1", name: "U", typ: "refresh", client_id: "c", iat: iat + 5 }, { expiresIn: "5m" }));
    c.assert(errRefresh.status === 500, "11. a Secret Manager error refuses /token refresh (fail closed)", `${errRefresh.status}`);
    delete h.sm.revocations["mcp-revoke-xero-user-1"];
    c.assert((await mcpCall(h.base, fresh)).status === 200, "11. the error was not cached: the next request reads again and succeeds");
    h.sm.revocations["mcp-revoke-xero-user-1"] = "not a time";
    h.provider["revocation"] = new RevocationChecker({ secretManager: h.sm, projectId: "harness-project", prefix: "mcp-revoke-xero-" });
    c.assert((await mcpCall(h.base, fresh)).status === 500, "11. an unreadable not-before fails closed");
  } finally {
    await h.close();
  }

  // 12. Cache bound, with a fake clock.
  let now = 1_000_000;
  const sm = fakeSecretManager();
  const checker = new RevocationChecker({ secretManager: sm, projectId: "p", prefix: "mcp-revoke-xero-", ttlMs: 10 * 60_000, now: () => now });
  c.assert((await checker.check("u", 500)) === "ok", "12. not revoked before any secret exists");
  sm.revocations["mcp-revoke-xero-u"] = "1000";
  now += 59_000;
  c.assert((await checker.check("u", 500)) === "ok" && sm.reads.length === 1, "12. within 60 s the cached answer is used (one read)", `${sm.reads.length} reads`);
  now += 2_000;
  c.assert((await checker.check("u", 500)) === "revoked" && sm.reads.length === 2, "12. after 60 s it reads again, even if a longer TTL was asked for", `${sm.reads.length} reads`);
  c.assert((await checker.check("u", 1000)) === "ok", "12. a token issued at the not-before itself is accepted");
  c.assert((await checker.check("u", undefined)) === "revoked", "12. a token with no iat is refused");
  const concurrent = new RevocationChecker({ secretManager: sm, projectId: "p", prefix: "mcp-revoke-xero-" });
  const before = sm.reads.length;
  await Promise.all([concurrent.check("u", 1), concurrent.check("u", 1), concurrent.check("u", 1)]);
  c.assert(sm.reads.length - before === 1, "12. concurrent checks for one user share one read", `${sm.reads.length - before} reads`);
}

// ---------------------------------------------------------------- algorithm pinning
{
  const h = await startHarness({ revocation: null });
  try {
    const p = { sub: "user-1", name: "U", typ: "access", client_id: "c" };
    const hs512 = jwt.sign(p, SECRET, { algorithm: "HS512", issuer: "xero-mcp-server", audience: "xero-mcp-server", expiresIn: "5m" });
    const head = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const body = Buffer.from(JSON.stringify({ ...p, iss: "xero-mcp-server", aud: "xero-mcp-server", iat: nowSec(), exp: nowSec() + 300 })).toString("base64url");
    const none = `${head}.${body}.`;
    const rejects = async (t) => h.provider.verifyAccessToken(t).then(() => false, () => true);
    c.assert(await rejects(hs512), "13. an HS512 token signed with the right key is refused");
    c.assert(await rejects(none), "13. an alg:none token is refused");
  } finally {
    await h.close();
  }
  const files = [];
  const walk = (d) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith(".ts")) files.push(p);
    }
  };
  walk(join(ROOT, "src"));
  const unpinned = [];
  let verifyCount = 0;
  for (const f of files) {
    const src = readFileSync(f, "utf8");
    for (const m of src.matchAll(/jwt\.verify\(([\s\S]*?)\)\s*as/g)) {
      verifyCount++;
      if (!/algorithms:\s*JWT_ALGORITHMS/.test(m[1])) unpinned.push(f);
    }
  }
  const oauth = readFileSync(join(ROOT, "src", "oauth-server.ts"), "utf8");
  c.assert(verifyCount >= 2 && unpinned.length === 0, "13. every jwt.verify in src/ passes algorithms: JWT_ALGORITHMS", `${verifyCount} calls; unpinned in ${unpinned.join(", ")}`);
  c.assert(/const JWT_ALGORITHMS: jwt\.Algorithm\[\] = \["HS256"\];/.test(oauth), "13. JWT_ALGORITHMS is exactly [\"HS256\"]");
}

c.done();
