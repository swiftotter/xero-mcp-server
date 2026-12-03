/**
 * The server's own consent step, shown at /authorize before we send anyone to
 * Xero (MCP security best practices, "Confused Deputy Problem":
 * https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices).
 *
 * Why it exists: every MCP client that registers here is sent to Xero under our
 * one Xero app. Xero remembers that a user already approved our app and may not
 * ask again, so without a page of our own a malicious client could start a
 * sign-in and receive a code for the user's Xero data without the user ever
 * seeing which client asked. This page names the client and where the code
 * goes, and the user approves or denies it.
 *
 * What this file provides:
 *  - a signed, HttpOnly, Secure, SameSite=Lax `__Host-` cookie remembering which
 *    (client_id, redirect_uri) pairs the user approved, so a repeat sign-in from
 *    the same client skips the page;
 *  - a CSRF cookie bound to the server-side pending consent, checked on POST;
 *  - a state cookie set immediately before the redirect to Xero and checked at
 *    /callback, so a callback only completes in the browser that consented;
 *  - the page itself, with clickjacking protection.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Request, Response } from "express";

export const CONSENT_COOKIE = "__Host-xero-mcp-consent";
export const CSRF_COOKIE = "__Host-xero-mcp-csrf";
export const STATE_COOKIE = "__Host-xero-mcp-state";

const CONSENT_MAX_AGE_SEC = 30 * 24 * 3600;
const CSRF_MAX_AGE_SEC = 10 * 60;
const STATE_MAX_AGE_SEC = 10 * 60;
const MAX_REMEMBERED_CLIENTS = 20;

function b64url(buf: Buffer): string {
  return buf.toString("base64url");
}

export function randomToken(): string {
  return b64url(randomBytes(32));
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

/**
 * The consent-cookie key, derived from the JWT signing secret so no new secret
 * has to be deployed. The two services have different signing secrets, so a
 * cookie from one never verifies on the other.
 */
export function deriveConsentKey(jwtSecret: string): Buffer {
  return createHmac("sha256", jwtSecret).update("xero-mcp consent cookie v1").digest();
}

/** Parse the Cookie header without a dependency. Later duplicates are ignored. */
export function readCookies(req: Request | undefined): Record<string, string> {
  const header = req?.headers?.cookie;
  const out: Record<string, string> = {};
  if (typeof header !== "string") return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    if (!name || name in out) continue;
    try {
      out[name] = decodeURIComponent(part.slice(eq + 1).trim());
    } catch {
      // A malformed value is treated as absent.
    }
  }
  return out;
}

function cookieHeader(name: string, value: string, maxAgeSec: number): string {
  // __Host- requires Secure, Path=/ and no Domain.
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; Secure; SameSite=Lax`;
}

export function appendCookie(res: Response, name: string, value: string, maxAgeSec: number): void {
  res.append("Set-Cookie", cookieHeader(name, value, maxAgeSec));
}

export function clearCookie(res: Response, name: string): void {
  res.append("Set-Cookie", cookieHeader(name, "", 0));
}

/** One remembered approval: a client_id bound to the exact redirect_uri it was approved for. */
export function consentEntry(clientId: string, redirectUri: string): string {
  return sha256Hex(`${clientId}\n${redirectUri}`).slice(0, 32);
}

type ConsentPayload = { e: number; a: string[] };

export function signConsentCookie(key: Buffer, payload: ConsentPayload): string {
  const body = b64url(Buffer.from(JSON.stringify(payload), "utf8"));
  const sig = b64url(createHmac("sha256", key).update(`v1.${body}`).digest());
  return `v1.${body}.${sig}`;
}

/** The approvals in a consent cookie, or [] if it is missing, expired, or not ours. */
export function readConsentCookie(key: Buffer, value: string | undefined, nowSec: number): string[] {
  if (!value) return [];
  const parts = value.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return [];
  const expected = b64url(createHmac("sha256", key).update(`v1.${parts[1]}`).digest());
  if (!safeEqual(expected, parts[2])) return [];
  let payload: ConsentPayload;
  try {
    payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as ConsentPayload;
  } catch {
    return [];
  }
  if (typeof payload?.e !== "number" || payload.e <= nowSec || !Array.isArray(payload.a)) return [];
  return payload.a.filter((x) => typeof x === "string").slice(0, MAX_REMEMBERED_CLIENTS);
}

export function hasConsent(
  key: Buffer,
  req: Request | undefined,
  clientId: string,
  redirectUri: string,
  nowSec: number,
): boolean {
  const entries = readConsentCookie(key, readCookies(req)[CONSENT_COOKIE], nowSec);
  const wanted = consentEntry(clientId, redirectUri);
  return entries.some((e) => safeEqual(e, wanted));
}

/** Add this client to the consent cookie (most recent first, capped). */
export function rememberConsent(
  key: Buffer,
  req: Request,
  res: Response,
  clientId: string,
  redirectUri: string,
  nowSec: number,
): void {
  const existing = readConsentCookie(key, readCookies(req)[CONSENT_COOKIE], nowSec);
  const entry = consentEntry(clientId, redirectUri);
  const entries = [entry, ...existing.filter((e) => e !== entry)].slice(0, MAX_REMEMBERED_CLIENTS);
  appendCookie(
    res,
    CONSENT_COOKIE,
    signConsentCookie(key, { e: nowSec + CONSENT_MAX_AGE_SEC, a: entries }),
    CONSENT_MAX_AGE_SEC,
  );
}

export function setCsrfCookie(res: Response, token: string): void {
  appendCookie(res, CSRF_COOKIE, token, CSRF_MAX_AGE_SEC);
}

export function setStateCookie(res: Response, state: string): void {
  appendCookie(res, STATE_COOKIE, state, STATE_MAX_AGE_SEC);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export type ConsentPageInput = {
  serviceName: string;
  clientId: string;
  clientName?: string;
  clientRegistered: boolean;
  redirectUri: string;
  xeroScopes: readonly string[];
  consentId: string;
  csrfToken: string;
};

/** Headers every consent response carries: no framing, no caching, nothing else loads. */
export function setConsentPageHeaders(res: Response): void {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  );
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Content-Type-Options", "nosniff");
}

export function renderConsentPage(input: ConsentPageInput): string {
  const name = input.clientName?.trim()
    ? escapeHtml(input.clientName.trim())
    : "<em>an unnamed client</em>";
  const registration = input.clientRegistered
    ? ""
    : `<p class="warn">This client's registration is not in this server's memory (the server restarted since it registered), so its name is unknown. Approve only if you just started connecting a client yourself.</p>`;
  const scopes = input.xeroScopes.map((s) => `<li><code>${escapeHtml(s)}</code></li>`).join("");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Allow access to ${escapeHtml(input.serviceName)}?</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1a1a1a;line-height:1.5}
h1{font-size:1.4rem}dt{font-weight:600;margin-top:.75rem}dd{margin:0;word-break:break-all}
code{background:#f3f3f3;padding:.1rem .3rem;border-radius:3px}
.warn{background:#fff4e5;border-left:4px solid #f0a020;padding:.5rem .75rem}
.actions{margin-top:1.5rem;display:flex;gap:1rem}
button{font-size:1rem;padding:.5rem 1.25rem;border-radius:6px;border:1px solid #888;cursor:pointer}
button[value=approve]{background:#13b5ea;border-color:#0e8fb8;color:#fff}
</style>
</head>
<body>
<h1>Allow this client to use ${escapeHtml(input.serviceName)}?</h1>
<p>A client is asking to connect to your Xero data through this server. If you continue, you sign in at Xero and the client receives access with the scopes below.</p>
${registration}
<dl>
<dt>Client</dt><dd>${name}</dd>
<dt>Client ID</dt><dd><code>${escapeHtml(input.clientId)}</code></dd>
<dt>Sends you back to</dt><dd><code>${escapeHtml(input.redirectUri)}</code></dd>
<dt>Xero scopes requested</dt><dd><ul>${scopes}</ul></dd>
</dl>
<p>Deny unless you started this connection yourself and recognise the address it sends you back to.</p>
<form method="post" action="/consent">
<input type="hidden" name="consent_id" value="${escapeHtml(input.consentId)}">
<input type="hidden" name="csrf" value="${escapeHtml(input.csrfToken)}">
<div class="actions">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</div>
</form>
</body>
</html>`;
}
