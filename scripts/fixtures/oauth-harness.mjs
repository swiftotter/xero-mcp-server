// In-process harness for the OAuth server, used by scripts/verify-oauth-hardening.mjs
// and scripts/verify-read-only.mjs. Run after `npm run build`.
//
// Builds the same Express app as src/cloud-run-entrypoint.ts from the BUILT modules,
// with the outside world stubbed:
//   - Secret Manager: an in-memory fake that records every write and serves
//     revocation secrets from a map (or a chosen error);
//   - Xero: `fetchImpl` answers the token and userinfo endpoints from `xero` below;
//   - the per-user child: scripts/fixtures/fake-xero-child.mjs.
// Nothing leaves the machine.

import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, resolve } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import express from "express";

/** The harness's signing key: made per run, so nothing key-shaped is committed. */
export const HARNESS_JWT_SECRET = randomBytes(32).toString("hex");

const __dirname = dirname(fileURLToPath(import.meta.url));
const DIST = resolve(__dirname, "..", "..", "dist");
export const distImport = (rel) => import(pathToFileURL(resolve(DIST, rel)).href);
export const FAKE_CHILD = resolve(__dirname, "fake-xero-child.mjs");

const { XeroChainedOAuthProvider, buildMcpAuthRouter, createXeroCallbackRouter } =
  await distImport("oauth-server.js");
const { buildMcpRouter } = await distImport("mcp-handler.js");
const { RevocationChecker } = await distImport("revocation.js");

export const LOOPBACK_REDIRECT = "http://127.0.0.1:9/callback";

export function grpcError(code, text) {
  const e = new Error(`${code} ${text}`);
  e.code = code;
  return e;
}

/** In-memory Secret Manager. `revocations[secretId]` is a value, or an Error to throw. */
export function fakeSecretManager() {
  const sm = {
    writes: [],
    reads: [],
    revocations: {},
    async createSecret(req) {
      sm.writes.push({ op: "createSecret", secretId: req.secretId });
      return [{}];
    },
    async addSecretVersion(req) {
      sm.writes.push({ op: "addSecretVersion", parent: req.parent });
      return [{ name: `${req.parent}/versions/1` }];
    },
    async listSecretVersions() {
      return [[]];
    },
    async destroySecretVersion() {
      return [{}];
    },
    async accessSecretVersion({ name }) {
      sm.reads.push(name);
      const id = name.split("/secrets/")[1].split("/")[0];
      const v = sm.revocations[id];
      if (v === undefined) throw grpcError(5, "NOT_FOUND: Secret not found");
      if (v instanceof Error) throw v;
      return [{ payload: { data: Buffer.from(String(v), "utf8") } }];
    },
  };
  return sm;
}

/**
 * Start an app. Options: mode, jwtSecret, extraAllowedRedirects, readOnlyAllowlist,
 * revocation (null | "default" | a RevocationChecker), withMcp.
 */
export async function startHarness(options = {}) {
  const sm = fakeSecretManager();
  const xero = {
    tokenResponse: {
      access_token: "fake-xero-access",
      refresh_token: "fake-xero-refresh",
      scope: "",
    },
    userinfo: { xero_userid: "user-1", email: "someone@example.com", name: "Some One" },
    calls: [],
  };
  const fetchImpl = async (url, init) => {
    xero.calls.push(String(url));
    if (String(url).endsWith("/connect/token")) {
      return new Response(JSON.stringify(xero.tokenResponse), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (String(url).endsWith("/connect/userinfo")) {
      return new Response(JSON.stringify(xero.userinfo), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected fetch ${url} ${init?.method ?? "GET"}`);
  };

  const app = express();
  app.set("trust proxy", 1);
  app.use(express.json());
  app.use(express.urlencoded({ extended: true }));
  const server = await new Promise((res) => {
    const s = app.listen(0, "127.0.0.1", () => res(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;

  const revocation =
    options.revocation === undefined || options.revocation === "default"
      ? undefined
      : options.revocation;
  const provider = new XeroChainedOAuthProvider({
    xeroClientId: "harness-app-id",
    xeroClientSecret: "harness-app-secret",
    callbackUrl: `${base}/callback`,
    jwtSecret: options.jwtSecret ?? HARNESS_JWT_SECRET,
    projectId: "harness-project",
    secretManager: sm,
    mode: options.mode ?? "full",
    extraAllowedRedirects: options.extraAllowedRedirects ?? [],
    readOnlyAllowlist: options.readOnlyAllowlist,
    ...(revocation === undefined ? {} : { revocation }),
    fetchImpl,
  });
  app.use(createXeroCallbackRouter(provider));
  app.use(buildMcpAuthRouter(provider, new URL(base), new URL(`${base}/mcp`)));
  let mcp;
  if (options.withMcp) {
    mcp = buildMcpRouter({
      provider,
      projectId: "harness-project",
      xeroAppClientId: "harness-app-id",
      xeroAppClientSecret: "harness-app-secret",
      serverEntrypoint: FAKE_CHILD,
    });
    app.use(mcp.router);
  }

  return {
    base,
    provider,
    sm,
    xero,
    async close() {
      if (mcp) await mcp.closeAll();
      await new Promise((res) => server.close(res));
    },
  };
}

export function b64url(buf) {
  return buf.toString("base64url");
}

export function pkcePair() {
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  return { verifier, challenge };
}

export async function req(url, init = {}) {
  return fetch(url, { redirect: "manual", ...init });
}

/** name=value pairs from Set-Cookie, as a map. */
export function setCookies(res) {
  const out = {};
  for (const c of res.headers.getSetCookie()) {
    const first = c.split(";")[0];
    const eq = first.indexOf("=");
    out[first.slice(0, eq)] = { value: decodeURIComponent(first.slice(eq + 1)), raw: c };
  }
  return out;
}

export function cookieHeader(map) {
  return Object.entries(map)
    .filter(([, v]) => v && v.value !== "")
    .map(([k, v]) => `${k}=${encodeURIComponent(v.value)}`)
    .join("; ");
}

export function hiddenField(html, name) {
  const m = html.match(new RegExp(`name="${name}" value="([^"]*)"`));
  return m ? m[1] : undefined;
}

export async function register(base, redirectUri = LOOPBACK_REDIRECT, clientName = "Harness Client") {
  const res = await req(`${base}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: clientName,
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }),
  });
  return { status: res.status, body: await res.json().catch(() => null) };
}

export function authorizeUrl(base, clientId, challenge, redirectUri = LOOPBACK_REDIRECT, state = "client-state") {
  const url = new URL(`${base}/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", state);
  return url.toString();
}

/**
 * Run /authorize -> consent approve -> Xero redirect, with a cookie jar.
 * Returns { xeroUrl, state, jar }.
 */
export async function signInToXeroRedirect(base, clientId, challenge, jar = {}) {
  let res = await req(authorizeUrl(base, clientId, challenge), {
    headers: { Cookie: cookieHeader(jar) },
  });
  if (res.status === 200) {
    Object.assign(jar, setCookies(res));
    const html = await res.text();
    res = await req(`${base}/consent`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Cookie: cookieHeader(jar),
      },
      body: new URLSearchParams({
        consent_id: hiddenField(html, "consent_id"),
        csrf: hiddenField(html, "csrf"),
        decision: "approve",
      }).toString(),
    });
  }
  Object.assign(jar, setCookies(res));
  const location = res.headers.get("location");
  if (res.status !== 302 || !location) throw new Error(`expected redirect to Xero, got ${res.status}`);
  const xeroUrl = new URL(location);
  return { xeroUrl, state: xeroUrl.searchParams.get("state"), jar };
}

/** Full sign-in through to our tokens. Returns { callback: Response, tokens? }. */
export async function fullSignIn(h, { clientName } = {}) {
  const { body } = await register(h.base, LOOPBACK_REDIRECT, clientName);
  const { verifier, challenge } = pkcePair();
  const { state, jar } = await signInToXeroRedirect(h.base, body.client_id, challenge);
  const callback = await req(`${h.base}/callback?state=${encodeURIComponent(state)}&code=xero-code`, {
    headers: { Cookie: cookieHeader(jar) },
  });
  const location = callback.headers.get("location");
  if (callback.status !== 302 || !location) return { callback, clientId: body.client_id };
  const code = new URL(location).searchParams.get("code");
  const tokenRes = await req(`${h.base}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id: body.client_id,
      redirect_uri: LOOPBACK_REDIRECT,
    }).toString(),
  });
  return { callback, clientId: body.client_id, tokens: await tokenRes.json() };
}

export { RevocationChecker };

/** Collect PASS/FAIL lines; `done()` prints a summary and exits. */
export function checklist() {
  const checks = [];
  return {
    assert(cond, label, detail = "") {
      checks.push({ label, pass: Boolean(cond), detail });
    },
    done() {
      for (const c of checks) {
        console.log(`${c.pass ? "PASS" : "FAIL"}  ${c.label}${!c.pass && c.detail ? `  — ${c.detail}` : ""}`);
      }
      const failed = checks.filter((c) => !c.pass).length;
      console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
      process.exit(failed ? 1 : 0);
    },
  };
}
