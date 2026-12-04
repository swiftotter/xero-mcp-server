#!/usr/bin/env node
// Verifies the read-only service (READ_ONLY=1, deployed as xero-mcp-ro). Run after
// `npm run build`. Offline: Secret Manager and Xero are stubbed, and the end-to-end
// part boots the real entrypoint and child with fake settings and no credentials.
//
// Pass criteria:
//   Mode switch
//   1. READ_ONLY accepts only "1" (read-only) or unset/""/"0" (full); anything
//      else is an error, so READ_ONLY=true can't silently start the full server.
//   2. The read-only refresh-token prefix is xero-ro-refresh-token-, and the
//      read-only service refuses the full service's prefix.
//   Sign-in
//   3. /authorize asks Xero for exactly the read-only scopes.
//   4. /callback refuses a grant containing any scope outside that set (from the
//      token response, or from the access token's scope claim when the response
//      has none) and a grant whose scopes can't be read, with 403 and nothing
//      stored or issued.
//   5. The allowlist fails closed: a Xero user not listed is refused (403,
//      nothing stored); the refusal page (text/plain, nosniff) shows the
//      refused xero_userid and email so an operator can pin the id, and the log
//      line carries the id and a sha256 of the email, never the email;
//      a listed user id gets in; a listed email (case-insensitive) gets in only
//      when Xero reports email_verified as the boolean true (missing, false or
//      "true" are refused); an empty allowlist refuses everyone.
//   6. An accepted sign-in stores the refresh token under xero-ro-refresh-token-
//      and issues tokens carrying mode:"ro".
//   6b. The allowlist is re-checked on every refresh and /mcp call: once a user's
//      id (or, for one admitted by verified email, that email) leaves the list,
//      their existing refresh and access tokens are refused. A user admitted by
//      email carries the email's sha256 hash in the token for that check.
//   Tools
//   7. ToolFactory in read-only mode registers exactly the 8 read tools, all
//      annotated read-only, none with a `confirm` argument; no write tool and no
//      get-attachment. Full mode still registers the write tools.
//   8. The per-user child gets READ_ONLY=1 and the read-only prefix, and never
//      the read-only signing key.
//   9. End to end: the real entrypoint in read-only mode, with the real child,
//      publishes exactly those 8 tools on tools/list, and the deploy smoke (with
//      the read-only scope check and the consent page required) passes.
//   Startup refusals
//  10. The entrypoint refuses to start in read-only mode given MCP_JWT_SECRET,
//      with READ_ONLY=true, or with the revocation check switched off on Cloud Run.

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import jwt from "jsonwebtoken";

import {
  checklist,
  distImport,
  fullSignIn,
  pkcePair,
  register,
  req,
  signInToXeroRedirect,
  startHarness,
} from "./fixtures/oauth-harness.mjs";
import { runSmoke } from "./smoke-deploy.mjs";

// Signing keys for the end-to-end runs: made per run, so nothing key-shaped is committed.
const RO_TEST_KEY = randomBytes(32).toString("hex");
const FULL_TEST_KEY = randomBytes(32).toString("hex");

// The tool modules import the Xero client, which throws at import unless these
// are set. Nothing here calls Xero.
process.env.XERO_CLIENT_ID = "test-client-id";
process.env.XERO_CLIENT_SECRET = "test-client-secret";
process.env.XERO_CLIENT_BEARER_TOKEN = "";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const c = checklist();

const { serverModeFromEnv, refreshTokenSecretPrefix, READ_ONLY_XERO_SCOPES, READ_ONLY_TOOL_NAMES } =
  await distImport("server-mode.js");
const { ToolFactory } = await distImport("tools/tool-factory.js");

const EXPECTED_TOOLS = [
  "get-contact",
  "list-contacts",
  "list-accounts",
  "list-tracking-categories",
  "list-invoices",
  "list-credit-notes",
  "list-manual-journals",
  "list-report-balance-sheet",
];
const RO_SCOPE_STRING = READ_ONLY_XERO_SCOPES.join(" ");

// ---------------------------------------------------------------- 1, 2: mode switch
{
  c.assert(serverModeFromEnv({}) === "full" && serverModeFromEnv({ READ_ONLY: "" }) === "full" && serverModeFromEnv({ READ_ONLY: "0" }) === "full", "1. unset, empty and 0 mean full");
  c.assert(serverModeFromEnv({ READ_ONLY: "1" }) === "ro", "1. READ_ONLY=1 means read-only");
  for (const bad of ["true", "yes", "2", " 1"]) {
    let threw = false;
    try {
      serverModeFromEnv({ READ_ONLY: bad });
    } catch {
      threw = true;
    }
    c.assert(threw, `1. READ_ONLY=${JSON.stringify(bad)} is refused`);
  }
  c.assert(refreshTokenSecretPrefix("ro", {}) === "xero-ro-refresh-token-" && refreshTokenSecretPrefix("full", {}) === "xero-refresh-token-", "2. default prefixes per mode");
  let threw = false;
  try {
    refreshTokenSecretPrefix("ro", { XERO_REFRESH_TOKEN_SECRET_PREFIX: "xero-refresh-token-" });
  } catch {
    threw = true;
  }
  c.assert(threw, "2. read-only refuses the full service's refresh-token prefix");
  c.assert(JSON.stringify([...READ_ONLY_TOOL_NAMES].sort()) === JSON.stringify([...EXPECTED_TOOLS].sort()), "7. READ_ONLY_TOOL_NAMES is exactly the 8 agreed tools");
}

// ---------------------------------------------------------------- 3-6: sign-in
const roHarness = (allowlist = { xeroUserIds: ["user-1"], emails: [] }) =>
  startHarness({ mode: "ro", revocation: null, readOnlyAllowlist: allowlist });

function fakeXeroJwt(claims) {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b({ alg: "RS256", typ: "JWT" })}.${b(claims)}.sig`;
}

{
  const h = await roHarness();
  try {
    const { body } = await register(h.base);
    const { xeroUrl } = await signInToXeroRedirect(h.base, body.client_id, pkcePair().challenge);
    c.assert(xeroUrl.searchParams.get("scope") === RO_SCOPE_STRING, "3. /authorize asks Xero for exactly the read-only scopes", xeroUrl.searchParams.get("scope"));
  } finally {
    await h.close();
  }
}

async function attempt({ tokenResponse, userinfo, allowlist }) {
  const h = await roHarness(allowlist);
  try {
    if (tokenResponse) h.xero.tokenResponse = { ...h.xero.tokenResponse, ...tokenResponse };
    if (userinfo) h.xero.userinfo = userinfo;
    const result = await fullSignIn(h);
    const text = result.tokens ? "" : await result.callback.text();
    return { ...result, text, writes: [...h.sm.writes] };
  } finally {
    await h.close();
  }
}

{
  const write = await attempt({ tokenResponse: { scope: `${RO_SCOPE_STRING} accounting.invoices` } });
  c.assert(write.callback.status === 403 && /accounting\.invoices/.test(write.text), "4. a grant including the write scope accounting.invoices is refused with a clear error", `${write.callback.status} ${write.text}`);
  c.assert(write.writes.length === 0 && !write.tokens, "4. ...and nothing is stored or issued", JSON.stringify(write.writes));

  const claimOnly = await attempt({
    tokenResponse: { scope: undefined, access_token: fakeXeroJwt({ scope: [...READ_ONLY_XERO_SCOPES, "accounting.payments"] }) },
  });
  c.assert(claimOnly.callback.status === 403 && claimOnly.writes.length === 0, "4. with no scope in the response, the access token's scope claim is checked (write scope refused)", `${claimOnly.callback.status}`);

  const unknown = await attempt({ tokenResponse: { scope: undefined, access_token: "opaque" } });
  c.assert(unknown.callback.status === 403 && unknown.writes.length === 0, "4. a grant whose scopes can't be read is refused", `${unknown.callback.status}`);

  const subset = await attempt({ tokenResponse: { scope: "openid email offline_access accounting.contacts.read" } });
  c.assert(subset.callback.status === 302 && subset.tokens?.access_token, "4. a grant that is a subset of the read-only scopes is accepted", `${subset.callback.status}`);

  const logged = [];
  const realError = console.error;
  console.error = (...args) => { logged.push(args); };
  let notListed;
  try {
    notListed = await attempt({
      tokenResponse: { scope: RO_SCOPE_STRING },
      userinfo: { xero_userid: "someone-else", email: " Someone@Example.com" },
    });
  } finally {
    console.error = realError;
  }
  const refusalLog = logged.find((a) => String(a[0]).includes("read-only sign-in refused"));
  const allLogs = JSON.stringify(logged);
  c.assert(
    refusalLog?.[1]?.xero_userid === "someone-else" &&
      refusalLog?.[1]?.email_sha256 === createHash("sha256").update("someone@example.com").digest("hex"),
    "5. the refusal log line carries the xero_userid and the sha256 of the (trimmed, lower-cased) email",
    JSON.stringify(refusalLog),
  );
  c.assert(!/someone@example\.com/i.test(allLogs), "5. ...and no log line carries the email itself", allLogs);
  c.assert(notListed.callback.status === 403 && /not allowed/.test(notListed.text), "5. a Xero user not on the allowlist is refused", `${notListed.callback.status} ${notListed.text}`);
  c.assert(
    /Xero user id: someone-else/.test(notListed.text) && /Email: Someone@Example\.com \(not verified by Xero\)/.test(notListed.text),
    "5. the refusal page shows the refused xero_userid and email, so an operator can pin the id",
    notListed.text,
  );
  c.assert(
    /^text\/plain/.test(notListed.callback.headers.get("content-type") ?? "") && notListed.callback.headers.get("x-content-type-options") === "nosniff",
    "5. ...as text/plain with nosniff (the email is the signer's own input)",
    `${notListed.callback.headers.get("content-type")}`,
  );
  c.assert(notListed.writes.length === 0 && !notListed.tokens, "5. ...before any token is stored or issued", JSON.stringify(notListed.writes));

  const byEmail = await attempt({
    tokenResponse: { scope: RO_SCOPE_STRING },
    userinfo: { xero_userid: "ops-agent-id", email: "Ops-Agents@SwiftOtter.com", email_verified: true },
    allowlist: { xeroUserIds: [], emails: ["ops-agents@swiftotter.com"] },
  });
  c.assert(byEmail.callback.status === 302 && byEmail.tokens?.access_token, "5. a listed email (any case) gets in", `${byEmail.callback.status} ${byEmail.text}`);

  const unverified = await attempt({
    tokenResponse: { scope: RO_SCOPE_STRING },
    userinfo: { xero_userid: "ops-agent-id", email: "ops-agents@swiftotter.com", email_verified: false },
    allowlist: { xeroUserIds: [], emails: ["ops-agents@swiftotter.com"] },
  });
  c.assert(unverified.callback.status === 403 && unverified.writes.length === 0, "5. a listed email Xero marks unverified is refused", `${unverified.callback.status}`);

  const noClaim = await attempt({
    tokenResponse: { scope: RO_SCOPE_STRING },
    userinfo: { xero_userid: "ops-agent-id", email: "ops-agents@swiftotter.com" },
    allowlist: { xeroUserIds: [], emails: ["ops-agents@swiftotter.com"] },
  });
  c.assert(noClaim.callback.status === 403 && noClaim.writes.length === 0, "5. a listed email with no email_verified claim is refused (fails closed)", `${noClaim.callback.status}`);
  c.assert(/Xero user id: ops-agent-id/.test(noClaim.text), "5. ...and the page shows its xero_userid to pin", noClaim.text);

  const stringClaim = await attempt({
    tokenResponse: { scope: RO_SCOPE_STRING },
    userinfo: { xero_userid: "ops-agent-id", email: "ops-agents@swiftotter.com", email_verified: "true" },
    allowlist: { xeroUserIds: [], emails: ["ops-agents@swiftotter.com"] },
  });
  c.assert(stringClaim.callback.status === 403 && stringClaim.writes.length === 0, "5. email_verified as the string \"true\" is refused (only the boolean counts)", `${stringClaim.callback.status}`);

  const pinned = await attempt({
    tokenResponse: { scope: RO_SCOPE_STRING },
    userinfo: { xero_userid: "ops-agent-id", email: "ops-agents@swiftotter.com" },
    allowlist: { xeroUserIds: ["ops-agent-id"], emails: [] },
  });
  c.assert(pinned.callback.status === 302 && pinned.tokens?.access_token, "5. once its xero_userid is pinned, the same user gets in with no email claim", `${pinned.callback.status} ${pinned.text}`);

  const empty = await attempt({ tokenResponse: { scope: RO_SCOPE_STRING }, allowlist: { xeroUserIds: [], emails: [] } });
  c.assert(empty.callback.status === 403 && empty.writes.length === 0, "5. an empty allowlist refuses everyone", `${empty.callback.status}`);

  const ok = await attempt({ tokenResponse: { scope: RO_SCOPE_STRING } });
  c.assert(ok.callback.status === 302 && ok.tokens?.access_token, "5. a listed Xero user id gets in", `${ok.callback.status} ${ok.text}`);
  c.assert(ok.writes.some((w) => w.secretId === "xero-ro-refresh-token-user-1") && ok.writes.every((w) => !(w.secretId ?? w.parent).includes("/xero-refresh-token-") && w.secretId !== "xero-refresh-token-user-1"), "6. the refresh token is stored under xero-ro-refresh-token-<sub>", JSON.stringify(ok.writes));
  c.assert(jwt.decode(ok.tokens.access_token)?.mode === "ro" && jwt.decode(ok.tokens.refresh_token)?.mode === "ro", "6. issued tokens carry mode:\"ro\"");
}

// ------------------------------------------------- 6b: removal ends access
// Two services sharing a key: one with the user listed, one after the PR that removes them.
async function signedInThenRemoved({ userinfo, before, after }) {
  const h = await roHarness(before);
  const later = await roHarness(after);
  try {
    h.xero.tokenResponse = { ...h.xero.tokenResponse, scope: RO_SCOPE_STRING };
    if (userinfo) h.xero.userinfo = userinfo;
    const { tokens, clientId } = await fullSignIn(h);
    const client = { client_id: clientId };
    const outcome = async (fn) => fn().then(() => "accepted", (e) => `refused: ${e.message}`);
    return {
      tokens,
      stillListed: {
        refresh: await outcome(() => h.provider.exchangeRefreshToken(client, tokens.refresh_token)),
        access: await outcome(() => h.provider.verifyAccessToken(tokens.access_token)),
        reissued: await h.provider.exchangeRefreshToken(client, tokens.refresh_token).catch(() => null),
      },
      removed: {
        refresh: await outcome(() => later.provider.exchangeRefreshToken(client, tokens.refresh_token)),
        access: await outcome(() => later.provider.verifyAccessToken(tokens.access_token)),
      },
    };
  } finally {
    await h.close();
    await later.close();
  }
}

{
  const byId = await signedInThenRemoved({
    before: { xeroUserIds: ["user-1"], emails: [] },
    after: { xeroUserIds: ["someone-else"], emails: [] },
  });
  c.assert(byId.stillListed.refresh === "accepted" && byId.stillListed.access === "accepted", "6b. a listed user's refresh and access tokens are accepted", JSON.stringify(byId.stillListed));
  c.assert(/no longer allowed/.test(byId.removed.refresh), "6b. once the id is removed from the allowlist, refresh is refused", byId.removed.refresh);
  c.assert(/no longer allowed/.test(byId.removed.access), "6b. ...and so is the access token on /mcp", byId.removed.access);

  const viaEmail = { xero_userid: "ops-agent-id", email: "Ops-Agents@SwiftOtter.com", email_verified: true };
  const byEmail = await signedInThenRemoved({
    userinfo: viaEmail,
    before: { xeroUserIds: [], emails: ["ops-agents@swiftotter.com"] },
    after: { xeroUserIds: [], emails: ["someone@swiftotter.com"] },
  });
  const claims = jwt.decode(byEmail.tokens.refresh_token);
  c.assert(byEmail.stillListed.refresh === "accepted" && byEmail.stillListed.access === "accepted", "6b. a user admitted by verified email keeps access while the email is listed", JSON.stringify(byEmail.stillListed));
  c.assert(typeof jwt.decode(byEmail.stillListed.reissued?.refresh_token ?? "")?.ro_email_sha256 === "string", "6b. ...and a refreshed token still carries the email hash");
  c.assert(/no longer allowed/.test(byEmail.removed.refresh) && /no longer allowed/.test(byEmail.removed.access), "6b. once the email is removed, its refresh and access tokens are refused", JSON.stringify(byEmail.removed));
  c.assert(/^[0-9a-f]{64}$/.test(claims?.ro_email_sha256 ?? ""), "6b. the token's email claim is a sha256 hash, not the address", JSON.stringify(claims));

  const pinnedLater = await signedInThenRemoved({
    userinfo: viaEmail,
    before: { xeroUserIds: [], emails: ["ops-agents@swiftotter.com"] },
    after: { xeroUserIds: ["ops-agent-id"], emails: [] },
  });
  c.assert(pinnedLater.removed.refresh === "accepted" && pinnedLater.removed.access === "accepted", "6b. a user moved from the email list to a pinned id keeps access", JSON.stringify(pinnedLater.removed));
}

// ---------------------------------------------------------------- 7: tool registration
function capture(mode) {
  const tools = [];
  ToolFactory({ registerTool: (name, def) => tools.push({ name, def }) }, mode);
  return tools;
}
{
  const ro = capture("ro");
  const names = ro.map((t) => t.name).sort();
  c.assert(JSON.stringify(names) === JSON.stringify([...EXPECTED_TOOLS].sort()), "7. read-only mode registers exactly the 8 read tools", names.join(", "));
  c.assert(ro.every((t) => t.def.annotations?.readOnlyHint === true), "7. every one is annotated read-only");
  c.assert(ro.every((t) => !("confirm" in (t.def.inputSchema ?? {}))), "7. none has a write-confirmation argument");
  c.assert(!names.includes("get-attachment") && !names.some((n) => /^(create|update|delete|approve|revert)-/.test(n)), "7. no write tool and no get-attachment");
  const full = capture("full").map((t) => t.name);
  c.assert(full.includes("create-invoice") && full.includes("get-attachment") && full.length > 50, "7. full mode still registers the write tools", `${full.length} tools`);
}

// ---------------------------------------------------------------- 8: child env
{
  process.env.MCP_RO_JWT_SECRET = "must-not-reach-the-child";
  const h = await startHarness({ mode: "ro", revocation: null, withMcp: true, readOnlyAllowlist: { xeroUserIds: ["user-1"], emails: [] } });
  try {
    h.xero.tokenResponse.scope = RO_SCOPE_STRING;
    const { tokens } = await fullSignIn(h);
    const res = await req(`${h.base}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${tokens.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "whoami", arguments: {} } }),
    });
    const text = await res.text();
    const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5)).pop() ?? text;
    const payload = JSON.parse(JSON.parse(data).result.content[0].text);
    c.assert(payload.readOnly === "1", "8. the child is started with READ_ONLY=1", JSON.stringify(payload));
    c.assert(payload.secretPrefix === "xero-ro-refresh-token-" && payload.secretName === "projects/harness-project/secrets/xero-ro-refresh-token-user-1", "8. the child reads the read-only refresh-token secret", payload.secretName);
    c.assert(payload.hasRoJwtSecret === false && payload.hasJwtSecret === false, "8. the child never sees a signing key");
  } finally {
    delete process.env.MCP_RO_JWT_SECRET;
    await h.close();
  }
}

// ---------------------------------------------------------------- 9, 10: real entrypoint
const ENTRYPOINT = join(ROOT, "dist", "cloud-run-entrypoint.js");

function boot(env, port) {
  const home = mkdtempSync(join(tmpdir(), "xero-ro-verify-"));
  const child = spawn(process.execPath, [ENTRYPOINT], {
    env: {
      PATH: process.env.PATH,
      HOME: home,
      PORT: String(port),
      PUBLIC_URL: `http://127.0.0.1:${port}`,
      GCP_PROJECT: "verify-project",
      GCE_METADATA_HOST: "127.0.0.1:9",
      XERO_APP_CLIENT_ID: "verify-ro-app-id",
      XERO_APP_CLIENT_SECRET: "verify-ro-app-secret",
      MCP_SERVER_ENTRYPOINT: join(ROOT, "dist", "index.js"),
      ...env,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  const outcome = new Promise((res) => {
    const timer = setTimeout(() => res("timeout"), 20_000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      res(`exit ${code}`);
    });
    child.stdout.on("data", () => {
      if (log.includes("listening on port")) {
        clearTimeout(timer);
        res("listening");
      }
    });
  });
  return {
    outcome,
    log: () => log,
    stop() {
      child.kill("SIGTERM");
      rmSync(home, { recursive: true, force: true });
    },
  };
}

{
  const port = 18500 + Math.floor(Math.random() * 400);
  const base = `http://127.0.0.1:${port}`;
  const signingKey = RO_TEST_KEY;
  const s = boot(
    {
      READ_ONLY: "1",
      MCP_RO_JWT_SECRET: signingKey,
      // The token below is minted for ro-e2e-user; /mcp re-checks the allowlist (6b).
      READ_ONLY_ALLOWED_XERO_USER_IDS: "ro-e2e-user",
      MCP_REVOCATION_CHECK: "disabled-for-local-testing",
    },
    port,
  );
  try {
    const outcome = await s.outcome;
    c.assert(outcome === "listening", "9. the entrypoint starts in read-only mode", `${outcome}\n${s.log().slice(-1500)}`);
    if (outcome === "listening") {
      const token = jwt.sign({ sub: "ro-e2e-user", name: "RO", typ: "access", client_id: "e2e", mode: "ro" }, signingKey, {
        algorithm: "HS256",
        issuer: "xero-mcp-server",
        audience: "xero-mcp-server",
        expiresIn: "5m",
      });
      const res = await req(`${base}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      });
      const text = await res.text();
      const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5)).pop() ?? text;
      const tools = (JSON.parse(data)?.result?.tools ?? []).map((t) => t.name).sort();
      c.assert(JSON.stringify(tools) === JSON.stringify([...EXPECTED_TOOLS].sort()), "9. tools/list on the real read-only server publishes exactly the 8 tools", tools.join(", "));
      const fullToken = jwt.sign({ sub: "ro-e2e-user", name: "RO", typ: "access", client_id: "e2e" }, signingKey, {
        algorithm: "HS256",
        issuer: "xero-mcp-server",
        audience: "xero-mcp-server",
        expiresIn: "5m",
      });
      const crossed = await req(`${base}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${fullToken}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      });
      c.assert(crossed.status === 401, "9. the real read-only server refuses a token without mode:\"ro\"", `${crossed.status}`);
      const smoke = await runSmoke({ baseUrl: base, expectReadOnly: true, requireConsent: true, statusAttempts: 1 });
      const failed = smoke.filter((x) => !x.pass);
      c.assert(failed.length === 0, "9. the deploy smoke passes against it, read-only scope check included", failed.map((x) => `${x.label}: ${x.detail}`).join("; "));
    }
  } finally {
    s.stop();
  }
}

{
  const cases = [
    ["10. read-only refuses to start holding MCP_JWT_SECRET", { READ_ONLY: "1", MCP_RO_JWT_SECRET: RO_TEST_KEY, MCP_JWT_SECRET: FULL_TEST_KEY }],
    ["10. READ_ONLY=true refuses to start", { READ_ONLY: "true", MCP_JWT_SECRET: FULL_TEST_KEY }],
    ["10. the revocation check can't be switched off on Cloud Run", { MCP_JWT_SECRET: FULL_TEST_KEY, MCP_REVOCATION_CHECK: "disabled-for-local-testing", K_SERVICE: "xero-mcp" }],
    ["10. read-only needs its own signing key", { READ_ONLY: "1" }],
  ];
  for (const [label, env] of cases) {
    const s = boot(env, 18950 + Math.floor(Math.random() * 40));
    const outcome = await s.outcome;
    s.stop();
    c.assert(outcome.startsWith("exit") && outcome !== "exit 0", label, outcome);
  }
}

c.done();
