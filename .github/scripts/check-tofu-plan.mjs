#!/usr/bin/env node
// Refuses an OpenTofu configuration or plan for infra/ that does anything but roll the two
// Cloud Run services and the four named secrets' metadata.
//
//   node .github/scripts/check-tofu-plan.mjs --source infra     before `tofu init`
//   tofu show -json plan.out | node .github/scripts/check-tofu-plan.mjs
//
// Why: zero trust for the pipeline. CI can't change IAM at all: every grant, account, custom
// role and sign-in lives in scripts/bootstrap-ci.sh, which a person reviews and runs, and the
// deploy account holds no IAM permission. This guard makes the same rule visible on the pull
// request (plan.yml) and a hard stop right before apply (deploy.yaml), so a change that tries
// to bring IAM back into infra/ fails loudly instead of failing on a permission error. It lives
// under .github/, so changing it needs the security team's review (CODEOWNERS).
//
// Source rules (--source, run BEFORE init and plan, because `tofu plan` already runs the
// configuration with the CI account's credentials and prints what it computes):
//   - the lock file names the google provider only, so no other provider can be installed;
//   - only *.tf files; resources of the ALLOWED_TYPES only (no IAM resource of any kind, no
//     account, key or custom role); no module, data, ephemeral or provisioner blocks; no
//     provider but google;
//   - no function that reads the runner's files (file, templatefile, fileset, ...) and no
//     nonsensitive(): the ways a configuration could print the job's credentials in a plan;
//   - the google provider block sets only `project` and `region`, and nothing anywhere sets a
//     custom endpoint, universe_domain, access_token, credentials or impersonation: any of
//     those could send the job's token to another host or run as another account;
//   - the terraform block sets only required_version, required_providers (google) and a gcs
//     backend (bucket, prefix), and the words `encryption` and `key_provider` appear nowhere:
//     state encryption's `external` key provider runs a command on the runner;
//   - no committed infra/.terraform (tofu init's working directory, with providers and modules).
// It fails closed rather than parse HCL: no heredocs (`<<`) and no block comments (`/*`, `*/`)
// anywhere in infra/, because unquoted heredoc text can make a comment stripper drop real code.
// Forbidden blocks and functions are looked for in the raw source as well as with # and //
// comments stripped, so a quote inside an interpolation can't hide one behind a "#". A comment
// that names a forbidden function trips it too; reword the comment. CODEOWNERS puts infra/ under
// the security team's review as well.
//
// Plan rules, for every resource change:
//   - only no-op, read, create, update and forget (a `removed` block with destroy = false);
//     never a delete or replace;
//   - anything other than ALLOWED_TYPES may only be forgotten or left alone: no IAM change;
//   - Cloud Run: only xero-mcp and xero-mcp-ro, each running as its own runner
//     (SERVICE_RUNNERS), never with the invoker IAM check turned off; xero-mcp-ro always
//     with READ_ONLY=1 and only its own secrets (never mcp-jwt-secret);
//   - secrets: only the four named ones, and never with an expiry (expire_time, ttl), a
//     rotation schedule or notification topics. An expiry is a delayed delete: GCP removes the
//     secret and every version at that time, which would take a signing key with it.
// Node built-ins only; dependency-free so CI runs it without npm ci.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT_ID = "internal-mcps-496022";
const RUNNER = `xero-mcp-runner@${PROJECT_ID}.iam.gserviceaccount.com`;
const RO_RUNNER = `xero-ro-mcp-runner@${PROJECT_ID}.iam.gserviceaccount.com`;
const SERVICE_RUNNERS = { "xero-mcp": RUNNER, "xero-mcp-ro": RO_RUNNER };
const NAMED_SECRETS = new Set(["xero-app-id", "xero-app-secret", "mcp-jwt-secret", "xero-ro-mcp-jwt-secret"]);
const ALLOWED_TYPES = new Set(["google_cloud_run_v2_service", "google_secret_manager_secret"]);
const ALLOWED_ACTIONS = new Set(["no-op", "read", "create", "update", "forget"]);
const basename = (v) => String(v ?? "").split("/").pop();

/** Problems with one resource change, as strings. */
const list = (v) => (Array.isArray(v) ? v : v ? [v] : []);
// The secrets xero-mcp-ro may mount: never the full service's signing key, mcp-jwt-secret.
const RO_SECRETS = new Set(["xero-app-id", "xero-app-secret", "xero-ro-mcp-jwt-secret"]);

/**
 * xero-mcp-ro must stay read-only: every container sets READ_ONLY to exactly "1", and every
 * secret it mounts (env or volume) is one of RO_SECRETS, named in the plan. A secret name only
 * known at apply time fails closed. The runner's IAM is the other half: it can't read
 * mcp-jwt-secret either.
 */
function readOnlyServiceProblems(where, tpl) {
  const problems = [];
  const containers = list(tpl?.containers);
  if (containers.length === 0) problems.push(`${where}: xero-mcp-ro has no containers in the plan, so READ_ONLY=1 can't be checked`);
  for (const c of containers) {
    const env = list(c.env);
    const readOnly = env.filter((e) => e.name === "READ_ONLY");
    if (readOnly.length !== 1 || readOnly[0].value !== "1" || list(readOnly[0].value_source).length) {
      problems.push(`${where}: xero-mcp-ro must set READ_ONLY to exactly "1", once, in every container`);
    }
    if (env.some((e) => e.name === "MCP_JWT_SECRET")) problems.push(`${where}: xero-mcp-ro must not be given MCP_JWT_SECRET`);
    for (const e of env) {
      for (const vs of list(e.value_source)) {
        for (const ref of list(vs.secret_key_ref)) {
          const secret = typeof ref.secret === "string" ? basename(ref.secret) : "";
          if (!RO_SECRETS.has(secret)) problems.push(`${where}: xero-mcp-ro env ${e.name} reads secret ${secret || "(unknown until apply)"}, not one of its own`);
        }
      }
    }
  }
  for (const v of list(tpl?.volumes)) {
    for (const sv of list(v.secret)) {
      const secret = typeof sv.secret === "string" ? basename(sv.secret) : "";
      if (!RO_SECRETS.has(secret)) problems.push(`${where}: xero-mcp-ro mounts secret ${secret || "(unknown until apply)"}, not one of its own`);
    }
  }
  return problems;
}

export function checkChange(rc) {
  const actions = rc.change?.actions ?? [];
  const where = rc.address;
  const problems = [];
  for (const a of actions) {
    if (!ALLOWED_ACTIONS.has(a)) problems.push(`${where}: action ${a} is not something CI may do`);
  }
  const changes = actions.some((a) => a === "create" || a === "update" || a === "delete");
  if (!changes) return problems;
  if (!ALLOWED_TYPES.has(rc.type)) {
    problems.push(`${where}: ${rc.type} is not something infra/ may change (IAM and accounts belong to scripts/bootstrap-ci.sh)`);
    return problems;
  }
  const after = rc.change.after ?? {};

  if (rc.type === "google_cloud_run_v2_service") {
    const name = basename(after.name);
    const tpl = Array.isArray(after.template) ? after.template[0] : after.template;
    const sa = tpl?.service_account ?? "";
    if (!(name in SERVICE_RUNNERS)) problems.push(`${where}: service ${name} is not one infra/ runs`);
    else if (sa !== SERVICE_RUNNERS[name]) {
      problems.push(`${where}: ${name} runs as ${sa || "(default compute account)"}, not its own runner`);
    }
    if (after.invoker_iam_disabled === true) problems.push(`${where}: turns off the invoker IAM check`);
    if (name === "xero-mcp-ro") problems.push(...readOnlyServiceProblems(where, tpl));
  }

  if (rc.type === "google_secret_manager_secret") {
    if (!NAMED_SECRETS.has(basename(after.secret_id))) {
      problems.push(`${where}: secret ${after.secret_id} is not one of the four infra/ manages`);
    }
    const set = (v) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0);
    for (const k of ["expire_time", "ttl", "rotation", "topics"]) {
      if (set(after[k])) problems.push(`${where}: sets ${k} on a secret (an expiry deletes it; rotation and topics aren't managed here)`);
    }
    // Fails closed: a value only known at apply time can't be checked here.
    const unknown = rc.change.after_unknown ?? {};
    for (const k of ["expire_time", "ttl", "rotation", "topics"]) {
      if (unknown[k] === true) problems.push(`${where}: ${k} on a secret is unknown until apply, so it can't be checked`);
    }
  }

  return problems;
}

export function checkPlan(plan) {
  return (plan.resource_changes ?? []).flatMap(checkChange);
}

const ALLOWED_PROVIDER = "registry.opentofu.org/hashicorp/google";
const PROVIDER_ATTRIBUTES = new Set(["project", "region"]);
// Assignments that redirect where the token goes or whose token it is, in any block (provider,
// backend, or anything else).
const TOKEN_REDIRECTS =
  /\b(\w*custom_endpoint|universe_domain|access_token|credentials|impersonate_service_account\w*|request_reason|billing_project|user_project_override)\s*=/g;

// Words refused anywhere in infra/ (code or comment): state encryption runs key providers, and
// an `external` key provider runs a command on the runner (OpenTofu 1.10 and later).
const FORBIDDEN_WORDS = /\b(encryption|key_provider)\b/g;
// What the `terraform {}` block may set, at its top level and inside its nested blocks.
const TERRAFORM_ATTRIBUTES = new Set(["required_version", "required_providers", "backend"]);
const REQUIRED_PROVIDERS = new Set(["google"]);
const BACKEND_ATTRIBUTES = new Set(["bucket", "prefix"]);

/** The bodies of every block whose header matches `header` (ending in `{`), by brace counting. */
function blockBodies(src, header) {
  const bodies = [];
  for (const m of src.matchAll(header)) {
    let depth = 1;
    let i = m.index + m[0].length;
    const start = i;
    while (i < src.length && depth > 0) {
      if (src[i] === "{") depth++;
      else if (src[i] === "}") depth--;
      i++;
    }
    bodies.push({ label: m[1], body: src.slice(start, i - 1) });
  }
  return bodies;
}

/** The attribute and block names at the top level of a block body (depth 0 only). */
function topLevelKeys(body) {
  const keys = [];
  let depth = 0;
  for (const line of body.split("\n")) {
    if (depth === 0) {
      const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*("?[A-Za-z0-9_-]*"?\s*)?(=|\{)/);
      if (m) keys.push(m[1]);
    }
    for (const c of line) {
      if (c === "{") depth++;
      else if (c === "}") depth--;
    }
  }
  return keys;
}

const providerBodies = (src) => blockBodies(src, /^\s*provider\s*"?(google)"?\s*\{/gm).map((b) => b.body);
const FILE_FUNCTIONS =
  /\b(file|fileexists|fileset|filebase64|filebase64sha256|filebase64sha512|filemd5|filesha1|filesha256|filesha512|templatefile|templatestring|nonsensitive|pathexpand|abspath)\s*\(/;

/** Strips #, // and block comments. Strings are kept; a quote inside a comment is dropped. */
export function stripComments(src) {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < src.length) {
    const c = src[i];
    if (inString) {
      out += c;
      if (c === "\\") { out += src[i + 1] ?? ""; i += 2; continue; }
      if (c === '"') inString = false;
      i++;
    } else if (c === '"') { inString = true; out += c; i++; }
    else if (c === "#" || (c === "/" && src[i + 1] === "/")) { while (i < src.length && src[i] !== "\n") i++; }
    else if (c === "/" && src[i + 1] === "*") { const end = src.indexOf("*/", i + 2); i = end < 0 ? src.length : end + 2; }
    else { out += c; i++; }
  }
  return out;
}

/** Problems with one .tf file's source, as strings. */
export function checkTfSource(name, src) {
  const problems = [];
  // Fail closed on what a stripper can't follow without parsing HCL.
  if (src.includes("<<")) problems.push(`${name}: heredocs (<<) are not allowed in infra/; use a quoted string`);
  if (src.includes("/*") || src.includes("*/")) {
    problems.push(`${name}: block comments (/* */) are not allowed in infra/; use #`);
  }
  const found = new Set();
  for (const body of providerBodies(stripComments(src))) {
    for (const m of body.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*(=|\{)/gm)) {
      if (!PROVIDER_ATTRIBUTES.has(m[1])) {
        found.add(`${name}: the google provider may set only project and region, not ${m[1]}`);
      }
    }
  }
  const stripped = stripComments(src);
  for (const { body } of blockBodies(stripped, /^\s*(terraform)\s*\{/gm)) {
    for (const key of topLevelKeys(body)) {
      if (!TERRAFORM_ATTRIBUTES.has(key)) found.add(`${name}: the terraform block may set only required_version, required_providers and backend "gcs", not ${key}`);
    }
    for (const rp of blockBodies(body, /^\s*(required_providers)\s*\{/gm)) {
      for (const key of topLevelKeys(rp.body)) {
        if (!REQUIRED_PROVIDERS.has(key)) found.add(`${name}: required_providers may name only google, not ${key}`);
      }
    }
    for (const m of body.matchAll(/^\s*backend\b\s*("?)([A-Za-z0-9_-]*)/gm)) {
      if (m[2] !== "gcs") found.add(`${name}: the only backend allowed is gcs, not ${m[2] || "(none)"}`);
    }
    for (const be of blockBodies(body, /^\s*backend\s*"?(gcs)"?\s*\{/gm)) {
      for (const key of topLevelKeys(be.body)) {
        if (!BACKEND_ATTRIBUTES.has(key)) found.add(`${name}: the gcs backend may set only bucket and prefix, not ${key}`);
      }
    }
  }
  for (const code of [src, stripped]) {
    for (const m of code.matchAll(TOKEN_REDIRECTS)) {
      found.add(`${name}: ${m[1]} is not allowed in infra/ (it could send the job's token elsewhere)`);
    }
    for (const m of code.matchAll(FORBIDDEN_WORDS)) {
      found.add(`${name}: ${m[1]} is not allowed in infra/, in code or a comment (state encryption key providers can run commands on the runner)`);
    }
  }
  // Both the raw source and the source with comments stripped: whichever view hides a match,
  // the other still sees it.
  for (const code of [src, stripComments(src)]) {
    // A block starts a line: `data "x" "y" {` or `data x y {`, quoted or bare labels.
    for (const m of code.matchAll(/^\s*(resource|data|module|ephemeral|provisioner|provider)\b\s*("?)([A-Za-z0-9_-]*)/gm)) {
      if (m[1] === "provider" && m[3] === "google") continue;
      if (m[1] === "resource" && ALLOWED_TYPES.has(m[3])) continue;
      found.add(`${name}: ${m[1]} ${m[3] || ""} block is not allowed in infra/`.replace("  ", " "));
    }
    for (const m of code.matchAll(new RegExp(FILE_FUNCTIONS.source, "g"))) {
      found.add(`${name}: ${m[1]}() is not allowed in infra/ (in code or a comment)`);
    }
  }
  return [...problems, ...found];
}

/** Problems with infra/'s files and lock file, before anything runs them. */
export function checkSource(dir) {
  const problems = [];
  // infra/.terraform is tofu init's working directory (providers, modules, plugin cache). It is
  // gitignored, but a force-added one would run in CI, so a committed one is refused. A local,
  // untracked one (from your own `tofu init`) is fine; outside a git checkout it is refused.
  if (existsSync(join(dir, ".terraform"))) {
    let tracked;
    try {
      tracked = execFileSync("git", ["-C", dir, "ls-files", "--", ".terraform"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() !== "";
    } catch {
      tracked = true;
    }
    if (tracked) problems.push(".terraform: a committed (or unverifiable) .terraform directory is not allowed in infra/; tofu init creates it");
  }
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".terraform" || entry.name === ".gitignore" || entry.name === ".terraform.lock.hcl") continue;
    if (!entry.isFile() || !entry.name.endsWith(".tf")) {
      problems.push(`${entry.name}: only .tf files belong in infra/ (no .tf.json, overrides elsewhere, or subdirectories)`);
      continue;
    }
    problems.push(...checkTfSource(entry.name, readFileSync(join(dir, entry.name), "utf8")));
  }
  let lock = "";
  try { lock = readFileSync(join(dir, ".terraform.lock.hcl"), "utf8"); } catch { problems.push(".terraform.lock.hcl is missing"); }
  const providers = [...lock.matchAll(/^provider\s+"([^"]+)"/gm)].map((m) => m[1]);
  for (const p of providers) if (p !== ALLOWED_PROVIDER) problems.push(`.terraform.lock.hcl: provider ${p} is not allowed`);
  if (lock && !providers.includes(ALLOWED_PROVIDER)) problems.push(`.terraform.lock.hcl: ${ALLOWED_PROVIDER} is missing`);
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url) && process.argv[2] === "--source") {
  const problems = checkSource(process.argv[3] ?? "infra");
  if (problems.length) {
    for (const p of problems) console.log(`::error::${p}`);
    console.log(`\nRefused: infra/ source has ${problems.length} problem(s). Nothing was planned.`);
    process.exit(1);
  }
  console.log("Source guard: infra/ declares only Cloud Run services and secret metadata, with the google provider and no data, module or file-reading code.");
} else if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const plan = JSON.parse(readFileSync(process.argv[2] ?? 0, "utf8"));
  const problems = checkPlan(plan);
  if (problems.length) {
    for (const p of problems) console.log(`::error::${p}`);
    console.log(`\nRefused: ${problems.length} change(s) outside what CI may do (no IAM, no deletes).`);
    process.exit(1);
  }
  const n = (plan.resource_changes ?? []).length;
  console.log(`Plan guard: ${n} resource change(s) checked: no IAM, no deletes, each service as its own runner.`);
}
