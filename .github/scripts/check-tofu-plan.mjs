#!/usr/bin/env node
// Refuses an OpenTofu plan for infra/ that grants anything infra/ isn't meant to grant.
//
//   node .github/scripts/check-tofu-plan.mjs --source infra     before `tofu init`
//   tofu show -json plan.out | node .github/scripts/check-tofu-plan.mjs
//
// Why: the deploy account applies infra/ on every merge, and it can change project IAM for
// the roles in its allow-list (scripts/bootstrap-ci.sh). Within those roles it could, if a
// change said so, grant them unconditionally or to someone else, which in this shared project
// would reach every MCP's secrets. Review and the plan comment should catch that; this makes
// it a hard stop, on the pull request (plan.yml) and again right before apply (deploy.yaml).
// It lives under .github/, so changing it needs the security team's review (CODEOWNERS).
//
// Source rules (--source, run BEFORE init and plan, because `tofu plan` already runs the
// configuration with the CI account's credentials and prints what it computes):
//   - the lock file names the google provider only, so no other provider can be installed;
//   - only *.tf files, no module, data, ephemeral or provisioner blocks, no provider but google;
//   - no function that reads the runner's files (file, templatefile, fileset, ...) and no
//     nonsensitive(): the ways a configuration could print the job's credentials in a plan.
// Comments are stripped first. This is a tripwire, not a parser: CODEOWNERS puts infra/ under
// the security team's review as well.
//
// Plan rules, for every resource the plan would create or update (deletes and reads only remove
// or look, and are allowed; adopted resources with no change are no-ops):
//   - only resource types in ALLOWED_TYPES; never a whole-policy (_policy) or authoritative
//     (_binding) IAM resource, a custom role, an account key, an identity pool, or IAM on an
//     account (who can act as whom belongs to scripts/bootstrap-ci.sh);
//   - project IAM: members are the two runner accounts only; Secret Manager roles carry a
//     condition whose every resource.name.startsWith(...) names an allowed per-user prefix,
//     with no "||"; the secret-creator custom role is the only unconditional grant;
//   - each runner's conditions name only its own prefixes (the full runner's revocation grant
//     must exclude the read-only service's);
//   - secret IAM: secretAccessor only, and only the pairs in SECRET_READERS, so the read-only
//     runner can never be given the full service's signing key;
//   - Cloud Run: each service runs as its own runner (SERVICE_RUNNERS); IAM is run.invoker for
//     allUsers only.
// Node built-ins only; dependency-free so CI runs it without npm ci.

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const PROJECT_ID = "internal-mcps-496022";
const PROJECT_NUMBER = "1074937591843";
const RUNNER = `serviceAccount:xero-mcp-runner@${PROJECT_ID}.iam.gserviceaccount.com`;
const RO_RUNNER = `serviceAccount:xero-ro-mcp-runner@${PROJECT_ID}.iam.gserviceaccount.com`;
const RUNNERS = new Set([RUNNER, RO_RUNNER]);
const SECRETS = `projects/${PROJECT_NUMBER}/secrets/`;
// Which per-user prefixes each runner's conditions may name.
const RUNNER_PREFIXES = {
  [RUNNER]: ["xero-refresh-token-", "mcp-revoke-xero-"],
  [RO_RUNNER]: ["xero-ro-refresh-token-", "mcp-revoke-xero-ro-"],
};
// Who may read each named secret. The read-only runner never gets mcp-jwt-secret: with it, it
// could mint full-service tokens.
const SECRET_READERS = {
  "xero-app-id": [RUNNER, RO_RUNNER],
  "xero-app-secret": [RUNNER, RO_RUNNER],
  "mcp-jwt-secret": [RUNNER],
  "xero-ro-mcp-jwt-secret": [RO_RUNNER],
};
const SERVICE_RUNNERS = { "xero-mcp": RUNNER, "xero-mcp-ro": RO_RUNNER };
const basename = (v) => String(v ?? "").split("/").pop();
const SECRET_CREATOR_ROLE = `projects/${PROJECT_ID}/roles/xeroMcpSecretCreator`;
const CONDITIONED_ROLES = new Set(["roles/secretmanager.admin", "roles/secretmanager.secretAccessor"]);

const ALLOWED_TYPES = new Set([
  "google_cloud_run_v2_service",
  "google_cloud_run_v2_service_iam_member",
  "google_service_account",
  "google_secret_manager_secret",
  "google_secret_manager_secret_iam_member",
  "google_project_iam_member",
]);

/** Problems with one resource change, as strings. */
export function checkChange(rc) {
  const actions = rc.change?.actions ?? [];
  if (!actions.some((a) => a === "create" || a === "update")) return [];
  const where = rc.address;
  if (!ALLOWED_TYPES.has(rc.type)) {
    return [`${where}: resource type ${rc.type} is not something infra/ may create or change`];
  }
  const after = rc.change.after ?? {};
  const problems = [];

  if (rc.type === "google_project_iam_member") {
    if (!RUNNERS.has(after.member)) problems.push(`${where}: project IAM for ${after.member}, not a runner account`);
    const cond = Array.isArray(after.condition) ? after.condition[0] : after.condition;
    if (after.role === SECRET_CREATOR_ROLE) {
      // Create-only; nothing to condition on.
    } else if (CONDITIONED_ROLES.has(after.role)) {
      const expr = cond?.expression;
      if (typeof expr !== "string" || !expr) {
        problems.push(`${where}: ${after.role} without a condition would reach every secret in the project`);
      } else {
        if (expr.includes("||")) problems.push(`${where}: condition uses "||"`);
        const literals = [...expr.matchAll(/resource\.name\.startsWith\("([^"]*)"\)/g)].map((m) => m[1]);
        const positive = expr.replace(/!\s*resource\.name\.startsWith\("[^"]*"\)/g, "");
        if (!/resource\.name\.startsWith\("/.test(positive)) {
          problems.push(`${where}: condition has no positive resource.name.startsWith(...)`);
        }
        const stripped = expr
          .replace(/!?\s*resource\.name\.startsWith\("[^"]*"\)/g, "")
          .replace(/&&/g, "")
          .replace(/[()\s]/g, "");
        if (stripped) problems.push(`${where}: condition has terms other than resource.name.startsWith(...): ${stripped}`);
        const own = (RUNNER_PREFIXES[after.member] ?? []).map((p) => SECRETS + p);
        const negated = new Set(
          [...expr.matchAll(/!\s*resource\.name\.startsWith\("([^"]*)"\)/g)].map((m) => m[1]),
        );
        for (const lit of literals) {
          if (negated.has(lit)) continue; // an exclusion only narrows
          if (!own.includes(lit)) problems.push(`${where}: condition prefix ${lit} is not one of ${after.member}'s per-user prefixes`);
        }
        // mcp-revoke-xero- also matches mcp-revoke-xero-ro-: the full runner must exclude it.
        if (literals.includes(`${SECRETS}mcp-revoke-xero-`) && !negated.has(`${SECRETS}mcp-revoke-xero-ro-`)) {
          problems.push(`${where}: a mcp-revoke-xero- grant must exclude mcp-revoke-xero-ro-`);
        }
      }
    } else {
      problems.push(`${where}: project role ${after.role} is not one infra/ grants`);
    }
  }

  if (rc.type === "google_secret_manager_secret_iam_member") {
    const secret = basename(after.secret_id);
    if (!(SECRET_READERS[secret] ?? []).includes(after.member)) {
      problems.push(`${where}: ${after.member} may not read secret ${secret}`);
    }
    if (after.role !== "roles/secretmanager.secretAccessor") problems.push(`${where}: secret role ${after.role}`);
  }

  if (rc.type === "google_cloud_run_v2_service") {
    const tpl = Array.isArray(after.template) ? after.template[0] : after.template;
    const sa = `serviceAccount:${tpl?.service_account ?? ""}`;
    const name = basename(after.name);
    if (!(name in SERVICE_RUNNERS)) problems.push(`${where}: service ${name} is not one infra/ runs`);
    else if (sa !== SERVICE_RUNNERS[name]) {
      problems.push(`${where}: ${name} runs as ${tpl?.service_account || "(default compute account)"}, not its own runner`);
    }
  }

  if (rc.type === "google_cloud_run_v2_service_iam_member") {
    if (!(basename(after.name) in SERVICE_RUNNERS)) problems.push(`${where}: IAM on service ${after.name}`);
    if (after.role !== "roles/run.invoker" || after.member !== "allUsers") {
      problems.push(`${where}: Cloud Run IAM ${after.role} for ${after.member}`);
    }
  }

  return problems;
}

export function checkPlan(plan) {
  return (plan.resource_changes ?? []).flatMap(checkChange);
}

const ALLOWED_PROVIDER = "registry.opentofu.org/hashicorp/google";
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
  const code = stripComments(src);
  const problems = [];
  // A block starts a line: `data "x" "y" {` or `data x y {`, quoted or bare labels.
  for (const m of code.matchAll(/^\s*(data|module|ephemeral|provisioner|provider)\b\s*("?)([A-Za-z0-9_-]*)/gm)) {
    if (m[1] === "provider" && m[3] === "google") continue;
    problems.push(`${name}: ${m[1]} ${m[3] || ""} block is not allowed in infra/`.replace("  ", " "));
  }
  const fn = code.match(FILE_FUNCTIONS);
  if (fn) problems.push(`${name}: ${fn[1]}() is not allowed in infra/`);
  return problems;
}

/** Problems with infra/'s files and lock file, before anything runs them. */
export function checkSource(dir) {
  const problems = [];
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
  console.log("Source guard: infra/ uses only the google provider and no data, module or file-reading code.");
} else if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const plan = JSON.parse(readFileSync(process.argv[2] ?? 0, "utf8"));
  const problems = checkPlan(plan);
  if (problems.length) {
    for (const p of problems) console.log(`::error::${p}`);
    console.log(`\nRefused: ${problems.length} change(s) grant more than infra/ is meant to.`);
    process.exit(1);
  }
  const n = (plan.resource_changes ?? []).length;
  console.log(`Plan guard: ${n} resource change(s) checked, nothing outside what infra/ may grant.`);
}
