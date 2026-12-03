#!/usr/bin/env node
// Refuses an OpenTofu plan for infra/ that grants anything infra/ isn't meant to grant.
//
//   tofu show -json plan.out | node .github/scripts/check-tofu-plan.mjs
//
// Why: the deploy account applies infra/ on every merge, and it can change project IAM for
// the roles in its allow-list (scripts/bootstrap-ci.sh). Within those roles it could, if a
// change said so, grant them unconditionally or to someone else, which in this shared project
// would reach every MCP's secrets. Review and the plan comment should catch that; this makes
// it a hard stop, on the pull request (plan.yml) and again right before apply (deploy.yaml).
// It lives under .github/, so changing it needs the security team's review (CODEOWNERS).
//
// Rules, for every resource the plan would create or update (deletes and reads only remove
// or look, and are allowed; adopted resources with no change are no-ops):
//   - only resource types in ALLOWED_TYPES; never a whole-policy (_policy) or authoritative
//     (_binding) IAM resource, a custom role, an account key, an identity pool, or IAM on an
//     account (who can act as whom belongs to scripts/bootstrap-ci.sh);
//   - project IAM: members are the two runner accounts only; Secret Manager roles carry a
//     condition whose every resource.name.startsWith(...) names an allowed per-user prefix,
//     with no "||"; the secret-creator custom role is the only unconditional grant;
//   - secret IAM: the runners only, secretAccessor only;
//   - Cloud Run: services run as a runner account; IAM is run.invoker for allUsers only.
// Node built-ins only; dependency-free so CI runs it without npm ci.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const PROJECT_ID = "internal-mcps-496022";
const PROJECT_NUMBER = "1074937591843";
const RUNNERS = new Set([
  `serviceAccount:xero-mcp-runner@${PROJECT_ID}.iam.gserviceaccount.com`,
  `serviceAccount:xero-ro-mcp-runner@${PROJECT_ID}.iam.gserviceaccount.com`,
]);
const SECRET_CREATOR_ROLE = `projects/${PROJECT_ID}/roles/xeroMcpSecretCreator`;
const CONDITIONED_ROLES = new Set(["roles/secretmanager.admin", "roles/secretmanager.secretAccessor"]);
const ALLOWED_PREFIXES = [
  "xero-refresh-token-",
  "xero-ro-refresh-token-",
  "mcp-revoke-xero-",
  "mcp-revoke-xero-ro-",
].map((p) => `projects/${PROJECT_NUMBER}/secrets/${p}`);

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
        for (const lit of literals) {
          if (!ALLOWED_PREFIXES.includes(lit)) problems.push(`${where}: condition prefix ${lit} is not an allowed per-user prefix`);
        }
      }
    } else {
      problems.push(`${where}: project role ${after.role} is not one infra/ grants`);
    }
  }

  if (rc.type === "google_secret_manager_secret_iam_member") {
    if (!RUNNERS.has(after.member)) problems.push(`${where}: secret access for ${after.member}, not a runner account`);
    if (after.role !== "roles/secretmanager.secretAccessor") problems.push(`${where}: secret role ${after.role}`);
  }

  if (rc.type === "google_cloud_run_v2_service") {
    const tpl = Array.isArray(after.template) ? after.template[0] : after.template;
    const sa = `serviceAccount:${tpl?.service_account ?? ""}`;
    if (!RUNNERS.has(sa)) problems.push(`${where}: runs as ${tpl?.service_account ?? "(default compute account)"}, not a runner account`);
  }

  if (rc.type === "google_cloud_run_v2_service_iam_member") {
    if (after.role !== "roles/run.invoker" || after.member !== "allUsers") {
      problems.push(`${where}: Cloud Run IAM ${after.role} for ${after.member}`);
    }
  }

  return problems;
}

export function checkPlan(plan) {
  return (plan.resource_changes ?? []).flatMap(checkChange);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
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
