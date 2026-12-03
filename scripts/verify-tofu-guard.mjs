#!/usr/bin/env node
// Verifies .github/scripts/check-tofu-plan.mjs, the guard CI runs on every infra/ plan before
// it is applied. Offline: feeds it hand-written plan changes.
//
// Pass criteria: the grants infra/ makes pass (including the replaced project-id binding and
// adopted no-op resources); every way of widening access is refused: an unconditional or
// "||" or foreign-prefix Secret Manager grant, a grant to anyone but the runners, a role
// infra/ doesn't grant, authoritative IAM, IAM on an account, a custom role, a key, a Cloud
// Run service running as another account, and Cloud Run IAM other than public invoke.
// Deletes are allowed.

import { checkPlan } from "../.github/scripts/check-tofu-plan.mjs";

const RUNNER = "serviceAccount:xero-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com";
const RO_RUNNER = "serviceAccount:xero-ro-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com";
const P = "projects/1074937591843/secrets";

const change = (type, after, actions = ["create"], address = `${type}.x`) => ({ address, type, change: { actions, after } });
const projectIam = (role, member, expression, actions) =>
  change("google_project_iam_member", { role, member, condition: expression ? [{ expression, title: "t" }] : [] }, actions);

const allowed = [
  ["refresh-token admin, project number", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("${P}/xero-refresh-token-")`)],
  ["replacing the project-id binding", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("${P}/xero-refresh-token-")`, ["delete", "create"])],
  ["revocation reader with an exclusion", projectIam("roles/secretmanager.secretAccessor", RUNNER, `resource.name.startsWith("${P}/mcp-revoke-xero-") && !resource.name.startsWith("${P}/mcp-revoke-xero-ro-")`)],
  ["read-only refresh-token admin", projectIam("roles/secretmanager.admin", RO_RUNNER, `resource.name.startsWith("${P}/xero-ro-refresh-token-")`)],
  ["secret creator role", projectIam("projects/internal-mcps-496022/roles/xeroMcpSecretCreator", RO_RUNNER)],
  ["adopted unconditional admin, unchanged", projectIam("roles/secretmanager.admin", RUNNER, undefined, ["no-op"])],
  ["deleting the unconditional admin", projectIam("roles/secretmanager.admin", RUNNER, undefined, ["delete"])],
  ["secret accessor for a runner", change("google_secret_manager_secret_iam_member", { role: "roles/secretmanager.secretAccessor", member: RO_RUNNER })],
  ["public invoker", change("google_cloud_run_v2_service_iam_member", { role: "roles/run.invoker", member: "allUsers" })],
  ["service as its runner", change("google_cloud_run_v2_service", { template: [{ service_account: "xero-ro-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com" }] }, ["update"])],
  ["secret shell", change("google_secret_manager_secret", { secret_id: "x" })],
];

const refused = [
  ["unconditional Secret Manager admin", projectIam("roles/secretmanager.admin", RUNNER)],
  ["unconditional accessor", projectIam("roles/secretmanager.secretAccessor", RO_RUNNER)],
  ["condition with ||", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("${P}/xero-refresh-token-") || true`)],
  ["condition on another MCP's secrets", projectIam("roles/secretmanager.secretAccessor", RUNNER, `resource.name.startsWith("${P}/tempo-mcp-jwt-secret")`)],
  ["condition with a project id (matches nothing, or worse later)", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("projects/internal-mcps-496022/secrets/xero-refresh-token-")`)],
  ["condition that is only an exclusion", projectIam("roles/secretmanager.admin", RUNNER, `!resource.name.startsWith("${P}/mcp-revoke-xero-ro-")`)],
  ["condition with another term", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("${P}/xero-refresh-token-") && request.time < timestamp("2099-01-01T00:00:00Z")`)],
  ["grant to the deployer", projectIam("roles/secretmanager.admin", "serviceAccount:xero-mcp-deployer@internal-mcps-496022.iam.gserviceaccount.com", `resource.name.startsWith("${P}/xero-refresh-token-")`)],
  ["a role infra/ doesn't grant", projectIam("roles/owner", RUNNER)],
  ["project IAM binding (authoritative)", change("google_project_iam_binding", { role: "roles/viewer", members: [RUNNER] })],
  ["project IAM policy", change("google_project_iam_policy", {})],
  ["IAM on an account", change("google_service_account_iam_member", { role: "roles/iam.serviceAccountTokenCreator", member: "user:x@example.com" })],
  ["a custom role", change("google_project_iam_custom_role", {}, ["update"])],
  ["an account key", change("google_service_account_key", {})],
  ["secret access for someone else", change("google_secret_manager_secret_iam_member", { role: "roles/secretmanager.secretAccessor", member: "user:x@example.com" })],
  ["secret admin on a secret", change("google_secret_manager_secret_iam_member", { role: "roles/secretmanager.admin", member: RUNNER })],
  ["Cloud Run admin", change("google_cloud_run_v2_service_iam_member", { role: "roles/run.admin", member: "allUsers" })],
  ["service running as the default compute account", change("google_cloud_run_v2_service", { template: [{ service_account: "" }] }, ["update"])],
];

let failures = 0;
for (const [label, rc] of allowed) {
  const problems = checkPlan({ resource_changes: [rc] });
  const ok = problems.length === 0;
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  allowed: ${label}${ok ? "" : `  — ${problems.join("; ")}`}`);
}
for (const [label, rc] of refused) {
  const problems = checkPlan({ resource_changes: [rc] });
  const ok = problems.length > 0;
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  refused: ${label}`);
}
const total = allowed.length + refused.length;
console.log(`\n${total - failures}/${total} checks passed`);
process.exit(failures ? 1 : 0);
