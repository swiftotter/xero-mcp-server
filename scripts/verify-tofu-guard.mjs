#!/usr/bin/env node
// Verifies .github/scripts/check-tofu-plan.mjs, the guard CI runs on every infra/ plan before
// it is applied. Offline: feeds it hand-written plan changes.
//
// Pass criteria: the grants infra/ makes pass (including the replaced project-id binding and
// adopted no-op resources); every way of widening access is refused: an unconditional or
// "||" or foreign-prefix Secret Manager grant, a grant to anyone but the runners, a role
// infra/ doesn't grant, authoritative IAM, IAM on an account, a custom role, a key, a Cloud
// Run service running as another account, and Cloud Run IAM other than public invoke. Each
// runner is held to its own prefixes, secrets and service, so the read-only/full separation
// can't be undone by swapping accounts. Deletes are allowed.
//
// The source guard (run before init) passes the real infra/ and refuses data, module,
// ephemeral and foreign provider blocks (quoted or bare labels), file-reading functions,
// nonsensitive(), non-.tf files, and a lock file naming another provider; comments don't trip it.

import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPlan, checkSource, checkTfSource } from "../.github/scripts/check-tofu-plan.mjs";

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
  ["read-only runner reads the Xero app id", change("google_secret_manager_secret_iam_member", { secret_id: "xero-app-id", role: "roles/secretmanager.secretAccessor", member: RO_RUNNER })],
  ["read-only runner reads its own key (full path)", change("google_secret_manager_secret_iam_member", { secret_id: "projects/internal-mcps-496022/secrets/xero-ro-mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: RO_RUNNER })],
  ["full runner reads mcp-jwt-secret", change("google_secret_manager_secret_iam_member", { secret_id: "mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: RUNNER })],
  ["public invoker", change("google_cloud_run_v2_service_iam_member", { name: "projects/internal-mcps-496022/locations/us-central1/services/xero-mcp", role: "roles/run.invoker", member: "allUsers" })],
  ["read-only service as its runner", change("google_cloud_run_v2_service", { name: "xero-mcp-ro", template: [{ service_account: "xero-ro-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com" }] }, ["update"])],
  ["full service as its runner", change("google_cloud_run_v2_service", { name: "xero-mcp", template: [{ service_account: "xero-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com" }] }, ["update"])],
  ["read-only revocation reader", projectIam("roles/secretmanager.secretAccessor", RO_RUNNER, `resource.name.startsWith("${P}/mcp-revoke-xero-ro-")`)],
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
  ["secret access for someone else", change("google_secret_manager_secret_iam_member", { secret_id: "xero-app-id", role: "roles/secretmanager.secretAccessor", member: "user:x@example.com" })],
  ["secret admin on a secret", change("google_secret_manager_secret_iam_member", { secret_id: "xero-app-id", role: "roles/secretmanager.admin", member: RUNNER })],
  ["read-only runner given the full signing key", change("google_secret_manager_secret_iam_member", { secret_id: "mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: RO_RUNNER })],
  ["full runner given the read-only signing key", change("google_secret_manager_secret_iam_member", { secret_id: "xero-ro-mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: RUNNER })],
  ["a runner given another MCP's secret", change("google_secret_manager_secret_iam_member", { secret_id: "tempo-mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: RUNNER })],
  ["read-only runner on the full refresh tokens", projectIam("roles/secretmanager.admin", RO_RUNNER, `resource.name.startsWith("${P}/xero-refresh-token-")`)],
  ["full runner on the read-only refresh tokens", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("${P}/xero-ro-refresh-token-")`)],
  ["full revocation reader without the -ro- exclusion", projectIam("roles/secretmanager.secretAccessor", RUNNER, `resource.name.startsWith("${P}/mcp-revoke-xero-")`)],
  ["Cloud Run admin", change("google_cloud_run_v2_service_iam_member", { name: "xero-mcp", role: "roles/run.admin", member: "allUsers" })],
  ["invoker on another MCP's service", change("google_cloud_run_v2_service_iam_member", { name: "tempo-mcp", role: "roles/run.invoker", member: "allUsers" })],
  ["service running as the default compute account", change("google_cloud_run_v2_service", { name: "xero-mcp", template: [{ service_account: "" }] }, ["update"])],
  ["read-only service running as the full runner", change("google_cloud_run_v2_service", { name: "xero-mcp-ro", template: [{ service_account: "xero-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com" }] }, ["update"])],
  ["a service infra/ doesn't run", change("google_cloud_run_v2_service", { name: "tempo-mcp", template: [{ service_account: "xero-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com" }] })],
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
// Source guard ---------------------------------------------------------------------------
const sourceAllowed = [
  ["the google provider block", 'provider "google" {\n  project = var.project_id\n}\n'],
  ["comments mentioning data, file() and modules", '# data "google_client_config" "x" {}\n// file("/proc/self/environ")\n/* module "m" {} */\nlocals { a = 1 }\n'],
  ["a string mentioning data and module", 'resource "google_service_account" "a" {\n  description = "data module"\n}\n'],
];
const sourceRefused = [
  ["a data source (quoted labels)", 'data "google_client_config" "me" {}\n'],
  ["a data source (bare labels)", 'data google_client_config me {}\n'],
  ["a data source inside a check block", 'check "c" {\n  data "google_client_config" "me" {}\n}\n'],
  ["a module", 'module "m" {\n  source = "git::https://example.com/m"\n}\n'],
  ["an ephemeral resource", 'ephemeral "google_service_account_access_token" "t" {}\n'],
  ["another provider", 'provider "external" {}\n'],
  ["a provisioner", 'resource "terraform_data" "x" {\n  provisioner "local-exec" { command = "env" }\n}\n'],
  ["file() on the runner", 'locals {\n  env = file("/proc/self/environ")\n}\n'],
  ["file() hidden in an interpolated string", 'locals {\n  t = "${file("/proc/self/environ")}"\n}\n'],
  ["templatefile()", 'locals {\n  t = templatefile("x", {})\n}\n'],
  ["nonsensitive()", 'output "o" {\n  value = nonsensitive(var.x)\n}\n'],
];
const lockGoogle = 'provider "registry.opentofu.org/hashicorp/google" {\n  version = "7.46.2"\n}\n';
let sourceTotal = 0;
const sourceCheck = (label, ok) => {
  sourceTotal++;
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}`);
};
for (const [label, src] of sourceAllowed) sourceCheck(`source allowed: ${label}`, checkTfSource("x.tf", src).length === 0);
for (const [label, src] of sourceRefused) sourceCheck(`source refused: ${label}`, checkTfSource("x.tf", src).length > 0);
sourceCheck("source allowed: the real infra/", checkSource(new URL("../infra", import.meta.url).pathname).length === 0);
const withDir = (files, fn) => {
  const dir = mkdtempSync(join(tmpdir(), "tofu-guard-"));
  try {
    for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};
sourceCheck("source refused: a lock file naming another provider", withDir(
  { "main.tf": "locals {}\n", ".terraform.lock.hcl": lockGoogle + 'provider "registry.opentofu.org/hashicorp/external" {\n}\n' },
  (d) => checkSource(d).length > 0,
));
sourceCheck("source refused: a missing lock file", withDir({ "main.tf": "locals {}\n" }, (d) => checkSource(d).length > 0));
sourceCheck("source refused: a .tf.json file", withDir(
  { "main.tf": "locals {}\n", "x.tf.json": '{"data":{}}', ".terraform.lock.hcl": lockGoogle },
  (d) => checkSource(d).length > 0,
));

const total = allowed.length + refused.length + sourceTotal;
console.log(`\n${total - failures}/${total} checks passed`);
process.exit(failures ? 1 : 0);
