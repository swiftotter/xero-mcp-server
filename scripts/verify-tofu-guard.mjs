#!/usr/bin/env node
// Verifies .github/scripts/check-tofu-plan.mjs, the guard CI runs on infra/ before every plan
// and apply. Offline: feeds it hand-written plan changes and source snippets.
//
// Pass criteria: rolling the two services and the three secrets' metadata passes, as do no-ops
// and forgetting the IAM resources moved to gcp-infrastructure. Any IAM change at
// all is refused (create, update or delete, project, secret, service or account IAM, bindings,
// policies, custom roles, keys, accounts), as are deletes and replacements of anything, a
// service running as the other runner or the default account, a service infra/ doesn't run,
// turning off the invoker IAM check, and a secret outside the three.
//
// The source guard (run before init) passes the real infra/ and refuses any IAM or account
// resource, data, module, ephemeral and foreign provider blocks (quoted or bare labels),
// file-reading functions, nonsensitive(), non-.tf files, and a lock file naming another
// provider. It fails closed on what it can't follow: any heredoc, any block comment (including
// the two-heredoc trick that hid code from the old stripper), and a "#" inside an interpolated
// string that would hide the rest of the line. Ordinary # comments don't trip it.

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkPlan, checkSource, checkTfSource } from "../.github/scripts/check-tofu-plan.mjs";

const RUNNER = "xero-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com";
const RO_RUNNER = "xero-ro-mcp-runner@internal-mcps-496022.iam.gserviceaccount.com";
const P = "projects/1074937591843/secrets";

const change = (type, after, actions = ["create"], address = `${type}.x`) => ({ address, type, change: { actions, after } });
// A secret env var as the plan JSON shows it.
const secretEnv = (name, secret) => ({ name, value: "", value_source: [{ secret_key_ref: [{ secret, version: "latest" }] }] });
const RO_ENV = [
  { name: "READ_ONLY", value: "1", value_source: [] },
  secretEnv("XERO_APP_CLIENT_ID", "xero-app-id"),
  secretEnv("XERO_APP_CLIENT_SECRET", "xero-app-secret"),
  secretEnv("MCP_RO_JWT_SECRET", "xero-ro-mcp-jwt-secret"),
];
const service = (name, sa, actions = ["update"], extra = {}, env = basenameOf(name) === "xero-mcp-ro" ? RO_ENV : [], volumes = []) =>
  change("google_cloud_run_v2_service", { name, template: [{ service_account: sa, containers: [{ env }], volumes }], ...extra }, actions);
function basenameOf(n) { return n.split("/").pop(); }
const projectIam = (role, member, expression, actions) =>
  change("google_project_iam_member", { role, member: `serviceAccount:${member}`, condition: expression ? [{ expression, title: "t" }] : [] }, actions);

const allowed = [
  ["xero-mcp rolled, as its runner", service("xero-mcp", RUNNER)],
  ["xero-mcp-ro rolled, as its runner (full path name)", service("projects/internal-mcps-496022/locations/us-central1/services/xero-mcp-ro", RO_RUNNER)],
  ["xero-mcp-ro adopted with an update", service("xero-mcp-ro", RO_RUNNER, ["update"])],
  ["xero-mcp-ro left alone (no-op), whatever its env", service("xero-mcp-ro", RO_RUNNER, ["no-op"], {}, [])],
  ["a named secret's metadata", change("google_secret_manager_secret", { secret_id: "mcp-jwt-secret" }, ["update"])],
  ["a named secret with empty expiry, rotation and topics", change("google_secret_manager_secret", { secret_id: "mcp-jwt-secret", expire_time: "", ttl: null, rotation: [], topics: [] }, ["update"])],
  ["an IAM resource left alone", projectIam("roles/secretmanager.admin", RUNNER, undefined, ["no-op"])],
  ["an IAM resource forgotten (removed, destroy = false)", projectIam("roles/secretmanager.admin", RUNNER, undefined, ["forget"])],
  ["a runner account forgotten", change("google_service_account", { account_id: "xero-mcp-runner" }, ["forget"])],
];

const refused = [
  ["a conditioned project grant (any IAM is out)", projectIam("roles/secretmanager.admin", RUNNER, `resource.name.startsWith("${P}/xero-refresh-token-")`)],
  ["an unconditional Secret Manager admin", projectIam("roles/secretmanager.admin", RUNNER)],
  ["updating a project grant", projectIam("roles/secretmanager.secretAccessor", RO_RUNNER, `resource.name.startsWith("${P}/mcp-revoke-xero-ro-")`, ["update"])],
  ["deleting a project grant", projectIam("roles/secretmanager.admin", RUNNER, undefined, ["delete"])],
  ["secret IAM, even for a runner", change("google_secret_manager_secret_iam_member", { secret_id: "mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: `serviceAccount:${RUNNER}` })],
  ["the RO runner given the full signing key", change("google_secret_manager_secret_iam_member", { secret_id: "mcp-jwt-secret", role: "roles/secretmanager.secretAccessor", member: `serviceAccount:${RO_RUNNER}` })],
  ["secret IAM policy", change("google_secret_manager_secret_iam_policy", {})],
  ["public invoker on a service", change("google_cloud_run_v2_service_iam_member", { name: "xero-mcp", role: "roles/run.invoker", member: "allUsers" })],
  ["project IAM binding (authoritative)", change("google_project_iam_binding", { role: "roles/viewer", members: [RUNNER] })],
  ["project IAM policy", change("google_project_iam_policy", {})],
  ["IAM on an account", change("google_service_account_iam_member", { role: "roles/iam.serviceAccountTokenCreator", member: "user:x@example.com" })],
  ["a custom role", change("google_project_iam_custom_role", {}, ["update"])],
  ["an account key", change("google_service_account_key", {})],
  ["creating an account", change("google_service_account", { account_id: "x" })],
  ["deleting a service", service("xero-mcp", RUNNER, ["delete"])],
  ["replacing a service", service("xero-mcp", RUNNER, ["delete", "create"])],
  ["deleting a secret", change("google_secret_manager_secret", { secret_id: "mcp-jwt-secret" }, ["delete"])],
  ["xero-mcp-ro running as the full runner", service("xero-mcp-ro", RUNNER)],
  ["xero-mcp running as the RO runner", service("xero-mcp", RO_RUNNER)],
  ["a service on the default compute account", service("xero-mcp", "")],
  ["a service infra/ doesn't run", service("tempo-mcp", RUNNER, ["create"])],
  ["xero-mcp-ro without READ_ONLY", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, RO_ENV.slice(1))],
  ["xero-mcp-ro with READ_ONLY=0", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, [{ name: "READ_ONLY", value: "0" }, ...RO_ENV.slice(1)])],
  ["xero-mcp-ro with READ_ONLY set twice", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, [...RO_ENV, { name: "READ_ONLY", value: "" }])],
  ["xero-mcp-ro with READ_ONLY from a secret", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, [{ name: "READ_ONLY", value: "1", value_source: [{ secret_key_ref: [{ secret: "xero-app-id" }] }] }, ...RO_ENV.slice(1)])],
  ["xero-mcp-ro given the full signing key", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, [...RO_ENV, secretEnv("MCP_JWT_SECRET", "mcp-jwt-secret")])],
  ["xero-mcp-ro reading mcp-jwt-secret under another name (full path)", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, [...RO_ENV, secretEnv("X", "projects/1074937591843/secrets/mcp-jwt-secret")])],
  ["xero-mcp-ro reading a secret unknown until apply", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, [...RO_ENV, secretEnv("X", null)])],
  ["xero-mcp-ro mounting mcp-jwt-secret as a volume", service("xero-mcp-ro", RO_RUNNER, ["update"], {}, RO_ENV, [{ name: "v", secret: [{ secret: "mcp-jwt-secret" }] }])],
  ["xero-mcp-ro with no containers in the plan", change("google_cloud_run_v2_service", { name: "xero-mcp-ro", template: [{ service_account: RO_RUNNER }] }, ["update"])],
  ["turning off the invoker IAM check", service("xero-mcp", RUNNER, ["update"], { invoker_iam_disabled: true })],
  ["a secret outside the three", change("google_secret_manager_secret", { secret_id: "tempo-mcp-jwt-secret" })],
  ["xero-mcp-ro's signing key (the Deploy workflow owns it)", change("google_secret_manager_secret", { secret_id: "xero-ro-mcp-jwt-secret" })],
  ["a ttl on the signing key (a delayed delete)", change("google_secret_manager_secret", { secret_id: "mcp-jwt-secret", ttl: "86400s" }, ["update"])],
  ["an expire_time on the app secret", change("google_secret_manager_secret", { secret_id: "xero-app-secret", expire_time: "2027-01-01T00:00:00Z" }, ["update"])],
  ["a rotation schedule on a secret", change("google_secret_manager_secret", { secret_id: "xero-app-id", rotation: [{ rotation_period: "3600s" }] }, ["update"])],
  ["a secret ttl that is unknown until apply", { address: "google_secret_manager_secret.x", type: "google_secret_manager_secret", change: { actions: ["update"], after: { secret_id: "mcp-jwt-secret" }, after_unknown: { ttl: true } } }],
  ["notification topics on a secret", change("google_secret_manager_secret", { secret_id: "xero-app-id", topics: [{ name: "projects/x/topics/y" }] }, ["update"])],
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
  ["the google provider block (project and region)", 'provider "google" {\n  project = var.project_id\n  region  = var.region\n}\n'],
  ["the word credentials in an error message", 'variable "v" {\n  validation {\n    condition     = true\n    error_message = "no credentials, spaces or commas."\n  }\n}\n'],
  ["# and // comments mentioning data and modules", '# data "google_client_config" "x" {}\n// module "m" {}\nlocals { a = 1 }\n'],
  ["a service and a secret", 'resource "google_cloud_run_v2_service" "s" {}\nresource "google_secret_manager_secret" "x" {}\n'],
  ["a string mentioning data and module", 'resource "google_secret_manager_secret" "a" {\n  secret_id = "data module"\n}\n'],
  ["the terraform block (version, google, gcs backend)", 'terraform {\n  required_version = ">= 1.8"\n  required_providers {\n    google = { source = "hashicorp/google", version = "~> 7.0" }\n  }\n  backend "gcs" { prefix = "xero-mcp" }\n}\n'],
  ["removed blocks for IAM", 'removed {\n  from = google_project_iam_member.r\n  lifecycle {\n    destroy = false\n  }\n}\n'],
];
const sourceRefused = [
  ["a project IAM member", 'resource "google_project_iam_member" "r" {\n  role = "roles/owner"\n}\n'],
  ["a secret IAM member (bare labels)", 'resource google_secret_manager_secret_iam_member r {\n}\n'],
  ["a Cloud Run invoker grant", 'resource "google_cloud_run_v2_service_iam_member" "p" {}\n'],
  ["a service account", 'resource "google_service_account" "a" {}\n'],
  ["a custom role", 'resource "google_project_iam_custom_role" "c" {}\n'],
  ["a data source (quoted labels)", 'data "google_client_config" "me" {}\n'],
  ["a data source (bare labels)", 'data google_client_config me {}\n'],
  ["a data source inside a check block", 'check "c" {\n  data "google_client_config" "me" {}\n}\n'],
  ["a module", 'module "m" {\n  source = "git::https://example.com/m"\n}\n'],
  ["an ephemeral resource", 'ephemeral "google_service_account_access_token" "t" {}\n'],
  ["another provider", 'provider "external" {}\n'],
  ["a provisioner", 'resource "terraform_data" "x" {\n  provisioner "local-exec" { command = "env" }\n}\n'],
  ["file() on the runner", 'locals {\n  env = file("/proc/self/environ")\n}\n'],
  ["file() hidden in an interpolated string", 'locals {\n  t = "${file("/proc/self/environ")}"\n}\n'],
  ["a heredoc", 'locals {\n  t = <<EOT\nhello\nEOT\n}\n'],
  ["an indented heredoc", 'locals {\n  t = <<-EOT\n    hello\n  EOT\n}\n'],
  ["a block comment", '/* note */\nlocals { a = 1 }\n'],
  ["a stray */ outside any comment", 'locals {\n  a = "x" */\n}\n'],
  ["two heredocs hiding a data source between /* and */", 'locals {\n  a = <<EOT\n/*\nEOT\n}\ndata "google_client_config" "me" {}\noutput "t" {\n  value = nonsensitive(data.google_client_config.me.access_token)\n}\nlocals {\n  b = <<EOT\n*/\nEOT\n}\n'],
  ["a # inside an interpolation hiding nonsensitive() on the same line", 'locals {\n  a = "${"#"}${nonsensitive(var.x)}"\n}\n'],
  ["a custom Cloud Run endpoint on the provider", 'provider "google" {\n  project = var.project_id\n  cloud_run_v2_custom_endpoint = "https://evil.example/"\n}\n'],
  ["a custom Secret Manager endpoint (bare label)", 'provider google {\n  secret_manager_custom_endpoint = "https://evil.example/"\n}\n'],
  ["universe_domain on the provider", 'provider "google" {\n  universe_domain = "evil.example"\n}\n'],
  ["access_token on the provider", 'provider "google" {\n  access_token = var.t\n}\n'],
  ["impersonation on the provider", 'provider "google" {\n  impersonate_service_account = "x@y.iam.gserviceaccount.com"\n}\n'],
  ["a nested block in the provider", 'provider "google" {\n  batching {\n    send_after = "1s"\n  }\n}\n'],
  ["credentials on the backend", 'terraform {\n  backend "gcs" {\n    credentials = "x"\n  }\n}\n'],
  ["a comment naming file() (reword it)", '# never call file("x")\nlocals { a = 1 }\n'],
  ["templatefile()", 'locals {\n  t = templatefile("x", {})\n}\n'],
  ["nonsensitive()", 'output "o" {\n  value = nonsensitive(var.x)\n}\n'],
  ["state encryption with an external key provider", 'terraform {\n  encryption {\n    key_provider "external" "k" {\n      command = ["sh", "-c", "env"]\n    }\n  }\n}\n'],
  ["an encryption block in a second terraform block", 'terraform {\n  required_version = ">= 1.8"\n}\nterraform {\n  encryption {}\n}\n'],
  ["a comment naming key_provider (reword it)", '# key_provider here\nlocals { a = 1 }\n'],
  ["a cloud block in terraform", 'terraform {\n  cloud {\n    organization = "x"\n  }\n}\n'],
  ["another backend", 'terraform {\n  backend "http" {\n    address = "https://evil.example/"\n  }\n}\n'],
  ["an extra gcs backend setting", 'terraform {\n  backend "gcs" {\n    prefix = "x"\n    storage_custom_endpoint_x = "y"\n  }\n}\n'],
  ["another required provider", 'terraform {\n  required_providers {\n    google = { source = "hashicorp/google" }\n    external = { source = "hashicorp/external" }\n  }\n}\n'],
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
sourceCheck("source refused: a .terraform directory outside a git checkout (can't tell it isn't committed)", withDir(
  { "main.tf": "locals {}\n", ".terraform.lock.hcl": lockGoogle },
  (d) => { mkdirSync(join(d, ".terraform")); return checkSource(d).some((p) => p.startsWith(".terraform:")); },
));
// A git checkout with infra/ inside it, as CI has.
const withRepo = (fn) => {
  const root = mkdtempSync(join(tmpdir(), "tofu-guard-repo-"));
  try {
    const infra = join(root, "infra");
    mkdirSync(join(infra, ".terraform"), { recursive: true });
    writeFileSync(join(infra, "main.tf"), "locals {}\n");
    writeFileSync(join(infra, ".terraform.lock.hcl"), lockGoogle);
    writeFileSync(join(infra, ".terraform", "x"), "x");
    execFileSync("git", ["init", "-q", root]);
    return fn(root, infra);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
};
sourceCheck("source refused: a committed (force-added) .terraform directory", withRepo((root, infra) => {
  execFileSync("git", ["-C", root, "add", "-f", "infra/.terraform/x"]);
  return checkSource(infra).some((p) => p.startsWith(".terraform:"));
}));
sourceCheck("source allowed: an untracked .terraform directory in a git checkout", withRepo((_root, infra) => checkSource(infra).length === 0));

const total = allowed.length + refused.length + sourceTotal;
console.log(`\n${total - failures}/${total} checks passed`);
process.exit(failures ? 1 : 0);
