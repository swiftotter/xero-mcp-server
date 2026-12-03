# Runner accounts, the secrets they read, and every grant they hold. Grants are additive
# google_*_iam_member resources only: this file never replaces a whole policy, so grants other
# MCPs hold in this shared project are untouched.

# ---------------------------------------------------------------------------------------------
# Runner accounts. Both are created by scripts/bootstrap-ci.sh (the pipeline can't create
# accounts) and adopted here, so any drift shows in the plan.
# ---------------------------------------------------------------------------------------------
resource "google_service_account" "runner" {
  account_id   = "xero-mcp-runner"
  display_name = "xero-mcp Cloud Run runner"
}

resource "google_service_account" "ro_runner" {
  account_id   = "xero-ro-mcp-runner"
  display_name = "xero-mcp-ro Cloud Run runner"
}

# ---------------------------------------------------------------------------------------------
# Secrets: metadata only. Values are added by a person (README > Infrastructure > Secrets);
# nothing here reads or writes one. All four exist; adopted.
# ---------------------------------------------------------------------------------------------
resource "google_secret_manager_secret" "managed" {
  for_each  = toset(["xero-app-id", "xero-app-secret", "mcp-jwt-secret", "xero-ro-mcp-jwt-secret"])
  secret_id = each.key

  replication {
    auto {}
  }

  lifecycle {
    prevent_destroy = true
    # Replication can't change in place (it would replace the secret, and with it every value),
    # and labels/annotations may have been set by hand. None of them affect access.
    ignore_changes = [replication, labels, annotations]
  }
}

# xero-mcp reads the Xero app credentials and its own signing key.
resource "google_secret_manager_secret_iam_member" "runner_reads" {
  for_each  = toset(["xero-app-id", "xero-app-secret", "mcp-jwt-secret"])
  secret_id = google_secret_manager_secret.managed[each.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.runner.member
}

# xero-mcp-ro reads the same Xero app credentials (one Xero app, two redirect URIs) and its
# own signing key. Never mcp-jwt-secret: holding it would let the read-only service mint
# full-service tokens.
resource "google_secret_manager_secret_iam_member" "ro_runner_reads" {
  for_each  = toset(["xero-app-id", "xero-app-secret", "xero-ro-mcp-jwt-secret"])
  secret_id = google_secret_manager_secret.managed[each.key].secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.ro_runner.member
}

# ---------------------------------------------------------------------------------------------
# Per-user secrets. Each runner creates `<prefix><xero_userid>` on a user's first sign-in, then
# reads, adds and retires its versions. Those names aren't known in advance, so the grants are
# project-level, conditioned on the name prefix. The condition must use the project NUMBER:
# Secret Manager evaluates resource.name as projects/<number>/secrets/..., and the old
# project-id condition from scripts/deploy-shared.sh matched nothing.
#
# secretmanager.secrets.create is checked against the project, not the new secret's name, so
# it can't be conditioned. It comes alone, in a custom role scripts/bootstrap-ci.sh defines:
# creating a secret grants no access to it or to any other.
# ---------------------------------------------------------------------------------------------
locals {
  secret_creator_role = "projects/${var.project_id}/roles/xeroMcpSecretCreator"
}

# xero-mcp ----------------------------------------------------------------------------------

resource "google_project_iam_member" "runner_refresh_tokens" {
  project = var.project_id
  role    = "roles/secretmanager.admin"
  member  = google_service_account.runner.member
  condition {
    # Same title as the binding it replaces, so the plan shows a replacement, not a new grant.
    title       = "xero-refresh-token-only"
    description = "Restrict admin to per-user refresh-token secrets"
    expression  = "resource.name.startsWith(\"${local.secrets_prefix}/xero-refresh-token-\")"
  }
}

resource "google_project_iam_member" "runner_revocations" {
  project = var.project_id
  role    = "roles/secretmanager.secretAccessor"
  member  = google_service_account.runner.member
  condition {
    title       = "mcp-revoke-xero-only"
    description = "Read per-user revocation not-before secrets (not the read-only service's)"
    expression  = "resource.name.startsWith(\"${local.secrets_prefix}/mcp-revoke-xero-\") && !resource.name.startsWith(\"${local.secrets_prefix}/mcp-revoke-xero-ro-\")"
  }
}

resource "google_project_iam_member" "runner_secret_creator" {
  project = var.project_id
  role    = local.secret_creator_role
  member  = google_service_account.runner.member
}

# KNOWN OVER-GRANT, adopted so it is visible and removable by code. xero-mcp-runner holds
# roles/secretmanager.admin on the WHOLE project, unconditionally: it can read every secret of
# every MCP in internal-mcps-496022. It exists because the conditional grant above never
# matched (project id, not number) and create can't be conditioned. With the two grants above
# it is no longer needed. It is kept for this change only so the full service's behaviour can't
# change underneath its users; xero-mcp-ro runs with the conditional grants alone and proves
# them. Follow-up: delete this block (and its import) once xero-mcp-ro has signed in and
# refreshed in production. The plan will show it being destroyed.
resource "google_project_iam_member" "runner_secretmanager_admin_unconditional" {
  project = var.project_id
  role    = "roles/secretmanager.admin"
  member  = google_service_account.runner.member
}

# xero-mcp-ro -------------------------------------------------------------------------------

resource "google_project_iam_member" "ro_runner_refresh_tokens" {
  project = var.project_id
  role    = "roles/secretmanager.admin"
  member  = google_service_account.ro_runner.member
  condition {
    title       = "xero-ro-refresh-token-only"
    description = "Restrict admin to the read-only service's per-user refresh-token secrets"
    expression  = "resource.name.startsWith(\"${local.secrets_prefix}/xero-ro-refresh-token-\")"
  }
}

resource "google_project_iam_member" "ro_runner_revocations" {
  project = var.project_id
  role    = "roles/secretmanager.secretAccessor"
  member  = google_service_account.ro_runner.member
  condition {
    title       = "mcp-revoke-xero-ro-only"
    description = "Read the read-only service's per-user revocation not-before secrets"
    expression  = "resource.name.startsWith(\"${local.secrets_prefix}/mcp-revoke-xero-ro-\")"
  }
}

resource "google_project_iam_member" "ro_runner_secret_creator" {
  project = var.project_id
  role    = local.secret_creator_role
  member  = google_service_account.ro_runner.member
}
