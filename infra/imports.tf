# Everything below exists already: created by scripts/deploy-shared.sh before this directory
# existed, or as a shell by scripts/bootstrap-ci.sh. Import blocks adopt it on the first apply
# instead of recreating it, and are no-ops once it is in state. The first plan on the pull
# request is the check that each ID resolves and what drift adopting it shows: review it.

locals {
  sa_id    = "projects/${var.project_id}/serviceAccounts"
  run_id   = "projects/${var.project_id}/locations/${var.region}/services"
  secretid = "projects/${var.project_id}/secrets"
}

import {
  to = google_service_account.runner
  id = "${local.sa_id}/${local.runner_sa}"
}

import {
  to = google_service_account.ro_runner
  id = "${local.sa_id}/${local.ro_runner_sa}"
}

import {
  to = google_cloud_run_v2_service.xero_mcp
  id = "${local.run_id}/${local.service}"
}

import {
  to = google_cloud_run_v2_service.xero_mcp_ro
  id = "${local.run_id}/${local.ro_service}"
}

import {
  to = google_cloud_run_v2_service_iam_member.public["full"]
  id = "${local.run_id}/${local.service} roles/run.invoker allUsers"
}

import {
  for_each = toset(["xero-app-id", "xero-app-secret", "mcp-jwt-secret", "xero-ro-mcp-jwt-secret"])
  to       = google_secret_manager_secret.managed[each.key]
  id       = "${local.secretid}/${each.key}"
}

import {
  for_each = toset(["xero-app-id", "xero-app-secret", "mcp-jwt-secret"])
  to       = google_secret_manager_secret_iam_member.runner_reads[each.key]
  id       = "${local.secretid}/${each.key} roles/secretmanager.secretAccessor serviceAccount:${local.runner_sa}"
}

# The project-id-conditioned binding from scripts/deploy-shared.sh. Its config now uses the
# project number, so the plan replaces it.
import {
  to = google_project_iam_member.runner_refresh_tokens
  id = "${var.project_id} roles/secretmanager.admin serviceAccount:${local.runner_sa} xero-refresh-token-only"
}

import {
  to = google_project_iam_member.runner_secretmanager_admin_unconditional
  id = "${var.project_id} roles/secretmanager.admin serviceAccount:${local.runner_sa}"
}
