# Everything below exists already: xero-mcp and the named secrets were created by the retired
# scripts/deploy-shared.sh, and xero-mcp-ro's shell and its signing key by
# scripts/bootstrap-ci.sh. Import blocks adopt them on the first apply instead of recreating
# them, and are no-ops once they are in state. The first plan on the pull request is the check
# that each ID resolves and what drift adopting it shows: review it.

locals {
  run_id   = "projects/${var.project_id}/locations/${var.region}/services"
  secretid = "projects/${var.project_id}/secrets"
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
  for_each = toset(["xero-app-id", "xero-app-secret", "mcp-jwt-secret", "xero-ro-mcp-jwt-secret"])
  to       = google_secret_manager_secret.managed[each.key]
  id       = "${local.secretid}/${each.key}"
}
