# What CI applies for xero-mcp: both Cloud Run services (the full read/write xero-mcp and the
# read-only xero-mcp-ro, one image), who can invoke them, their runner accounts, the secrets'
# metadata (never values) and every grant the runners hold. Plan on every pull request
# (.github/workflows/plan.yml), apply on merge to main (.github/workflows/deploy.yaml).
#
# What CI can NOT do, by design, lives in scripts/bootstrap-ci.sh, run once by a person: create
# accounts or custom roles, decide who may act as which account, or sign in as anything.
# .github/scripts/check-tofu-plan.mjs refuses, before every apply, any plan that grants
# something this file isn't meant to grant (README > Infrastructure).

locals {
  service    = "xero-mcp"
  ro_service = "xero-mcp-ro"

  runner_sa    = "xero-mcp-runner@${var.project_id}.iam.gserviceaccount.com"
  ro_runner_sa = "xero-ro-mcp-runner@${var.project_id}.iam.gserviceaccount.com"

  public_url    = "https://${local.service}-${var.project_number}.${var.region}.run.app"
  ro_public_url = "https://${local.ro_service}-${var.project_number}.${var.region}.run.app"

  secrets_prefix = "projects/${var.project_number}/secrets"
}

# ---------------------------------------------------------------------------------------------
# xero-mcp: the full service. Exists already (scripts/deploy-shared.sh created it); adopted.
# ---------------------------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "xero_mcp" {
  name                = local.service
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = true

  template {
    service_account                  = google_service_account.runner.email
    timeout                          = "3600s"
    max_instance_request_concurrency = 80

    # Exactly ONE instance, kept warm. max=1 is a correctness requirement, not a cost knob: the
    # server holds one long-lived child per user, and Xero issues single-use rotating refresh
    # tokens, so two instances refreshing one user's token invalidate each other (invalid_grant,
    # a permanent auth break). The OAuth handshake state is in memory too.
    scaling {
      min_instance_count = 1
      max_instance_count = 1
    }

    containers {
      image = var.image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "2Gi" # headroom for the resident per-user children
        }
        cpu_idle = true
      }

      env {
        name  = "GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "PUBLIC_URL"
        value = local.public_url
      }

      dynamic "env" {
        for_each = {
          XERO_APP_CLIENT_ID     = "xero-app-id"
          XERO_APP_CLIENT_SECRET = "xero-app-secret"
          MCP_JWT_SECRET         = "mcp-jwt-secret"
        }
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value
              version = "latest"
            }
          }
        }
      }
    }
  }

  depends_on = [google_secret_manager_secret_iam_member.runner_reads]

  lifecycle {
    prevent_destroy = true
    # Set by whichever tool last deployed (gcloud before this file existed).
    ignore_changes = [client, client_version]
  }
}

# ---------------------------------------------------------------------------------------------
# xero-mcp-ro: the read-only service for the Managed Agents. Same image with READ_ONLY=1:
# read scopes only, eight read tools, an allowlist, its own signing key and secrets
# (src/server-mode.ts). Its shell is created by scripts/bootstrap-ci.sh; adopted.
# ---------------------------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "xero_mcp_ro" {
  name                = local.ro_service
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = true

  template {
    service_account                  = google_service_account.ro_runner.email
    timeout                          = "3600s"
    max_instance_request_concurrency = 80

    # At most one instance, for the same single-use refresh token reason as xero-mcp. Zero when
    # idle: the agents call it in bursts, and a child respawns on the next request.
    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image = var.image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "1Gi"
        }
        cpu_idle          = true
        startup_cpu_boost = true
      }

      env {
        name  = "READ_ONLY"
        value = "1"
      }
      env {
        name  = "GCP_PROJECT"
        value = var.project_id
      }
      env {
        name  = "PUBLIC_URL"
        value = local.ro_public_url
      }
      env {
        name  = "READ_ONLY_ALLOWED_EMAILS"
        value = join(",", var.ro_allowed_emails)
      }
      env {
        name  = "READ_ONLY_ALLOWED_XERO_USER_IDS"
        value = join(",", var.ro_allowed_xero_user_ids)
      }
      env {
        name  = "EXTRA_ALLOWED_REDIRECTS"
        value = join(",", var.ro_extra_allowed_redirects)
      }
      # One service identity is expected; a small cap bounds memory if that changes.
      env {
        name  = "MCP_MAX_CHILDREN"
        value = "4"
      }

      dynamic "env" {
        for_each = {
          XERO_APP_CLIENT_ID     = "xero-app-id"
          XERO_APP_CLIENT_SECRET = "xero-app-secret"
          MCP_RO_JWT_SECRET      = "xero-ro-mcp-jwt-secret"
        }
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = env.value
              version = "latest"
            }
          }
        }
      }
    }
  }

  depends_on = [
    google_secret_manager_secret_iam_member.ro_runner_reads,
    google_project_iam_member.ro_runner_refresh_tokens,
    google_project_iam_member.ro_runner_revocations,
    google_project_iam_member.ro_runner_secret_creator,
  ]

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [client, client_version]
  }
}

# Anyone may reach both services: each is an OAuth server, and /mcp checks its own tokens.
resource "google_cloud_run_v2_service_iam_member" "public" {
  for_each = {
    full = google_cloud_run_v2_service.xero_mcp.name
    ro   = google_cloud_run_v2_service.xero_mcp_ro.name
  }
  location = var.region
  name     = each.value
  role     = "roles/run.invoker"
  member   = "allUsers"
}

output "url" {
  value = local.public_url
}

output "ro_url" {
  value = local.ro_public_url
}
