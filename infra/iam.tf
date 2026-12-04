# Secrets' metadata, and the IAM this directory used to hold.
#
# Zero trust for the pipeline: CI can't change IAM at all. Every grant (the runners' reads of
# the named secrets, their project-number-conditioned per-user grants, who may invoke the two
# services, who may act as the runners) and both runner accounts are in
# gcp-infrastructure (internal-mcps-xero.tf), applied by that repo's pipeline on merge (README > Infrastructure). The
# plan guard refuses any IAM resource here, so a merged change can't bring one back.

# ---------------------------------------------------------------------------------------------
# Secrets: metadata only. Values are added by a person (README > Infrastructure > Secrets);
# nothing here reads or writes one, and nothing here sets who can read one. All three exist;
# adopted. xero-mcp-ro's signing key is created by the deploy workflow, not here.
# ---------------------------------------------------------------------------------------------
resource "google_secret_manager_secret" "managed" {
  for_each  = toset(["xero-app-id", "xero-app-secret", "mcp-jwt-secret"])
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

# ---------------------------------------------------------------------------------------------
# Moved out of OpenTofu into gcp-infrastructure (internal-mcps-xero.tf). `destroy = false` takes them out of state
# without touching GCP: the bindings and accounts stay exactly as the script set them. Where
# state never held them (this directory was never applied before this change), these are
# no-ops.
# ---------------------------------------------------------------------------------------------
removed {
  from = google_service_account.runner
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_service_account.ro_runner
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_secret_manager_secret_iam_member.runner_reads
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_secret_manager_secret_iam_member.ro_runner_reads
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.runner_refresh_tokens
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.runner_revocations
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.runner_secret_creator
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.runner_secretmanager_admin_unconditional
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.ro_runner_refresh_tokens
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.ro_runner_revocations
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_project_iam_member.ro_runner_secret_creator
  lifecycle {
    destroy = false
  }
}

removed {
  from = google_cloud_run_v2_service_iam_member.public
  lifecycle {
    destroy = false
  }
}
