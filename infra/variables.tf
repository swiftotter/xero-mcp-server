variable "project_id" {
  type    = string
  default = "internal-mcps-496022"
}

# Used in IAM conditions and public URLs. Secret Manager evaluates resource.name in the
# projects/<NUMBER>/secrets/... form, so a condition written with the project id matches
# nothing. Hard-coded so neither CI identity needs to read the project.
variable "project_number" {
  type    = string
  default = "1074937591843"
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "image" {
  description = "Container image both services run. CI passes it on every plan and apply: the image xero-mcp runs now (plan), or the one it just pushed, by digest (apply)."
  type        = string
  validation {
    condition     = can(regex("^us-central1-docker\\.pkg\\.dev/internal-mcps-496022/xero-mcp/server(:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})$", var.image))
    error_message = "image must be from us-central1-docker.pkg.dev/internal-mcps-496022/xero-mcp/server, by tag or digest."
  }
}

# Who may sign in to the read-only service (xero-mcp-ro). Both empty refuses everyone.
# The Managed Agents' Xero user; its Xero user id isn't known until it first signs in.
variable "ro_allowed_emails" {
  type    = list(string)
  default = ["ops-agents@swiftotter.com"]
}

variable "ro_allowed_xero_user_ids" {
  type    = list(string)
  default = []
}

# OAuth redirect URIs the read-only service accepts besides the Claude callbacks and
# loopback, matched exactly. Add the Claude Console vault's callback here once it is known.
variable "ro_extra_allowed_redirects" {
  type    = list(string)
  default = []
  validation {
    condition     = alltrue([for u in var.ro_extra_allowed_redirects : can(regex("^https://[^#@ ,]+$", u))])
    error_message = "each redirect must be an https URL with no fragment, credentials, spaces or commas."
  }
}
