variable "project_id" {
  type    = string
  default = "internal-mcps-496022"
}

# Used in the public URLs. Hard-coded so neither CI identity needs to read the project.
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

variable "ro_image" {
  description = "xero-mcp-ro's own image, set only when deploy.yaml rolls back (each service to the image it last ran). Empty: the same image as xero-mcp."
  type        = string
  default     = ""
  validation {
    condition     = var.ro_image == "" || can(regex("^us-central1-docker\\.pkg\\.dev/internal-mcps-496022/xero-mcp/server(:[A-Za-z0-9._-]+|@sha256:[0-9a-f]{64})$", var.ro_image))
    error_message = "ro_image must be empty or from us-central1-docker.pkg.dev/internal-mcps-496022/xero-mcp/server, by tag or digest."
  }
}

# Who may sign in to the read-only service (xero-mcp-ro). Fails closed: both empty refuses
# everyone, which is where it starts.
#
# The primary gate is the Xero user id, which Xero assigns and nobody signing in can choose.
# To admit a user (ops-agents@swiftotter.com first): they Connect, the sign-in is refused, and
# the refusal page in their browser shows their xero_userid and email (the [oauth] log line has
# the id and a sha256 of the email, never the email). Check the email,
# add the id here by pull request, and they Connect again. Removing an id ends that user's
# access once the change deploys: refresh and /mcp re-check this list, not only sign-in.
variable "ro_allowed_xero_user_ids" {
  type    = list(string)
  default = []
  validation {
    condition     = alltrue([for id in var.ro_allowed_xero_user_ids : can(regex("^[A-Za-z0-9_.-]{1,128}$", id))])
    error_message = "each entry must be a Xero user id (letters, digits, _ . and -)."
  }
}

# Emails match only when Xero's userinfo reports email_verified as true. Xero doesn't appear to
# send that claim, so an email here admits nobody today; prefer ro_allowed_xero_user_ids.
variable "ro_allowed_emails" {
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
