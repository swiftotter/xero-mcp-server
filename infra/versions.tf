terraform {
  required_version = ">= 1.8"
  required_providers {
    google = { source = "hashicorp/google", version = "~> 7.0" }
  }
  # Bucket is passed at init: tofu init -backend-config="bucket=internal-mcps-496022-xero-mcp-tofu-state"
  backend "gcs" { prefix = "xero-mcp" }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
