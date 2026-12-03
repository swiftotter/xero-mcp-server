#!/usr/bin/env bash
#
# Retired. This script used to deploy the shared xero-mcp Cloud Run service and
# create its IAM bindings by hand with gcloud. Everything it did is now code:
#
#   infra/                     OpenTofu: both Cloud Run services (xero-mcp and the
#                              read-only xero-mcp-ro) and the named secrets' metadata.
#                              No IAM: CI can't change IAM at all. The Plan workflow
#                              shows the change on each pull request; the Deploy
#                              workflow applies it on merge to main, keylessly.
#   scripts/bootstrap-ci.sh    All IAM, reviewed and run by a person: runner accounts
#                              and every grant, the state bucket, plan/deploy accounts,
#                              keyless sign-in and custom roles. Prints its commands;
#                              --execute runs them.
#
# To deploy, merge to main. To roll back, run the Deploy workflow with an existing
# image_tag. See README.md > Infrastructure.
echo "scripts/deploy-shared.sh is retired: deploys go through infra/ (OpenTofu) via the Deploy workflow on merge to main." >&2
echo "See README.md > Infrastructure, and scripts/bootstrap-ci.sh for one-time setup." >&2
exit 1
