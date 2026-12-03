#!/usr/bin/env bash
# One-time setup of what xero-mcp's pipeline must not be able to change about itself: the CI
# accounts and how GitHub signs in as them, the tofu state bucket, the custom roles, which
# accounts may act as which, and the shells infra/ adopts. Everything else (both Cloud Run
# services, the runners' grants, the secrets' metadata) is in infra/ and CI applies it.
#
# Prints every command by default. Run it as a person with IAM admin on the project:
#   scripts/bootstrap-ci.sh --execute            set up, or bring back to what this file says
#   scripts/bootstrap-ci.sh --execute --finish   also remove the deploy account's old, wider
#                                                access and its JSON keys. Run this once the
#                                                first deploy through infra/ succeeds.
# Safe to re-run: existing resources are left alone, and anything with a desired state (role
# permissions, IAM bindings) is brought to it.
#
# Never puts a secret on a command line or in a file: the read-only service's signing key is
# generated and piped straight into Secret Manager.
set -euo pipefail

PROJECT=internal-mcps-496022
REGION=us-central1
SVC=xero-mcp
RO_SVC=xero-mcp-ro
REPO=swiftotter/xero-mcp-server
REPO_ID=1222726683 # a numeric id, so a renamed or re-created repo can't inherit trust
STATE_BUCKET="${PROJECT}-${SVC}-tofu-state"
REGISTRY=xero-mcp # Artifact Registry repository; images are …/xero-mcp/server

RUNNER_SA="${SVC}-runner@${PROJECT}.iam.gserviceaccount.com"
RO_RUNNER_SA="xero-ro-mcp-runner@${PROJECT}.iam.gserviceaccount.com"
DEPLOYER_SA="${SVC}-deployer@${PROJECT}.iam.gserviceaccount.com" # exists; today it signs in with a JSON key
PLAN_SA="${SVC}-tofu-plan@${PROJECT}.iam.gserviceaccount.com"
RO_JWT_SECRET=xero-ro-mcp-jwt-secret

EXECUTE=false
FINISH=false
for arg in "$@"; do
  case "$arg" in
    --execute) EXECUTE=true ;;
    --finish) FINISH=true ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

if $EXECUTE; then
  echo "Running as $(gcloud config get-value account 2>/dev/null) against ${PROJECT}."
  read -r -p "Continue? [y/N] " ok
  [[ "$ok" == y || "$ok" == Y ]] || exit 1
fi

# Runs a command; only "already exists" is tolerated, anything else stops the script.
run() {
  printf '+ %s\n' "$*"
  $EXECUTE || return 0
  local out
  if ! out=$("$@" 2>&1); then
    if grep -qiE 'already exists|ALREADY_EXISTS|already enabled' <<<"$out"; then
      echo "  (already exists)"
    else
      echo "$out" >&2
      exit 1
    fi
  fi
}

# Like run, for removals: "not found" means it is already gone.
remove() {
  printf '+ %s\n' "$*"
  $EXECUTE || return 0
  local out
  if ! out=$("$@" 2>&1); then
    if grep -qiE 'not found|NOT_FOUND|does not exist|already deleted|not a member|Policy binding .* not found' <<<"$out"; then
      echo "  (already gone)"
    else
      echo "$out" >&2
      exit 1
    fi
  fi
}

# True when the resource described by the given (read-only) command exists.
exists() { "$@" >/dev/null 2>&1; }

PROJECT_NUMBER=$(gcloud projects describe "$PROJECT" --format='value(projectNumber)' 2>/dev/null || echo 1074937591843)
# Shared by every MCP in the project; created with it. Its provider admits only the swiftotter
# org (repository_owner_id 867367) and maps repository and repo_env_ref = <repo id>/<env>/<ref>.
# Nothing about it changes here.
POOL_ID="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/github"
SECRETS="projects/${PROJECT_NUMBER}/secrets"

# 1. APIs. Enabled here, not by CI, so a merged change can't switch a service on or off.
run gcloud services enable --project="$PROJECT" \
  run.googleapis.com secretmanager.googleapis.com artifactregistry.googleapis.com \
  storage.googleapis.com iamcredentials.googleapis.com sts.googleapis.com

# 2. Tofu state: private and versioned. Project viewers (every MCP's plan account among them)
#    can't read it: Google's default projectViewer/projectEditor bindings are removed.
if exists gcloud storage buckets describe "gs://${STATE_BUCKET}"; then
  echo "+ (gs://${STATE_BUCKET} exists)"
else
  run gcloud storage buckets create "gs://${STATE_BUCKET}" --project="$PROJECT" --location="$REGION" \
    --uniform-bucket-level-access --public-access-prevention
fi
run gcloud storage buckets update "gs://${STATE_BUCKET}" --versioning
for role in roles/storage.legacyBucketOwner roles/storage.legacyObjectOwner; do
  remove gcloud storage buckets remove-iam-policy-binding "gs://${STATE_BUCKET}" --member="projectEditor:${PROJECT}" --role="$role"
done
for role in roles/storage.legacyBucketReader roles/storage.legacyObjectReader; do
  remove gcloud storage buckets remove-iam-policy-binding "gs://${STATE_BUCKET}" --member="projectViewer:${PROJECT}" --role="$role"
done
# Write the empty state once, as a person: the plan account is read-only, and tofu init would
# otherwise try to create it on the first pull request.
if $EXECUTE; then
  (cd "$(dirname "$0")/../infra" && GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token) \
    tofu init -input=false -backend-config="bucket=${STATE_BUCKET}" >/dev/null && echo "+ tofu state initialised")
else
  echo "+ (cd infra && tofu init -backend-config=bucket=${STATE_BUCKET})"
fi

# 3. Accounts. The deployer and the full runner exist; the plan account and the read-only
#    runner are new. Display names match infra/iam.tf, which adopts both runners.
run gcloud iam service-accounts create "${SVC}-tofu-plan" --project="$PROJECT" \
  --display-name="CI: tofu plan for xero-mcp pull requests (read-only)"
run gcloud iam service-accounts create xero-ro-mcp-runner --project="$PROJECT" \
  --display-name="xero-mcp-ro Cloud Run runner"

# 4. Who may sign in as the CI accounts.
#    - plan: any workflow in this repo, including pull requests. It only reads.
#    - deployer: only jobs in this repo's `production` environment on main. The repo_env_ref
#      attribute carries the ref, so a job on any other branch can't match even if it names
#      the environment; the environment's branch rule (end of this script) says the same.
run gcloud iam service-accounts add-iam-policy-binding "$PLAN_SA" --project="$PROJECT" \
  --role=roles/iam.workloadIdentityUser --member="principalSet://iam.googleapis.com/${POOL_ID}/attribute.repository/${REPO}"
run gcloud iam service-accounts add-iam-policy-binding "$DEPLOYER_SA" --project="$PROJECT" \
  --role=roles/iam.workloadIdentityUser --member="principalSet://iam.googleapis.com/${POOL_ID}/attribute.repo_env_ref/${REPO_ID}/production/refs/heads/main"
# The deployer deploys each service as its runner, so it may act as those two and no other.
for sa in "$RUNNER_SA" "$RO_RUNNER_SA"; do
  run gcloud iam service-accounts add-iam-policy-binding "$sa" --project="$PROJECT" \
    --role=roles/iam.serviceAccountUser --member="serviceAccount:${DEPLOYER_SA}"
  # Read the account, so tofu can adopt it and show drift. Not change it.
  run gcloud iam service-accounts add-iam-policy-binding "$sa" --project="$PROJECT" \
    --role=roles/iam.serviceAccountViewer --member="serviceAccount:${DEPLOYER_SA}"
done

# 5. Custom roles. Created, then updated, so a change to a permission list reaches the live role.
#    Defined here, never by CI: the deployer may GRANT xeroMcpSecretCreator, so if it could
#    also edit the role it could put any permission in it.
#    - secret creator (both runners): create a secret, nothing else. Create is checked against
#      the project, not the new secret's name, so it can't be conditioned; creating a secret
#      grants no access to it or any other.
#    - secret metadata admin (deployer, conditioned on xero's four named secrets): read and
#      update their settings and IAM. Never a value.
#    - secret metadata viewer (plan account, same condition): read their settings and IAM.
role() { # id, title, description, permissions
  run gcloud iam roles create "$1" --project="$PROJECT" --title="$2" --description="$3" --permissions="$4" --stage=GA
  run gcloud iam roles update "$1" --project="$PROJECT" --permissions="$4" --stage=GA --quiet
}
role xeroMcpSecretCreator "Xero MCP secret creator" \
  "Create Secret Manager secrets. No access to any value, no IAM, no delete." \
  secretmanager.secrets.create
role xeroMcpSecretMetadataAdmin "Xero MCP secret metadata admin" \
  "Read and update xero-mcp secrets' settings and IAM. No access to values." \
  secretmanager.secrets.get,secretmanager.secrets.update,secretmanager.secrets.getIamPolicy,secretmanager.secrets.setIamPolicy,secretmanager.versions.list,secretmanager.versions.get,secretmanager.locations.get,secretmanager.locations.list
role xeroMcpSecretMetadataViewer "Xero MCP secret metadata viewer" \
  "Read xero-mcp secrets' settings and IAM. No access to values." \
  secretmanager.secrets.get,secretmanager.secrets.getIamPolicy

# 6. The read-only service's signing key: generated once and piped into Secret Manager, never
#    printed, never on a command line or in a file. Then the service shell infra/ adopts: a
#    placeholder image that can't be reached; the first deploy gives it its settings.
if exists gcloud secrets describe "$RO_JWT_SECRET" --project="$PROJECT"; then
  echo "+ (${RO_JWT_SECRET} exists)"
else
  echo "+ openssl rand -hex 64 | gcloud secrets create ${RO_JWT_SECRET} --project=${PROJECT} --replication-policy=automatic --data-file=-"
  if $EXECUTE; then
    openssl rand -hex 64 | gcloud secrets create "$RO_JWT_SECRET" --project="$PROJECT" \
      --replication-policy=automatic --data-file=- >/dev/null
  fi
fi
if exists gcloud run services describe "$RO_SVC" --project="$PROJECT" --region="$REGION"; then
  echo "+ (service ${RO_SVC} exists)"
else
  # Only when it doesn't exist: deploying over a live service would replace its image.
  run gcloud run deploy "$RO_SVC" --project="$PROJECT" --region="$REGION" \
    --image=us-docker.pkg.dev/cloudrun/container/hello --service-account="$RO_RUNNER_SA" \
    --no-allow-unauthenticated --max-instances=1
fi

# 7. What the deployer needs to apply infra/, and no more.
#    - the two services: change them and their IAM (run.admin on each, not the project);
#    - Run Viewer project-wide, so tofu can follow its own deploy operations;
#    - push to this service's registry only;
#    - read and write this service's tofu state;
#    - the four named secrets' settings and IAM (never a value);
#    - project IAM, but only for the three roles infra/ grants the runners. Google's own
#      condition refuses any other role, so the pipeline can't grant Owner or anything else.
#      Within those roles .github/scripts/check-tofu-plan.mjs refuses, before every apply, a
#      grant without a per-user-prefix condition or to anyone but the runners.
for svc in "$SVC" "$RO_SVC"; do
  run gcloud run services add-iam-policy-binding "$svc" --project="$PROJECT" --region="$REGION" \
    --member="serviceAccount:${DEPLOYER_SA}" --role=roles/run.admin
done
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" --role=roles/run.viewer --condition=None
run gcloud artifacts repositories add-iam-policy-binding "$REGISTRY" --project="$PROJECT" --location="$REGION" \
  --member="serviceAccount:${DEPLOYER_SA}" --role=roles/artifactregistry.writer
run gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" --member="serviceAccount:${DEPLOYER_SA}" --role=roles/storage.objectAdmin
NAMED_SECRETS="resource.name == \"${SECRETS}/xero-app-id\" || resource.name == \"${SECRETS}/xero-app-secret\" || resource.name == \"${SECRETS}/mcp-jwt-secret\" || resource.name == \"${SECRETS}/${RO_JWT_SECRET}\""
cond=$(mktemp)
trap 'rm -f "$cond"' EXIT
cat >"$cond" <<EOF
title: xero-mcp-named-secrets
description: Only xero-mcp's own four named secrets
expression: ${NAMED_SECRETS}
EOF
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" \
  --role="projects/${PROJECT}/roles/xeroMcpSecretMetadataAdmin" --condition-from-file="$cond"
cat >"$cond" <<EOF
title: xero-mcp-runner-roles-only
description: The deployer may grant only the roles infra/ gives the xero-mcp runners
expression: api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['roles/secretmanager.admin', 'roles/secretmanager.secretAccessor', 'projects/${PROJECT}/roles/xeroMcpSecretCreator'])
EOF
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" \
  --role=roles/resourcemanager.projectIamAdmin --condition-from-file="$cond"

# 8. The plan account reads exactly what a plan of infra/ refreshes, and nothing else in this
#    shared project: any branch of this repo can sign in as it, so it gets no project-wide
#    Viewer (that would show every other MCP's Cloud Run settings and logs).
#    - the two services and their IAM;
#    - the two runner accounts;
#    - the four named secrets' settings and IAM (never a value);
#    - the project's IAM policy (Security Reviewer: policies only, for the runners' grants);
#    - this service's tofu state.
for svc in "$SVC" "$RO_SVC"; do
  run gcloud run services add-iam-policy-binding "$svc" --project="$PROJECT" --region="$REGION" \
    --member="serviceAccount:${PLAN_SA}" --role=roles/run.viewer
done
for sa in "$RUNNER_SA" "$RO_RUNNER_SA"; do
  run gcloud iam service-accounts add-iam-policy-binding "$sa" --project="$PROJECT" \
    --role=roles/iam.serviceAccountViewer --member="serviceAccount:${PLAN_SA}"
done
cat >"$cond" <<EOF
title: xero-mcp-named-secrets
description: Only xero-mcp's own four named secrets
expression: ${NAMED_SECRETS}
EOF
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${PLAN_SA}" \
  --role="projects/${PROJECT}/roles/xeroMcpSecretMetadataViewer" --condition-from-file="$cond"
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${PLAN_SA}" --role=roles/iam.securityReviewer --condition=None
run gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" --member="serviceAccount:${PLAN_SA}" --role=roles/storage.objectViewer

# 9. --finish: the deployer's access from before infra/, and its JSON keys. Project-wide Run
#    Admin, Artifact Registry Writer, Cloud Build Editor and Service Account User let a xero
#    deploy change any MCP in the project or act as any account; the keys let anyone holding
#    them do that from anywhere. The old deploy workflow needed them, so remove them only after
#    the first green deploy through infra/.
if $FINISH; then
  for r in roles/run.admin roles/artifactregistry.writer roles/cloudbuild.builds.editor roles/iam.serviceAccountUser roles/logging.viewer; do
    remove gcloud projects remove-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" --role="$r" --condition=None
  done
  if $EXECUTE; then
    for key in $(gcloud iam service-accounts keys list --iam-account="$DEPLOYER_SA" --managed-by=user --format='value(name.basename())'); do
      remove gcloud iam service-accounts keys delete "$key" --iam-account="$DEPLOYER_SA" --quiet
    done
  else
    echo "+ (each user-managed key of ${DEPLOYER_SA}) gcloud iam service-accounts keys delete <key> --iam-account=${DEPLOYER_SA}"
  fi
  echo "+ gh secret delete GCP_SA_KEY --repo ${REPO}"
  $EXECUTE && { gh secret delete GCP_SA_KEY --repo "$REPO" 2>/dev/null || echo "  (already gone)"; }
else
  echo "(--finish not given: the deploy account keeps its old access and keys until the first deploy through infra/ succeeds)"
fi

cat <<EOF

Then, as a repo admin (from the repo root), the GitHub settings CI can't set itself:
  gh api -X PUT repos/${REPO}/environments/production --input scripts/github/production-environment.json
  gh api -X POST repos/${REPO}/environments/production/deployment-branch-policies -f name=main -f type=branch
  gh variable set GCP_WIF_PROVIDER --repo ${REPO} --body projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/github/providers/github
  gh variable set GCP_PLAN_SA --repo ${REPO} --body ${PLAN_SA}
  gh variable set GCP_DEPLOYER_SA --repo ${REPO} --body ${DEPLOYER_SA}
EOF
