#!/usr/bin/env bash
# Every piece of IAM for xero-mcp, and the rest of what its pipeline must not be able to change
# about itself. Zero trust for CI: the pipeline can't change IAM at all, so everything that
# decides who can do what lives here, in a script a person reviews and runs:
#   - the CI accounts, how GitHub signs in as them, and what each may touch;
#   - the runner accounts and every grant they hold: the named secrets they read, their
#     per-user secret prefixes (conditioned on the project NUMBER), creating secrets;
#   - who may invoke the two services, and who may act as the runners;
#   - the custom roles, the tofu state bucket, and the shells infra/ adopts.
# infra/ (applied by CI) holds only the two Cloud Run services and the four named secrets'
# metadata, and the plan guard refuses any IAM resource there.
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
  tools="gcloud jq node openssl tofu"
  if $FINISH; then tools="$tools gh"; fi
  for tool in $tools; do
    command -v "$tool" >/dev/null || { echo "needs ${tool} on PATH" >&2; exit 1; }
  done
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

# Fail closed on the shared pool before trusting it: its provider must admit only the swiftotter
# org, and map the attributes the bindings below use. Read-only; nothing here changes it.
check_wif_provider() {
  local cond mapping
  cond=$(gcloud iam workload-identity-pools providers describe github --workload-identity-pool=github \
    --location=global --project="$PROJECT" --format='value(attributeCondition)') || return 1
  mapping=$(gcloud iam workload-identity-pools providers describe github --workload-identity-pool=github \
    --location=global --project="$PROJECT" --format='json(attributeMapping)') || return 1
  if [[ "$cond" != *repository_owner_id*867367* || "$cond" == *"||"* ]]; then
    echo "The github provider's attributeCondition (${cond:-none}) does not limit sign-in to the swiftotter org (867367)." >&2
    return 2
  fi
  if [[ "$mapping" != *attribute.repository* || "$mapping" != *attribute.repo_env_ref* ]]; then
    echo "The github provider does not map attribute.repository and attribute.repo_env_ref." >&2
    return 2
  fi
  echo "+ (github WIF provider admits only the swiftotter org: ${cond})"
}
if ! check_wif_provider; then
  if $EXECUTE; then
    echo "Stopping: the WIF provider must be checked before anything here relies on it." >&2
    exit 1
  fi
  echo "+ (could not verify the github WIF provider; --execute stops here until it can)"
fi
SECRETS="projects/${PROJECT_NUMBER}/secrets"

# 1. APIs. Enabled here, not by CI, so a merged change can't switch a service on or off.
run gcloud services enable --project="$PROJECT" \
  run.googleapis.com secretmanager.googleapis.com artifactregistry.googleapis.com \
  storage.googleapis.com iamcredentials.googleapis.com sts.googleapis.com \
  cloudasset.googleapis.com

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
# otherwise try to create it on the first pull request. This init runs with YOUR credentials,
# the most privileged in the flow, so infra/ passes the same source guard CI runs before every
# init (no other provider, no state encryption key provider, no module, ...), and the lock file
# is used as committed.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if $EXECUTE; then
  node "${ROOT}/.github/scripts/check-tofu-plan.mjs" --source "${ROOT}/infra" ||
    { echo "infra/ fails the source guard; not running tofu init with your credentials." >&2; exit 1; }
  (cd "${ROOT}/infra" && GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token) \
    tofu init -input=false -lockfile=readonly -backend-config="bucket=${STATE_BUCKET}" >/dev/null && echo "+ tofu state initialised")
else
  echo "+ node .github/scripts/check-tofu-plan.mjs --source infra   # stop if it fails"
  echo "+ (cd infra && tofu init -lockfile=readonly -backend-config=bucket=${STATE_BUCKET})"
fi

# 3. Accounts. The deployer and the full runner exist; the plan account and the read-only
#    runner are new. Display names match infra/iam.tf, which adopts both runners.
run gcloud iam service-accounts create "${SVC}-tofu-plan" --project="$PROJECT" \
  --display-name="CI: tofu plan for xero-mcp pull requests (read-only)"
run gcloud iam service-accounts create xero-ro-mcp-runner --project="$PROJECT" \
  --display-name="xero-mcp-ro Cloud Run runner"
# Any branch of this repo can sign in as the plan account, so it must hold nothing at project
# level but the one conditioned read below. If it already existed with more, stop: remove
# those grants by hand first, after checking why they are there.
if $EXECUTE; then
  extra=$(gcloud projects get-iam-policy "$PROJECT" --flatten='bindings[].members' \
    --filter="bindings.members:serviceAccount:${PLAN_SA}" --format='value(bindings.role)' |
    grep -v "^projects/${PROJECT}/roles/xeroMcpSecretMetadataViewer$" || true)
  if [ -n "$extra" ]; then
    echo "${PLAN_SA} holds project roles it must not: ${extra//$'\n'/, }" >&2
    exit 1
  fi
fi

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
done

# 5. Custom roles. Created, then updated, so a change to a permission list reaches the live role.
#    None holds an IAM permission (no setIamPolicy, no getIamPolicy).
#    - secret creator (both runners): create a secret, nothing else. Create is checked against
#      the project, not the new secret's name, so it can't be conditioned; creating a secret
#      grants no access to it or any other.
#    - service deployer (deployer, on the two services only): read and update a service, so a
#      deploy can roll it. Not run.admin, which would let it change who may invoke it.
#    - secret metadata editor (deployer) and viewer (plan account), both conditioned on xero's
#      four named secrets: their settings only. Never a value, never their IAM.
role() { # id, title, description, permissions
  run gcloud iam roles create "$1" --project="$PROJECT" --title="$2" --description="$3" --permissions="$4" --stage=GA
  run gcloud iam roles update "$1" --project="$PROJECT" --permissions="$4" --stage=GA --quiet
}
role xeroMcpSecretCreator "Xero MCP secret creator" \
  "Create Secret Manager secrets. No access to any value, no IAM, no delete." \
  secretmanager.secrets.create
role xeroMcpServiceDeployer "Xero MCP service deployer" \
  "Read and roll a xero-mcp Cloud Run service. No IAM, no create, no delete." \
  run.services.get,run.services.update
role xeroMcpSecretMetadataEditor "Xero MCP secret metadata editor" \
  "Read and update xero-mcp secrets' settings. No values, no IAM." \
  secretmanager.secrets.get,secretmanager.secrets.update
role xeroMcpSecretMetadataViewer "Xero MCP secret metadata viewer" \
  "Read xero-mcp secrets' settings. No values, no IAM." \
  secretmanager.secrets.get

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

# 7. The runners' grants. Each reads its own named secrets and administers only its own
#    per-user secrets; neither can reach another MCP's. Conditions use the project NUMBER:
#    Secret Manager evaluates resource.name as projects/<number>/secrets/..., so the project-id
#    condition the retired scripts/deploy-shared.sh wrote matched nothing.
cond=$(mktemp)
trap 'rm -f "$cond"' EXIT
write_cond() { # title, description, expression; shown, so a dry run says what it grants
  printf 'title: %s\ndescription: %s\nexpression: %s\n' "$1" "$2" "$3" >"$cond"
  printf '  (condition %s: %s)\n' "$1" "$3"
}
grant_prefix() { # account, role, title, description, expression
  write_cond "$3" "$4" "$5"
  run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$1" \
    --role="$2" --condition-from-file="$cond"
}
#    a. The named secrets. The read-only runner never reads mcp-jwt-secret: with it, it could
#       mint full-service tokens.
for s in xero-app-id xero-app-secret mcp-jwt-secret; do
  run gcloud secrets add-iam-policy-binding "$s" --project="$PROJECT" \
    --member="serviceAccount:${RUNNER_SA}" --role=roles/secretmanager.secretAccessor
done
for s in xero-app-id xero-app-secret "$RO_JWT_SECRET"; do
  run gcloud secrets add-iam-policy-binding "$s" --project="$PROJECT" \
    --member="serviceAccount:${RO_RUNNER_SA}" --role=roles/secretmanager.secretAccessor
done
#    b. Per-user secrets, by name prefix.
grant_prefix "$RUNNER_SA" roles/secretmanager.admin xero-refresh-token-by-number \
  "Admin on xero-mcp's per-user refresh-token secrets only" \
  "resource.name.startsWith(\"${SECRETS}/xero-refresh-token-\")"
grant_prefix "$RUNNER_SA" roles/secretmanager.secretAccessor mcp-revoke-xero-only \
  "Read xero-mcp's per-user revocation secrets (not the read-only service's)" \
  "resource.name.startsWith(\"${SECRETS}/mcp-revoke-xero-\") && !resource.name.startsWith(\"${SECRETS}/mcp-revoke-xero-ro-\")"
grant_prefix "$RO_RUNNER_SA" roles/secretmanager.admin xero-ro-refresh-token-only \
  "Admin on xero-mcp-ro's per-user refresh-token secrets only" \
  "resource.name.startsWith(\"${SECRETS}/xero-ro-refresh-token-\")"
grant_prefix "$RO_RUNNER_SA" roles/secretmanager.secretAccessor mcp-revoke-xero-ro-only \
  "Read xero-mcp-ro's per-user revocation secrets" \
  "resource.name.startsWith(\"${SECRETS}/mcp-revoke-xero-ro-\")"
for sa in "$RUNNER_SA" "$RO_RUNNER_SA"; do
  run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${sa}" \
    --role="projects/${PROJECT}/roles/xeroMcpSecretCreator" --condition=None
done
#    c. Then take away what the grants above replace, in this order so xero-mcp-runner is
#       never without access to its users' secrets. IAM changes can take a few minutes to
#       reach every server; run this when a sign-in or refresh failing briefly is acceptable.
#       - the project-id-conditioned binding from deploy-shared.sh (it matched nothing);
#       - xero-mcp-runner's UNCONDITIONAL roles/secretmanager.admin, which reached every
#         secret of every MCP in the project. deploy-shared.sh fell back to it when the
#         conditional grant failed.
write_cond xero-refresh-token-only "Restrict admin to per-user refresh-token secrets" \
  "resource.name.startsWith(\"projects/${PROJECT}/secrets/xero-refresh-token-\")"
remove gcloud projects remove-iam-policy-binding "$PROJECT" --member="serviceAccount:${RUNNER_SA}" \
  --role=roles/secretmanager.admin --condition-from-file="$cond"
remove gcloud projects remove-iam-policy-binding "$PROJECT" --member="serviceAccount:${RUNNER_SA}" \
  --role=roles/secretmanager.admin --condition=None
#       - xero-mcp-runner's grants on refresh-token-jesse, the single-user refresh token from
#         before per-user sign-in. Per-user mode reads only xero-refresh-token-<id> (see
#         src/child-pool.ts). The secret itself is left alone.
for role in roles/secretmanager.secretAccessor roles/secretmanager.secretVersionAdder roles/secretmanager.secretVersionManager; do
  remove gcloud secrets remove-iam-policy-binding refresh-token-jesse --project="$PROJECT" \
    --member="serviceAccount:${RUNNER_SA}" --role="$role"
done
#    d. Anyone may invoke both services: each is an OAuth server, and /mcp checks its own
#       tokens.
for svc in "$SVC" "$RO_SVC"; do
  run gcloud run services add-iam-policy-binding "$svc" --project="$PROJECT" --region="$REGION" \
    --member=allUsers --role=roles/run.invoker
done

# 8. What the CI accounts may touch. Neither holds any IAM permission: they can't grant, change
#    or remove access, not even on the services and secrets they manage.
#    Deployer:
#    - roll the two services (xeroMcpServiceDeployer on each, not the project), as their
#      runners (step 4);
#    - Run Viewer project-wide, so tofu can follow its own deploy operations and the deploy
#      can read revisions;
#    - push to this service's registry only;
#    - read and write this service's tofu state;
#    - the four named secrets' settings (never a value, never their IAM).
#    Plan account (any branch of this repo can sign in as it, so it reads only what a plan of
#    infra/ refreshes; no project-wide Viewer, which would show every other MCP's settings):
#    - the two services; the four named secrets' settings; this service's tofu state.
NAMED_SECRETS="resource.name == \"${SECRETS}/xero-app-id\" || resource.name == \"${SECRETS}/xero-app-secret\" || resource.name == \"${SECRETS}/mcp-jwt-secret\" || resource.name == \"${SECRETS}/${RO_JWT_SECRET}\""
for svc in "$SVC" "$RO_SVC"; do
  run gcloud run services add-iam-policy-binding "$svc" --project="$PROJECT" --region="$REGION" \
    --member="serviceAccount:${DEPLOYER_SA}" --role="projects/${PROJECT}/roles/xeroMcpServiceDeployer"
  run gcloud run services add-iam-policy-binding "$svc" --project="$PROJECT" --region="$REGION" \
    --member="serviceAccount:${PLAN_SA}" --role=roles/run.viewer
done
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" --role=roles/run.viewer --condition=None
run gcloud artifacts repositories add-iam-policy-binding "$REGISTRY" --project="$PROJECT" --location="$REGION" \
  --member="serviceAccount:${DEPLOYER_SA}" --role=roles/artifactregistry.writer
run gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" --member="serviceAccount:${DEPLOYER_SA}" --role=roles/storage.objectAdmin
run gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" --member="serviceAccount:${PLAN_SA}" --role=roles/storage.objectViewer
write_cond xero-mcp-named-secrets "Only xero-mcp's own four named secrets" "$NAMED_SECRETS"
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" \
  --role="projects/${PROJECT}/roles/xeroMcpSecretMetadataEditor" --condition-from-file="$cond"
run gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${PLAN_SA}" \
  --role="projects/${PROJECT}/roles/xeroMcpSecretMetadataViewer" --condition-from-file="$cond"

# 8b. Audit: every grant each xero account holds anywhere in the project, against what this
#     script gives it, and stop on anything else (remove it by hand after checking why it is
#     there, then re-run). Read-only.
#     - Project-level grants, with their conditions, come from the project's IAM policy, which
#       is current the moment this script changes it.
#     - Grants on single resources (services, secrets, buckets, accounts, the registry) come
#       from Cloud Asset Inventory. Its index can lag a few minutes behind a new grant, which
#       can only hide an expected one, never add one.
#     The plan account matters most: any branch of this repo can sign in as it and run its own
#     code there, so its grants are the only boundary for the Plan job. The deployer is
#     audited only with --finish, since until then it knowingly keeps its old roles.
# shellcheck disable=SC2016 # the $ is a literal character to escape
re_escape() { sed 's/[][\.*^$()+?{}|/]/\\&/g' <<<"$1"; }
# Lines of "<role>|<condition expression or ->" for one account's project-level grants.
project_grants() {
  gcloud projects get-iam-policy "$PROJECT" --format=json |
    jq -r --arg m "serviceAccount:$1" \
      '.bindings[] | select(.members | index($m)) | "\(.role)|\(.condition.expression // "-")"'
}
# Lines of "<resource> <role>" for one account's grants on anything but the project itself.
resource_grants() {
  gcloud asset search-all-iam-policies --scope="projects/${PROJECT}" \
    --query="policy:\"serviceAccount:$1\"" --format=json |
    jq -r --arg m "serviceAccount:$1" \
      '.[] | select(.resource | startswith("//cloudresourcemanager.googleapis.com/") | not) | .resource as $r
       | (.policy.bindings // [])[] | select((.members // []) | index($m)) | "\($r) \(.role)"'
}
audit_grants() { # account, expected project lines (exact), expected resource lines (regexes)
  local got extra
  if ! got=$(project_grants "$1"); then
    echo "Could not read ${PROJECT}'s IAM policy to audit $1; stopping." >&2
    exit 1
  fi
  extra=$(grep -Fxv -f <(printf '%s\n' "$2") <<<"$got" | grep -v '^$' || true)
  if ! got=$(resource_grants "$1"); then
    echo "Could not list $1's grants with Cloud Asset Inventory (cloudasset.assets.searchAllIamPolicies); stopping." >&2
    exit 1
  fi
  extra+=$'\n'$(grep -Ev -f <(printf '%s\n' "$3") <<<"$got" | grep -v '^$' || true)
  extra=$(grep -v '^$' <<<"$extra" || true)
  if [ -n "$extra" ]; then
    echo "$1 holds grants this script doesn't give it:" >&2
    echo "$extra" >&2
    echo "Remove them by hand after checking why they are there, then re-run. (Cloud Asset's index can" >&2
    echo "lag a few minutes: if a grant listed here was removed earlier in this run, wait and re-run.)" >&2
    exit 1
  fi
  echo "+ $1 holds only what this script gives it"
}
P_RE="(${PROJECT}|${PROJECT_NUMBER})"
SECRET_RE="^//secretmanager\.googleapis\.com/projects/${P_RE}/secrets"
RUN_RE="^//run\.googleapis\.com/projects/${P_RE}/locations/${REGION}/services/(${SVC}|${RO_SVC})"
if $EXECUTE; then
  audit_grants "$PLAN_SA" \
    "projects/${PROJECT}/roles/xeroMcpSecretMetadataViewer|${NAMED_SECRETS}" \
    "${RUN_RE} roles/run\.viewer$
^//storage\.googleapis\.com/$(re_escape "$STATE_BUCKET") roles/storage\.objectViewer$"
  audit_grants "$RUNNER_SA" \
    "roles/secretmanager.admin|resource.name.startsWith(\"${SECRETS}/xero-refresh-token-\")
roles/secretmanager.secretAccessor|resource.name.startsWith(\"${SECRETS}/mcp-revoke-xero-\") && !resource.name.startsWith(\"${SECRETS}/mcp-revoke-xero-ro-\")
projects/${PROJECT}/roles/xeroMcpSecretCreator|-" \
    "${SECRET_RE}/(xero-app-id|xero-app-secret|mcp-jwt-secret) roles/secretmanager\.secretAccessor$"
  audit_grants "$RO_RUNNER_SA" \
    "roles/secretmanager.admin|resource.name.startsWith(\"${SECRETS}/xero-ro-refresh-token-\")
roles/secretmanager.secretAccessor|resource.name.startsWith(\"${SECRETS}/mcp-revoke-xero-ro-\")
projects/${PROJECT}/roles/xeroMcpSecretCreator|-" \
    "${SECRET_RE}/(xero-app-id|xero-app-secret|$(re_escape "$RO_JWT_SECRET")) roles/secretmanager\.secretAccessor$"
else
  echo "+ (audit: each xero account's project grants, and its grants on single resources via gcloud asset search-all-iam-policies; stop on any this script doesn't give)"
fi

# 9. --finish: the deployer's access from before infra/, and its JSON keys. Project-wide Run
#    Admin (which includes changing who may invoke any service), Artifact Registry Writer,
#    Cloud Build Editor and Service Account User (plus Logging Viewer and Service Usage Consumer,
#    which it no longer needs) let a xero deploy change any MCP in the
#    project or act as any account; the keys let anyone holding them do that from anywhere.
#    The old deploy workflow needed them; the new one doesn't. Until this runs, the deployer
#    can still change IAM through them, so run it as soon as the first deploy through infra/ is
#    green.
if $FINISH; then
  for r in roles/run.admin roles/artifactregistry.writer roles/cloudbuild.builds.editor roles/iam.serviceAccountUser roles/logging.viewer roles/serviceusage.serviceUsageConsumer; do
    remove gcloud projects remove-iam-policy-binding "$PROJECT" --member="serviceAccount:${DEPLOYER_SA}" --role="$r" --condition=None
  done
  if $EXECUTE; then
    # Listed first, so a failed listing stops the script (set -e) instead of looking like
    # "no keys". A for loop over $(...) would hide it.
    keys=$(gcloud iam service-accounts keys list --iam-account="$DEPLOYER_SA" --managed-by=user --format='value(name.basename())')
    for key in $keys; do
      remove gcloud iam service-accounts keys delete "$key" --iam-account="$DEPLOYER_SA" --quiet
    done
    left=$(gcloud iam service-accounts keys list --iam-account="$DEPLOYER_SA" --managed-by=user --format='value(name.basename())')
    if [ -n "$left" ]; then
      echo "Keys of ${DEPLOYER_SA} still exist after deletion: ${left}" >&2
      exit 1
    fi
  else
    echo "+ (each user-managed key of ${DEPLOYER_SA}) gcloud iam service-accounts keys delete <key> --iam-account=${DEPLOYER_SA}"
  fi
  # Only "not found" counts as already gone; any other error (auth, permissions) stops.
  remove gh secret delete GCP_SA_KEY --repo "$REPO"
  # Now the deployer should hold only what step 8 gives it. Cloud Asset may name an account by
  # its numeric id, so allow the two runners' ids too.
  if $EXECUTE; then
    RUNNER_UID=$(gcloud iam service-accounts describe "$RUNNER_SA" --project="$PROJECT" --format='value(uniqueId)')
    RO_RUNNER_UID=$(gcloud iam service-accounts describe "$RO_RUNNER_SA" --project="$PROJECT" --format='value(uniqueId)')
    [ -n "$RUNNER_UID" ] && [ -n "$RO_RUNNER_UID" ] || { echo "Could not read the runners' ids; stopping." >&2; exit 1; }
    audit_grants "$DEPLOYER_SA" \
      "roles/run.viewer|-
projects/${PROJECT}/roles/xeroMcpSecretMetadataEditor|${NAMED_SECRETS}" \
      "${RUN_RE} projects/${PROJECT}/roles/xeroMcpServiceDeployer$
^//iam\.googleapis\.com/projects/[^/]+/serviceAccounts/($(re_escape "$RUNNER_SA")|$(re_escape "$RO_RUNNER_SA")|${RUNNER_UID}|${RO_RUNNER_UID}) roles/iam\.serviceAccountUser$
^//artifactregistry\.googleapis\.com/projects/${P_RE}/locations/${REGION}/repositories/${REGISTRY} roles/artifactregistry\.writer$
^//storage\.googleapis\.com/$(re_escape "$STATE_BUCKET") roles/storage\.objectAdmin$"
  fi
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
