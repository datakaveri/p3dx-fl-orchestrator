#!/usr/bin/env bash
# Checks that terraform's azurerm provider authenticates through the az shim
# (cmd/az-shim) instead of a real Azure CLI: builds the shim, makes a dummy
# unsigned JWT, and runs `terraform plan` on a temp copy of
# terraform/participant-vm against a resource group that doesn't exist.
#
# PASS: the request reached Azure Resource Manager and was rejected there
#       (401 / InvalidAuthenticationToken / AuthenticationFailed /
#       SubscriptionNotFound ...).
# FAIL: azurerm never got that far (Azure CLI auth errors).
# Creates nothing in Azure. Needs go, terraform and network access.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_SRC="$ROOT/terraform/participant-vm"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

command -v terraform >/dev/null || { echo "SKIP: terraform not installed"; exit 2; }

echo "==> building the az shim"
mkdir -p "$WORK/shim-bin"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/shim-bin/az" ./cmd/az-shim)

TENANT="00000000-0000-0000-0000-0000000000aa"
SUB="00000000-0000-0000-0000-0000000000bb"
b64url() { base64 | tr -d '=\n' | tr '/+' '_-'; }
EXP=$(( $(date +%s) + 3600 ))
JWT="$(printf '{"alg":"none","typ":"JWT"}' | b64url).$(printf '{"aud":"https://management.azure.com","tid":"%s","oid":"00000000-0000-0000-0000-0000000000cc","exp":%s}' "$TENANT" "$EXP" | b64url).sig"
printf '%s' "$JWT" > "$WORK/arm-token"
chmod 600 "$WORK/arm-token"

# Same layout as a provisioning run: main.tf reaches ../../../Flotilla_Deployment.
TF="$WORK/svc/terraform/participant-vm"
mkdir -p "$TF" "$WORK/Flotilla_Deployment"
touch "$WORK/Flotilla_Deployment/generate_dataset.py"
for f in main.tf variables.tf outputs.tf versions.tf templates .terraform.lock.hcl; do
  [ -e "$TF_SRC/$f" ] && cp -r "$TF_SRC/$f" "$TF/"
done
ssh-keygen -q -t ed25519 -N '' -f "$WORK/id_ed25519"

# Only the shim's auth: drop any inherited Azure credentials.
for v in $(env | grep -oE '^(ARM_[A-Z_]+|AZURE_CLIENT_[A-Z_]+|AZURE_FEDERATED_TOKEN[A-Z_]*)=' | tr -d '='); do unset "$v"; done
export PATH="$WORK/shim-bin:$PATH"
export P3DX_ARM_TOKEN_FILE="$WORK/arm-token" ARM_TENANT_ID="$TENANT" ARM_SUBSCRIPTION_ID="$SUB" ARM_USE_CLI=true
export TF_IN_AUTOMATION=1
[ -d "$TF_SRC/.terraform-plugin-cache" ] && export TF_PLUGIN_CACHE_DIR="$TF_SRC/.terraform-plugin-cache"

echo "==> az (shim) account show: $(az account show -o=json | tr -d '\n' | cut -c1-120)..."
# plan needs an initialised backend: a throwaway local state file.
echo "==> terraform init"
(cd "$TF" && terraform init -input=false -no-color -backend-config="path=$WORK/terraform.tfstate" >"$WORK/init.log" 2>&1) || { cat "$WORK/init.log"; echo "FAIL: terraform init"; exit 1; }

echo "==> terraform plan"
set +e
(cd "$TF" && terraform plan -input=false -no-color -lock=false \
  -var role=data-provider -var participant_name=p3dx-fl-shimtest -var instance_key=shimtest \
  -var subscription_id="$SUB" -var existing_resource_group=rg-doesnotexist -var vm_name_override=FL-VM \
  -var ssh_public_key_path="$WORK/id_ed25519.pub" -var ssh_private_key_path="$WORK/id_ed25519") >"$WORK/plan.log" 2>&1
code=$?
set -e
grep -E 'Error|error|401|403|Authentication|Azure CLI|az login|authorizer' "$WORK/plan.log" | head -20 || true

if grep -qiE 'Azure CLI|az login|unable to build authorizer|building account|obtaining (tenant|subscription|account)' "$WORK/plan.log"; then
  echo "FAIL: azurerm's Azure CLI auth did not accept the shim (see above)"; exit 1
fi
# Any ARM error response means the shim's token was sent to ARM. Depending on
# the endpoint ARM rejects the fake token (401) or the fake subscription
# (404 SubscriptionNotFound) first.
if grep -qE '401|InvalidAuthenticationToken|AuthenticationFailed|ExpiredAuthenticationToken|SubscriptionNotFound|unexpected status [0-9]{3}' "$WORK/plan.log"; then
  echo "PASS: azurerm authenticated through the shim; Azure ARM rejected the dummy token as expected (plan exit $code)"; exit 0
fi
cat "$WORK/plan.log"
echo "FAIL: inconclusive — no ARM authentication response in the plan output (plan exit $code)"; exit 1
