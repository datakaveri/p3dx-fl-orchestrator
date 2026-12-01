# Azure provisioning for FL sessions

The orchestrator creates every FL VM with `terraform/participant-vm`, with no
interactive Azure sign-in. The two kinds of VM authenticate differently.

## Server VM (`role=user`) — the platform's app

Created in **our** tenant and subscription with our own Entra app (client
credentials). Terraform's azurerm reads them natively from the environment:

| orchestrator config            | terraform env          |
|--------------------------------|------------------------|
| `AZURE_SERVER_CLIENT_ID`       | `ARM_CLIENT_ID`        |
| `AZURE_SERVER_CLIENT_SECRET`   | `ARM_CLIENT_SECRET`    |
| `AZURE_SERVER_TENANT_ID`       | `ARM_TENANT_ID`        |
| `AZURE_SERVER_SUBSCRIPTION_ID` | `ARM_SUBSCRIPTION_ID`  |

`AZURE_SERVER_SUBSCRIPTION_ID` is optional: when blank, the orchestrator
signs in once with the client credentials, lists the subscriptions the app
can see and uses the only one (several → `AZURE_SERVER_NOT_CONFIGURED`, set
it explicitly). `AZURE_SERVER_RESOURCE_GROUP` is optional the same way: when
blank, the one resource group the app can see is used (several → set it).
Server VMs always go into an existing resource group. Missing config fails the run
with `AZURE_SERVER_NOT_CONFIGURED`.

## Client VMs (`role=data-provider`) — the provider's token, via the az shim

Created in the **provider's** tenant, subscription and existing resource
group. At contract signing the provider pastes a short-lived ARM access token
(client-credentials token of their own limited app, audience
`https://management.azure.com`, valid **about 1 hour**); gov_layer stores it.
Per run the orchestrator:

1. fetches it: `GET {AAA_URL}/p3dx/internal/fl/azure-access/{submission}?provider=<username>`
   (service token). None stored → `AZURE_ACCESS_MISSING`.
2. checks its `exp` claim (fallback `expires_at`): less than 10 minutes left
   → `AZURE_TOKEN_EXPIRED` (the provider pastes a fresh token).
3. discovers the target from the token itself: the one subscription and the
   one resource group it can see, and that group's location
   (`internal/azuretarget`). None → `AZURE_TARGET_NOT_FOUND`, more than one →
   `AZURE_TARGET_AMBIGUOUS`.
4. runs terraform with azurerm's Azure CLI auth answered by `bin/az-shim`
   (`cmd/az-shim`), installed as `az` in the run's temp dir and put first on
   PATH. azurerm has no bearer-token mode; the shim answers the few `az`
   calls go-azure-sdk makes (`version`, `account show`, `account list`,
   `account get-access-token`) with the stored token, and nothing else. The
   token sits in the run's temp dir (0600), is deleted with it, and is never
   logged. Inherited `ARM_CLIENT_*`, MSI, OIDC and `AZURE_CLIENT_*` variables
   are stripped from that run.

The VM is named **`FL-VM`** (`vm_name_override`) and uses the provider's
`vm_size`: the provider's Azure policy only allows a VM of that name and size.
azurerm is pinned to 4.81.0 (the shim mimics its CLI calls) and runs with
`resource_provider_registrations = "none"`, since the token cannot register
resource providers. Re-run `scripts/test-az-shim.sh` after bumping azurerm.

### The provider's custom role (on their resource group)

The provider's app needs, scoped to the one resource group:

- `Microsoft.Resources/subscriptions/resourceGroups/read`
- `Microsoft.Compute/virtualMachines/*`, `Microsoft.Compute/disks/*`
- `Microsoft.Network/virtualNetworks/*` (incl. `subnets/*`, `subnets/join/action`)
- `Microsoft.Network/networkInterfaces/*` (incl. `join/action`)
- `Microsoft.Network/publicIPAddresses/*` (incl. `join/action`)
- `Microsoft.Network/networkSecurityGroups/*` (incl. `join/action`, `securityRules/*`)

The token must see exactly one subscription and one resource group, so the
app should hold no other role assignments.

## VM teardown

Once a session is over the orchestrator deletes its VMs (`AUTO_TEARDOWN`,
default `true`): after the output was collected from the server VM (success
or not), or right away when the session failed. Never in dry-run mode
(`DRY_RUN_VMS`).

- Each provisioning run's state (`terraform.tfstate.d/<VM name>/<role>[-<key>]/`)
  is torn down with `terraform destroy`, authenticated like its creation: the
  platform app for the server VM, the provider's stored ARM token (az shim)
  for a client VM. The apply's non-secret `TF_VAR_*` values are kept in
  `run.json` next to the state; older runs are reconstructed from the state
  itself. `var.destroying` skips the output-owner lookup; the SSH key
  variables get a throwaway keypair. A destroyed run's state dir is removed.
- A provider token that is missing, expires within 5 minutes or is rejected
  (401) leaves that VM `needs_token`, and gov_layer is told
  (`POST {AAA_URL}/p3dx/internal/fl/teardown-notify`, kind `token_needed`) to
  ask the provider for a fresh one; once they paste it gov_layer calls
  `POST /p3dx/internal/fl/teardown-retry` (X-Internal-Key). gov_layer also
  gets `done` / `failed` per provider, and `session_done` (every VM deleted)
  or `session_failed` (server VM) for the output owner.
- Progress: one JSON record per submission in `TEARDOWN_STATE_DIR` (default
  `state/teardown/`), restart-safe; `GET/POST /p3dx/vm-provisioning/teardown`
  (owner or operator) reads it / retries. The panels show a "Cleanup" phase:
  `Cleanup: server VM` / `Cleanup: <user>'s VM` on the server run,
  `Cleanup: your VM` on each provider's run, then a `Cleanup` summary.

## Testing

`scripts/test-az-shim.sh` (or `make test-az-shim`) builds the shim, makes a
dummy unsigned JWT and runs `terraform plan` against a fake subscription. It
passes when the request reaches ARM (401 / `SubscriptionNotFound`), proving
azurerm authenticated through the shim; it fails on Azure CLI auth errors.
