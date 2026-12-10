# VM provisioning for FL sessions

The orchestrator no longer runs terraform or holds any Azure credential. VM
creation and deletion moved to **p3dx-infra-manager** (`../p3dx-infra-manager`),
which owns `terraform/`, the platform's Azure app, the az shim and the
provider-token handling. How each kind of VM authenticates to Azure, the
provider's custom role and the error codes are documented there; the HTTP
contract between the two services is `../p3dx-infra-manager/docs/API.md`.

Configuration here: `INFRA_MANAGER_URL` (default `http://localhost:3003`) and
`INFRA_MANAGER_KEY` (required; the infra manager's `INTERNAL_SERVICE_KEY`,
sent as `X-Internal-Key`). The client is `internal/infraclient`.

## What the orchestrator still does

`internal/provisioning`, per run (`POST /p3dx/vm-provisioning/auto-create`):

1. Names the VM (`p3dx-fl-<10 chars of the submission id>`, the orchestrator's
   rule) and emits `Starting` (with a dry-run note when the infra manager's
   `/health` says `dryRun`).
2. Generates an ed25519 keypair in a temp dir (`SSH key` step).
3. `POST /infra/v1/deployments` (workload `fl`, `group` = submission id,
   `owner` = the user, `instanceKey` for a provider VM, both keys) and polls
   the job every 2 s, copying each event verbatim into the run's panel
   (`Azure access`, `Terraform init`, `Creating VM`, `VM setup`, ...).
4. On failure emits `Provisioning failed` with the job's `error.message`.
5. On success runs the gateway steps over SSH (`internal/postapply`) with the
   job's `outputs.publicIp`, keeps the private key for the one-time download
   and emits the final `Creating VM` done message.

The external routes of the orchestrator are unchanged.

## VM teardown

Once a session is over the orchestrator deletes its VMs (`AUTO_TEARDOWN`,
default `true`): after the output was collected from the server VM (success
or not), or right away when the session failed. Never when the infra manager
is in dry-run mode.

- The VMs of a submission are found with `GET /infra/v1/deployments?workload=fl&name=<VM name>`
  and each is deleted with `POST /infra/v1/deployments/destroy` (a job,
  polled like an apply). The infra manager authenticates the destroy like
  the creation. A deployment that disappeared counts as deleted; one the
  infra manager reports without an owner (an old run) is matched to a
  provider through the contract's provider list and the instance key.
- A destroy job failing with `AZURE_TOKEN_NEEDED` (provider token missing,
  expiring within 5 minutes or rejected) leaves that VM `needs_token`, and
  gov_layer is told (`POST {AAA_URL}/p3dx/internal/fl/teardown-notify`, kind
  `token_needed`) to ask the provider for a fresh one; once they paste it
  gov_layer calls `POST /p3dx/internal/fl/teardown-retry` (X-Internal-Key).
  gov_layer also gets `done` / `failed` per provider, and `session_done`
  (every VM deleted) or `session_failed` (server VM) for the output owner.
  `DRY_RUN` marks a part `skipped`.
- Progress: one JSON record per submission in `TEARDOWN_STATE_DIR` (default
  `state/teardown/`), restart-safe; `GET/POST /p3dx/vm-provisioning/teardown`
  (owner or operator) reads it / retries. The panels show a "Cleanup" phase:
  `Cleanup: server VM` / `Cleanup: <user>'s VM` on the server run,
  `Cleanup: your VM` on each provider's run, then a `Cleanup` summary.
