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

## What the orchestrator does

`internal/provisioning`, per VM of a job (started by `internal/flrun`):

1. Names the VM (`p3dx-fl-<last 10 chars of the job id>`, the orchestrator's
   rule) and emits `Starting` (with a dry-run note when the infra manager's
   `/health` says `dryRun`).
2. Generates an ed25519 keypair in a temporary folder (`SSH key` step; see
   "The database" in the README).
3. `POST /infra/v1/deployments` (workload `fl`, `group` = contract id,
   `owner` = the user, `instanceKey` for a provider VM, both keys) and polls
   the infra manager's job every 2 s, copying its events into the run's panel
   (`Azure access`, `Terraform init`, `Creating VM`, `VM setup`, ...).
4. On failure the infra manager's error text goes to the log only; the panels
   are told in plain words.
5. On success runs the gateway steps over SSH (`internal/postapply`) with the
   infra job's `outputs.publicIp`, keeps the private key for the one-time
   download and emits the final `Creating VM` done message.

## VM teardown

Once a session is over the orchestrator deletes its VMs: after the result was
saved from the server VM, or right away when the session failed. Never when the
infra manager is in dry-run mode.

- The VMs of a job are found with `GET /infra/v1/deployments?workload=fl&name=<VM name>`
  and each is deleted with `POST /infra/v1/deployments/destroy` (an infra job,
  polled like an apply). The infra manager authenticates the destroy like
  the creation. A deployment that disappeared counts as deleted; one the
  infra manager reports without an owner is matched to a provider through the
  contract's provider list and the instance key. A destroy refused because the
  VM is still being created is asked again for up to 10 minutes.
- A destroy job failing with `AZURE_TOKEN_NEEDED` (provider token missing,
  expiring within 5 minutes or rejected) leaves that VM `needs_token`. The
  provider's run says so (`needs`), and the deletion is retried once they have
  stored a new token. `DRY_RUN` marks a part `skipped`.
- Progress: one record per job in the `teardowns` table, restart-safe;
  `GET/POST /p3dx/vm-provisioning/teardown`
  (the session's consumer, once it has ended) reads it / retries. The panels
  show a "Cleanup" phase: `Cleanup: server VM` / `Cleanup: <user>'s VM` on the
  server run, `Cleanup: your VM` on each provider's run, then a `Cleanup`
  summary.
