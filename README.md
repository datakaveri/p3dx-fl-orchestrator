# p3dx-fl-orchestrator

Runs FL sessions end to end. The refined gov_layer puts each FL job on a
RabbitMQ queue and this service runs it on its own, one session at a time: wait
for every provider's Azure access, create the VMs, secure the gateway, train,
save the result, delete the VMs, report to gov_layer.

It does **not** run terraform or touch Azure: VMs are created and deleted by
[p3dx-infra-manager](../p3dx-infra-manager) through the HTTP contract in its
`docs/API.md` (`internal/infraclient`). See `docs/azure-fl-provisioning.md`.

```
make build   # bin/p3dx-fl-orchestrator
make test
```

## Running it

- Required in `.env` (see `.env.example`): `FL_RMQ_URL`, `AAA_PUBLIC_URL` (this
  service as the VMs reach it), `KEYCLOAK_CLIENT_SECRET` and
  `INFRA_MANAGER_KEY`, plus `DATABASE_URL` and `STATE_ENCRYPTION_KEY` (see
  "The database"). Also set `GOV_LAYER_URL` (the refined gov_layer, with
  `/api/v1`) and `INFRA_MANAGER_URL` (default `http://localhost:3003`). The
  orchestrator signs the session gateways' tokens itself.
- Run exactly one instance (in Kubernetes: strategy `Recreate`). The service
  enforces it with a lock in its database: a second one waits up to 60 s for the
  first to go, then exits. After a restart, a job still waiting carries on; one
  that had started its VMs (or was being ended) fails and they are deleted.
- A deletion that fails is run again every 5 minutes until the VMs are gone.
  One that needs a provider's Azure access waits for a new token instead.

## The database

The service keeps nothing on disk that outlives it; everything is in its own
PostgreSQL database.

```
psql -c 'CREATE DATABASE fl_orchestrator'
openssl rand -base64 32     # STATE_ENCRYPTION_KEY
```

- `DATABASE_URL` must be a direct connection (or a session-pooling one): the
  one-instance lock belongs to a database session, which a transaction-pooling
  pgbouncer does not keep.
- The tables are made and upgraded at start (`internal/postgres/migrations/`,
  recorded in `schema_migrations`). A database with another service's migrations
  is refused.

| Table | What is in it |
|---|---|
| `jobs`, `job_providers` | the jobs taken from the queue |
| `vm_runs` | the progress panels (run tokens encrypted) |
| `teardowns` | the deletion of each job's VMs |
| `server_vm_access` | a server VM's SSH key (encrypted) until the result is saved |
| `job_results`, `job_result_parts` | metrics and summary; the model (at most 256 MB) in pieces of 4 MB |
| `gateway_certificates` | every certificate issued |
| `service_keys` | the gateway CA key and certificate and the token signing key (keys encrypted) |

**Back up** the database, and keep `STATE_ENCRYPTION_KEY` safe and apart from
the backups. Losing either means losing track of the VMs still running (they
then have to be found and deleted by hand in Azure), and a new CA that clients
do not know. A wrong key is refused at start; a stored key is never replaced.

While the database is away the service carries on from memory and saves what
changed once it is back. It takes no new job and makes no VM until the job is
saved, and VMs are deleted only once it can be read again. A result that cannot
be read off the server VM in three tries fails the job; one that only the
database does not take is tried for 30 minutes first.

The only files are the short-lived ones `ssh` needs, in
`<temporary folder>/p3dx-fl-orchestrator-<PORT>` (emptied at every start).

Nothing is imported from the files an earlier version kept in `state/`.

## Routes (under `/p3dx`)

Nobody starts or changes a session by hand. With the user's Keycloak token:

- `GET vm-provisioning/runs?jobId=`: the caller's progress panels
- `GET vm-provisioning/private-key?token=`: a run's SSH key, once
- `POST vm-provisioning/teardown` `{jobId}`, `GET vm-provisioning/teardown?jobId=`:
  VM clean-up of an ended session (its consumer only)
- `GET fl-output/{jobId}[/download]`: the result (consumer only)

Without one:

- `GET vm-provisioning/stream?token=`: a run's progress (SSE)
- `GET gateway-ca-cert`: the gateway CA certificate
- `GET fl/gateway-keys` and `POST fl/vm-token`: for the gateways and client VMs

## Code

`internal/flrun` (job rules), `fljob`, `flqueue`, `govjob`, `gwtoken`,
`floutput`; `postgres` (the database), `persist` (saving again what could not
be saved); `provisioning`, `postapply`, `gatewayca`, `flauto`, `teardown` do
the steps. `internal/flqueue/broker_test.go` also runs against a real RabbitMQ
when `FL_TEST_RMQ_URL` and `FL_TEST_RMQ_ADMIN_URL` are set, and the database
tests (`internal/postgres`, and one in `internal/httpapi`) when
`FL_TEST_DATABASE_URL` is the `postgres://` address of a server where they may
create databases. Other tests use `internal/memdb`.
