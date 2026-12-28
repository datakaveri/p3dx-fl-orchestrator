# p3dx-fl-orchestrator

Drives an FL session end to end: VM provisioning progress, the Flotilla join
gateway CA and post-provisioning steps, FL auto-start and output collection,
and VM teardown.

It does **not** run terraform or touch Azure: VMs are created and deleted by
[p3dx-infra-manager](../p3dx-infra-manager) through the HTTP contract in its
`docs/API.md` (`internal/infraclient`). See `docs/azure-fl-provisioning.md`.

Set `INFRA_MANAGER_URL` (default `http://localhost:3003`) and
`INFRA_MANAGER_KEY` (required) in `.env`; see `.env.example`.

```
make build   # bin/p3dx-fl-orchestrator
make test
```

## Queue mode (`FL_RMQ_URL`)

With `FL_RMQ_URL` set, the refined gov_layer puts each FL job on a RabbitMQ
queue and this service runs it on its own, one session at a time: wait for
every provider's Azure access, create the VMs, secure the gateway, train, save
the result, delete the VMs, report to gov_layer. Without the setting nothing
here applies.

- Needed besides the settings above: `FL_RMQ_URL`, `GOV_LAYER_URL` (the refined
  gov_layer, with `/api/v1`) and `AAA_PUBLIC_URL` (this service as the VMs reach
  it). The orchestrator signs the session gateways' tokens itself.
- Routes: `runs`, `stream`, `private-key`, `teardown`, `gateway-ca-cert`, plus
  `GET /p3dx/fl-output/{jobId}[/download]` (consumer only),
  `GET /p3dx/fl/gateway-keys` and `POST /p3dx/fl/vm-token` (client VMs). The
  routes that start or change a session by hand are not served.
- Run exactly one instance (in Kubernetes: strategy `Recreate`), and keep
  `state/` on a disk that outlives it. After a restart, a job still waiting
  carries on; one that had started its VMs (or was being ended) fails and they
  are deleted.
- A deletion that fails is run again every 5 minutes until the VMs are gone.
  One that needs a provider's Azure access waits for a new token instead.
- Code: `internal/flrun` (job rules), `fljob`, `flqueue`, `govjob`, `gwtoken`,
  `floutput`. `internal/flqueue/broker_test.go` also runs against a real
  RabbitMQ when `FL_TEST_RMQ_URL` and `FL_TEST_RMQ_ADMIN_URL` are set.
