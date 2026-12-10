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
