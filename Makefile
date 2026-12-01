# Builds the orchestrator and the az shim it installs per client-VM run
# (see docs/azure-fl-provisioning.md). AZ_SHIM_PATH defaults to bin/az-shim.
GO ?= go

.PHONY: build server az-shim test test-az-shim

build: server az-shim

server:
	$(GO) build -o bin/p3dx-fl-orchestrator ./cmd/server

az-shim:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/az-shim ./cmd/az-shim

test:
	$(GO) test ./...

# End-to-end check that terraform's azurerm reaches ARM through the shim
# (needs terraform and network access; creates nothing).
test-az-shim:
	./scripts/test-az-shim.sh
