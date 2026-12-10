GO ?= go

.PHONY: build server test

build: server

server:
	$(GO) build -o bin/p3dx-fl-orchestrator ./cmd/server

test:
	$(GO) test ./...
