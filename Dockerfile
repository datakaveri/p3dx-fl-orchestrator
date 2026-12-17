# p3dx-fl-orchestrator: Go server + the ssh client it uses to finish setting up the FL VMs.
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/p3dx-fl-orchestrator ./cmd/server

FROM debian:bookworm-slim
# openssh-client: ssh to the VMs and ssh-keygen (which needs a passwd entry, hence the user).
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10002 --home-dir /app orch
# Service root = working directory: state/ (gateway CA, runs, teardown, FL output) lives here.
WORKDIR /app
COPY --from=build /out/p3dx-fl-orchestrator /app/bin/p3dx-fl-orchestrator
RUN mkdir -p /app/state && chown -R orch:orch /app
USER orch
ENV HOME=/app PORT=3002
EXPOSE 3002
ENTRYPOINT ["/app/bin/p3dx-fl-orchestrator"]
