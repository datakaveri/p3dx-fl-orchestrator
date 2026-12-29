// Command server is the fl-orchestrator entry point. It drives VM
// provisioning through p3dx-infra-manager (which owns terraform and every
// Azure credential) and the post-flow that auto-starts FL training once
// every expected provider has connected — pulled out of p3dx-aaa into its
// own process/port (3002 by default).
package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flqueue"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/httpapi"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postgres"
)

// lockWait is how long to wait for an instance that is going away.
const lockWait = 60 * time.Second

func main() {
	config.LoadEnv()
	cfg := config.Load()
	if cfg.RMQURL == "" {
		log.Fatal("[fl-orchestrator] FL_RMQ_URL must be set: FL jobs come from gov_layer's RabbitMQ queue")
	}
	if err := flqueue.CheckURL(cfg.RMQURL); err != nil {
		log.Fatalf("[fl-orchestrator] %v", err)
	}
	if cfg.AAAPublicURL == "" {
		log.Fatal("[fl-orchestrator] AAA_PUBLIC_URL must be set: it is this service's own address as the VMs reach it")
	}
	if cfg.KeycloakClientSecret == "" {
		log.Fatal("[fl-orchestrator] KEYCLOAK_CLIENT_SECRET must be set: the orchestrator's service account secures session gateways")
	}

	if cfg.InfraManagerKey == "" {
		log.Fatal("[fl-orchestrator] INFRA_MANAGER_KEY must be set: it authenticates this service to p3dx-infra-manager")
	}

	if cfg.DatabaseURL == "" {
		log.Fatal("[fl-orchestrator] DATABASE_URL must be set: everything this service keeps is in its database")
	}
	key, err := postgres.ParseKey(cfg.StateKey)
	if err != nil {
		log.Fatalf("[fl-orchestrator] STATE_ENCRYPTION_KEY %v", err)
	}

	server := &http.Server{Addr: ":" + cfg.Port}

	// Bound before any queued job is taken up: a second copy started by
	// mistake stops here, before it can touch the first one's sessions.
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("[ERROR] server failed: %v", err)
	}
	// And one instance per database, wherever it runs: taken before any saved
	// state is read.
	lock, err := postgres.AcquireLock(context.Background(), cfg.DatabaseURL, lockWait, func(err error) {
		log.Fatalf("[fl-orchestrator] %v", err)
	})
	if err != nil {
		log.Fatalf("[fl-orchestrator] %v", err)
	}
	defer lock.Release()
	db, err := postgres.Open(context.Background(), cfg.DatabaseURL, key)
	if err != nil {
		log.Fatalf("[fl-orchestrator] %v", err)
	}
	// What a process that was killed left of the key files ssh reads.
	if err := os.RemoveAll(cfg.TempDir()); err != nil {
		log.Fatalf("[fl-orchestrator] empty the temporary folder: %v", err)
	}
	if err := os.Mkdir(cfg.TempDir(), 0o700); err != nil {
		log.Fatalf("[fl-orchestrator] temporary folder: %v", err)
	}
	api := httpapi.New(cfg, db)
	server.Handler = api.Handler()

	work, stopWork := context.WithCancel(context.Background())
	defer stopWork()
	api.Start(work)

	go func() {
		log.Printf("[fl-orchestrator] running on port %s (infra manager: %s)", cfg.Port, cfg.InfraManagerURL)
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[ERROR] server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	stopWork()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	flush, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	api.Flush(flush)
	log.Println("[fl-orchestrator] shut down")
}
