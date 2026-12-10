// Command server is the fl-orchestrator entry point. It drives VM
// provisioning through p3dx-infra-manager (which owns terraform and every
// Azure credential) and the post-flow that auto-starts FL training once
// every expected provider has connected — pulled out of p3dx-aaa into its
// own process/port (3002 by default).
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/httpapi"
)

func main() {
	config.LoadEnv()
	cfg := config.Load()
	if cfg.InternalServiceKey == "" {
		log.Fatal("[fl-orchestrator] INTERNAL_SERVICE_KEY must be set: VM credentials are handed over on the internal routes")
	}
	if cfg.KeycloakClientSecret == "" {
		log.Fatal("[fl-orchestrator] KEYCLOAK_CLIENT_SECRET must be set: the orchestrator's service account secures session gateways")
	}

	if cfg.InfraManagerKey == "" {
		log.Fatal("[fl-orchestrator] INFRA_MANAGER_KEY must be set: it authenticates this service to p3dx-infra-manager")
	}

	api := httpapi.New(cfg)

	server := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: api.Handler(),
	}

	go func() {
		log.Printf("[fl-orchestrator] running on port %s (infra manager: %s)", cfg.Port, cfg.InfraManagerURL)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[ERROR] server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
	log.Println("[fl-orchestrator] shut down")
}
