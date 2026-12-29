// Package config loads runtime configuration for the fl-orchestrator service
// from environment variables (and the service's own .env, loaded with
// override semantics — see LoadEnv), mirroring p3dx_gov_layer's config
// package.
package config

import (
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

// Config holds every tunable used by the service.
type Config struct {
	Port    string // PORT (default 3002)
	CORSRaw string // CORS_ORIGINS: the websites whose pages may call this service, comma separated

	KeycloakBaseURL string // KEYCLOAK_BASE_URL
	KeycloakRealm   string // KEYCLOAK_REALM

	// The infra manager (p3dx-infra-manager) creates and deletes the VMs and
	// holds every Azure credential; this service only calls it.
	InfraManagerURL string // INFRA_MANAGER_URL (default http://localhost:3003)
	InfraManagerKey string // INFRA_MANAGER_KEY — its INTERNAL_SERVICE_KEY, sent as X-Internal-Key

	// The orchestrator's own database: everything it keeps is there.
	DatabaseURL string // DATABASE_URL — holds the password, never log it
	StateKey    string // STATE_ENCRYPTION_KEY — encrypts the secrets in it, never log it

	// --- Flotilla join gateway ---

	// The orchestrator's own Keycloak identity (client-credentials grant,
	// realm role fl-orchestrator): used to report jobs to gov_layer.
	KeycloakClientID     string // KEYCLOAK_CLIENT_ID (default p3dx-fl-orchestrator)
	KeycloakClientSecret string // KEYCLOAK_CLIENT_SECRET
	GovLayerURL          string // GOV_LAYER_URL (default http://localhost:8083/api/v1)
	AAAPublicURL         string // AAA_PUBLIC_URL — this service's own address as the VMs reach it

	// Paths on the session VMs (cloud-init.sh.tftpl creates them).
	GatewayDir      string // GATEWAY_DIR (default /etc/flotilla-gateway)
	SidecarDir      string // SIDECAR_DIR (default /etc/flotilla-sidecar)
	VMFlotillaDir   string // VM_FLOTILLA_DIR (default flotilla, relative to the VM user's home)
	GatewayUID      string // GATEWAY_UID — uid the gateway image runs as (default 10001)
	GatewayRESTPort int    // GATEWAY_REST_PORT (default 12345)
	SSHUser         string // VM_SSH_USER (default azureuser — fl-participant-vm's admin_username (p3dx-infra-manager))
	SSHPort         string // VM_SSH_PORT (default 22)

	// RunRetention (VM_RUN_RETENTION, default 720h = 30 days) is how long a
	// provisioning run stays listed/reopenable after its last change.
	RunRetention time.Duration

	VMCredentialClaimTTL time.Duration // VM_CREDENTIAL_CLAIM_TTL (default 90m)
	OwnerWaitTimeout     time.Duration // OWNER_WAIT_TIMEOUT (default 45m)
	GatewayReadyTimeout  time.Duration // GATEWAY_READY_TIMEOUT (default 5m)

	// --- The queue: the refined gov_layer puts FL jobs on a RabbitMQ queue
	// and this service runs them on its own.

	RMQURL         string        // FL_RMQ_URL — holds the password, never log it
	RMQQueue       string        // FL_RMQ_QUEUE (default fl-request)
	TokenWait      time.Duration // FL_TOKEN_WAIT (default 2h): how long to wait for an Azure token
	JoinWait       time.Duration // FL_JOIN_WAIT (default 30m): how long to wait for all clients to join
	ReportInterval time.Duration // FL_REPORT_INTERVAL (default 2m): heartbeat to gov_layer
}

// LoadEnv loads the service's own .env with OVERRIDE semantics, matching
// gov_layer's config.LoadEnv. A missing .env is non-fatal.
func LoadEnv() {
	_ = godotenv.Overload(".env")
}

// Load reads configuration from the environment.
func Load() *Config {
	return &Config{
		Port:    getEnv("PORT", "3002"),
		CORSRaw: os.Getenv("CORS_ORIGINS"),

		KeycloakBaseURL: os.Getenv("KEYCLOAK_BASE_URL"),
		KeycloakRealm:   os.Getenv("KEYCLOAK_REALM"),

		InfraManagerURL: strings.TrimRight(getEnv("INFRA_MANAGER_URL", "http://localhost:3003"), "/"),
		InfraManagerKey: os.Getenv("INFRA_MANAGER_KEY"),

		DatabaseURL: os.Getenv("DATABASE_URL"),
		StateKey:    os.Getenv("STATE_ENCRYPTION_KEY"),

		KeycloakClientID:     getEnv("KEYCLOAK_CLIENT_ID", "p3dx-fl-orchestrator"),
		KeycloakClientSecret: os.Getenv("KEYCLOAK_CLIENT_SECRET"),

		GovLayerURL:  strings.TrimRight(getEnv("GOV_LAYER_URL", "http://localhost:8083/api/v1"), "/"),
		AAAPublicURL: strings.TrimRight(os.Getenv("AAA_PUBLIC_URL"), "/"),

		GatewayDir:      getEnv("GATEWAY_DIR", "/etc/flotilla-gateway"),
		SidecarDir:      getEnv("SIDECAR_DIR", "/etc/flotilla-sidecar"),
		VMFlotillaDir:   getEnv("VM_FLOTILLA_DIR", "flotilla"),
		GatewayUID:      getEnv("GATEWAY_UID", "10001"),
		GatewayRESTPort: getEnvInt("GATEWAY_REST_PORT", 12345),
		SSHUser:         getEnv("VM_SSH_USER", "azureuser"),
		SSHPort:         getEnv("VM_SSH_PORT", "22"),

		RunRetention: getEnvDuration("VM_RUN_RETENTION", 30*24*time.Hour),

		// A VM credential must survive the whole VM creation, and all VMs are
		// created before any client needs it.
		VMCredentialClaimTTL: getEnvDuration("VM_CREDENTIAL_CLAIM_TTL", 90*time.Minute),
		OwnerWaitTimeout:     getEnvDuration("OWNER_WAIT_TIMEOUT", 45*time.Minute),
		GatewayReadyTimeout:  getEnvDuration("GATEWAY_READY_TIMEOUT", 5*time.Minute),

		RMQURL:         os.Getenv("FL_RMQ_URL"),
		RMQQueue:       getEnv("FL_RMQ_QUEUE", "fl-request"),
		TokenWait:      getEnvDuration("FL_TOKEN_WAIT", 2*time.Hour),
		JoinWait:       getEnvDuration("FL_JOIN_WAIT", 30*time.Minute),
		ReportInterval: getEnvDuration("FL_REPORT_INTERVAL", 2*time.Minute),
	}
}

// TempDir is the one folder for the short-lived files ssh needs; it is emptied
// at every start.
func (c *Config) TempDir() string {
	return filepath.Join(os.TempDir(), "p3dx-fl-orchestrator-"+c.Port)
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v, err := strconv.Atoi(os.Getenv(key)); err == nil && v > 0 {
		return v
	}
	return fallback
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		log.Printf("[config] %s=%q is not a positive duration — using %s", key, raw, fallback)
		return fallback
	}
	return d
}
