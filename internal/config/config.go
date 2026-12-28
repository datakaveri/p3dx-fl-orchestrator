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

	// InternalServiceKey guards POST /p3dx/internal/register-expected-providers
	// (X-Internal-Key header). An empty value disables the check, same
	// "empty disables it" convention as gov_layer's VM_REGISTRY_TOKEN.
	InternalServiceKey string

	// The infra manager (p3dx-infra-manager) creates and deletes the VMs and
	// holds every Azure credential; this service only calls it.
	InfraManagerURL string // INFRA_MANAGER_URL (default http://localhost:3003)
	InfraManagerKey string // INFRA_MANAGER_KEY — its INTERNAL_SERVICE_KEY, sent as X-Internal-Key

	// ServiceRoot is this service's own directory (p3dx-fl-orchestrator/),
	// which relative state paths are resolved against.
	ServiceRoot string

	// --- Flotilla join gateway ---

	// The orchestrator's own Keycloak identity (client-credentials grant,
	// realm role fl-orchestrator): used to check contracts with gov_layer
	// before issuing gateway certificates, to call the gateway's REST API, and
	// for gov_layer's VM-credential callback.
	KeycloakClientID     string // KEYCLOAK_CLIENT_ID (default p3dx-fl-orchestrator)
	KeycloakClientSecret string // KEYCLOAK_CLIENT_SECRET
	// FlotillaVMClientID is the Keycloak client VM credentials are minted
	// for; its tokens are refused on this service's own endpoints.
	FlotillaVMClientID string // FLOTILLA_VM_CLIENT_ID (default flotilla-vm)

	GovLayerURL  string // GOV_LAYER_URL (default http://localhost:8083/api/v1)
	AAAURL       string // AAA_URL — gov_layer's root URL as this service reaches it (VM credentials)
	AAAPublicURL string // AAA_PUBLIC_URL — gov_layer's root URL as client VMs reach it (sidecar token refresh)

	// Paths on the session VMs (cloud-init.sh.tftpl creates them).
	GatewayDir      string // GATEWAY_DIR (default /etc/flotilla-gateway)
	SidecarDir      string // SIDECAR_DIR (default /etc/flotilla-sidecar)
	VMFlotillaDir   string // VM_FLOTILLA_DIR (default flotilla, relative to the VM user's home)
	GatewayUID      string // GATEWAY_UID — uid the gateway image runs as (default 10001)
	GatewayRESTPort int    // GATEWAY_REST_PORT (default 12345)
	SSHUser         string // VM_SSH_USER (default azureuser — fl-participant-vm's admin_username (p3dx-infra-manager))
	SSHPort         string // VM_SSH_PORT (default 22)

	// The orchestrator is the CA for Flotilla join gateways (gatewayca): its
	// own RSA key and self-signed certificate, generated on first start, sign
	// each FL session gateway's TLS certificate. Every issued certificate is
	// recorded as <GatewayCertRecordsDir>/<serial>.json.
	GatewayCAKeyPath      string // GATEWAY_CA_KEY_PATH (default <ServiceRoot>/state/gateway-ca/ca.key)
	GatewayCACertPath     string // GATEWAY_CA_CERT_PATH (default <ServiceRoot>/state/gateway-ca/ca.pem)
	GatewayCertRecordsDir string // GATEWAY_CERT_RECORDS_DIR (default <ServiceRoot>/state/gateway-ca/certs)

	// FLOutputStateDir (FL_OUTPUT_STATE_DIR, default <ServiceRoot>/state/fl-owner)
	// keeps each submission's output-owner (server) VM SSH key, known_hosts
	// and IP, so FL output can be collected after the provisioning run's
	// temp dir is wiped or the service restarts. Only the server VM's key.
	FLOutputStateDir string
	// RunRetention (VM_RUN_RETENTION, default 720h = 30 days) is how long a
	// provisioning run stays listed/reopenable after its last change. Runs
	// are kept under <FLOutputStateDir>/runs/, one JSON file per run token.
	RunRetention time.Duration
	// VMRegistryToken (VM_REGISTRY_TOKEN) is sent as X-VM-Registry-Token to
	// gov_layer's /vm-registry/output-owner (restart fallback for the owner IP).
	VMRegistryToken string

	// AutoTeardown (AUTO_TEARDOWN, default true): delete a session's VMs
	// (via the infra manager) once it is over — after its output is
	// collected, or right away when it failed. Never in dry-run mode.
	AutoTeardown bool
	// TeardownStateDir (TEARDOWN_STATE_DIR, default <ServiceRoot>/state/teardown)
	// holds one teardown record per submission (<submission>.json).
	TeardownStateDir string

	VMCredentialClaimTTL time.Duration // VM_CREDENTIAL_CLAIM_TTL (default 30m; 90m in queue mode)
	OwnerWaitTimeout     time.Duration // OWNER_WAIT_TIMEOUT (default 45m)
	GatewayReadyTimeout  time.Duration // GATEWAY_READY_TIMEOUT (default 5m)

	// --- Queue mode (on only when FL_RMQ_URL is set): the refined gov_layer
	// puts FL jobs on a RabbitMQ queue and this service runs them on its own.
	// AAA_PUBLIC_URL is then this service's own address as the VMs reach it.

	RMQURL         string        // FL_RMQ_URL — holds the password, never log it
	RMQQueue       string        // FL_RMQ_QUEUE (default fl-request)
	JobsDir        string        // FL_JOBS_DIR (default <ServiceRoot>/state/fl-jobs): saved jobs, signing key
	OutputDir      string        // FL_OUTPUT_DIR (default <ServiceRoot>/state/fl-output): saved results
	TokenWait      time.Duration // FL_TOKEN_WAIT (default 2h): how long to wait for an Azure token
	JoinWait       time.Duration // FL_JOIN_WAIT (default 30m): how long to wait for all clients to join
	ReportInterval time.Duration // FL_REPORT_INTERVAL (default 2m): heartbeat to gov_layer
}

// QueueMode reports whether FL jobs come from the queue.
func (c *Config) QueueMode() bool { return c.RMQURL != "" }

// LoadEnv loads the service's own .env with OVERRIDE semantics, matching
// gov_layer's config.LoadEnv. A missing .env is non-fatal.
func LoadEnv() {
	_ = godotenv.Overload(".env")
}

// Load reads configuration from the environment.
func Load() *Config {
	root := serviceRoot()

	// A VM credential must survive the whole VM creation, and in queue mode
	// all VMs are created before any client needs it.
	claimTTL := 30 * time.Minute
	if os.Getenv("FL_RMQ_URL") != "" {
		claimTTL = 90 * time.Minute
	}

	return &Config{
		Port:    getEnv("PORT", "3002"),
		CORSRaw: os.Getenv("CORS_ORIGINS"),

		KeycloakBaseURL: os.Getenv("KEYCLOAK_BASE_URL"),
		KeycloakRealm:   os.Getenv("KEYCLOAK_REALM"),

		InternalServiceKey: os.Getenv("INTERNAL_SERVICE_KEY"),

		InfraManagerURL: strings.TrimRight(getEnv("INFRA_MANAGER_URL", "http://localhost:3003"), "/"),
		InfraManagerKey: os.Getenv("INFRA_MANAGER_KEY"),
		ServiceRoot:     root,

		KeycloakClientID:     getEnv("KEYCLOAK_CLIENT_ID", "p3dx-fl-orchestrator"),
		KeycloakClientSecret: os.Getenv("KEYCLOAK_CLIENT_SECRET"),
		FlotillaVMClientID:   getEnv("FLOTILLA_VM_CLIENT_ID", "flotilla-vm"),

		GovLayerURL:  strings.TrimRight(getEnv("GOV_LAYER_URL", "http://localhost:8083/api/v1"), "/"),
		AAAURL:       strings.TrimRight(getEnv("AAA_URL", "http://localhost:8083"), "/"),
		AAAPublicURL: strings.TrimRight(os.Getenv("AAA_PUBLIC_URL"), "/"),

		GatewayDir:      getEnv("GATEWAY_DIR", "/etc/flotilla-gateway"),
		SidecarDir:      getEnv("SIDECAR_DIR", "/etc/flotilla-sidecar"),
		VMFlotillaDir:   getEnv("VM_FLOTILLA_DIR", "flotilla"),
		GatewayUID:      getEnv("GATEWAY_UID", "10001"),
		GatewayRESTPort: getEnvInt("GATEWAY_REST_PORT", 12345),
		SSHUser:         getEnv("VM_SSH_USER", "azureuser"),
		SSHPort:         getEnv("VM_SSH_PORT", "22"),

		GatewayCAKeyPath:      getEnv("GATEWAY_CA_KEY_PATH", filepath.Join(root, "state", "gateway-ca", "ca.key")),
		GatewayCACertPath:     getEnv("GATEWAY_CA_CERT_PATH", filepath.Join(root, "state", "gateway-ca", "ca.pem")),
		GatewayCertRecordsDir: getEnv("GATEWAY_CERT_RECORDS_DIR", filepath.Join(root, "state", "gateway-ca", "certs")),

		FLOutputStateDir: getEnv("FL_OUTPUT_STATE_DIR", filepath.Join(root, "state", "fl-owner")),
		VMRegistryToken:  os.Getenv("VM_REGISTRY_TOKEN"),
		RunRetention:     getEnvDuration("VM_RUN_RETENTION", 30*24*time.Hour),

		AutoTeardown:     getEnvBool("AUTO_TEARDOWN", true),
		TeardownStateDir: resolvePath(root, getEnv("TEARDOWN_STATE_DIR", filepath.Join("state", "teardown"))),

		VMCredentialClaimTTL: getEnvDuration("VM_CREDENTIAL_CLAIM_TTL", claimTTL),
		OwnerWaitTimeout:     getEnvDuration("OWNER_WAIT_TIMEOUT", 45*time.Minute),
		GatewayReadyTimeout:  getEnvDuration("GATEWAY_READY_TIMEOUT", 5*time.Minute),

		RMQURL:         os.Getenv("FL_RMQ_URL"),
		RMQQueue:       getEnv("FL_RMQ_QUEUE", "fl-request"),
		JobsDir:        resolvePath(root, getEnv("FL_JOBS_DIR", filepath.Join("state", "fl-jobs"))),
		OutputDir:      resolvePath(root, getEnv("FL_OUTPUT_DIR", filepath.Join("state", "fl-output"))),
		TokenWait:      getEnvDuration("FL_TOKEN_WAIT", 2*time.Hour),
		JoinWait:       getEnvDuration("FL_JOIN_WAIT", 30*time.Minute),
		ReportInterval: getEnvDuration("FL_REPORT_INTERVAL", 2*time.Minute),
	}
}

// resolvePath makes a relative path relative to the service root.
func resolvePath(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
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

func getEnvBool(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		log.Printf("[config] %s=%q is not a boolean — using %t", key, raw, fallback)
		return fallback
	}
	return v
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

// serviceRoot returns this process's working directory (start-all.sh launches
// it from p3dx-fl-orchestrator/, same as every other service here).
func serviceRoot() string {
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return cwd
	}
	return abs
}
