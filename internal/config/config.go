// Package config loads runtime configuration for the fl-orchestrator service
// from environment variables (and the service's own .env, loaded with
// override semantics — see LoadEnv), mirroring p3dx_gov_layer's config
// package.
package config

import (
	"fmt"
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
	CORSRaw string // CORS_ORIGINS

	KeycloakBaseURL string // KEYCLOAK_BASE_URL
	KeycloakRealm   string // KEYCLOAK_REALM

	// InternalServiceKey guards POST /p3dx/internal/register-expected-providers
	// (X-Internal-Key header). An empty value disables the check, same
	// "empty disables it" convention as gov_layer's VM_REGISTRY_TOKEN.
	InternalServiceKey string

	// GHCR pull creds, forwarded to terraform as TF_VAR_ghcr_namespace /
	// TF_VAR_ghcr_token (see internal/provisioning) — lets provisioned VMs
	// `docker login ghcr.io` instead of building from source.
	GHCRNamespace string
	GHCRPullToken string

	// The platform's own Entra app (client credentials), used for the FL
	// server VM ("user" role), which lands in our subscription. Passed to
	// terraform as ARM_CLIENT_ID / ARM_CLIENT_SECRET / ARM_TENANT_ID /
	// ARM_SUBSCRIPTION_ID. AzureServerResourceGroup (optional) names an
	// existing resource group to deploy into; empty = terraform creates one.
	AzureServerClientID       string // AZURE_SERVER_CLIENT_ID
	AzureServerClientSecret   string // AZURE_SERVER_CLIENT_SECRET
	AzureServerTenantID       string // AZURE_SERVER_TENANT_ID
	AzureServerSubscriptionID string // AZURE_SERVER_SUBSCRIPTION_ID
	AzureServerResourceGroup  string // AZURE_SERVER_RESOURCE_GROUP

	// AzShimPath (AZ_SHIM_PATH, default <ServiceRoot>/bin/az-shim) is the
	// cmd/az-shim binary: a fake `az` that hands terraform a data provider's
	// stored ARM token when it creates their client VM.
	AzShimPath string
	// AzureVMName (AZURE_VM_NAME, default "FL-VM") is the Azure name of every
	// VM the orchestrator creates, server and client: the resource-group
	// policy from the Azure setup only allows that one name.
	AzureVMName string

	// TerraformDir is the participant-vm terraform root, local to this
	// service now (moved in from the workspace-root terraform/ directory).
	TerraformDir string

	// ServiceRoot is this service's own directory (p3dx-fl-orchestrator/),
	// used to resolve TerraformDir, the provisioning log dir, and the
	// terraform plugin cache — all local to this service, not the outer
	// workspace.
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
	SSHUser         string // VM_SSH_USER (default azureuser — participant-vm's admin_username)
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

	// DryRunVMs (DRY_RUN_VMS, "role=host,user:<username>=host,vm:<VM Name>=host,...")
	// is a test-only mode: runs use these existing VMs instead of signing in
	// to Azure and creating one. A "user:<username>" entry pins the caller's
	// run to that host — every VM of one submission now shares the name
	// p3dx-fl-<id>, so the caller is what tells two providers apart; then a
	// legacy "vm:<VM Name>" entry (runs without a submission); otherwise the
	// run's role picks the host. Empty = normal runs.
	DryRunVMs map[string]string

	// AutoTeardown (AUTO_TEARDOWN, default true): delete a session's VMs
	// (terraform destroy per run) once it is over — after its output is
	// collected, or right away when it failed. Never in dry-run mode.
	AutoTeardown bool
	// TeardownStateDir (TEARDOWN_STATE_DIR, default <ServiceRoot>/state/teardown)
	// holds one teardown record per submission (<submission>.json).
	TeardownStateDir string

	VMCredentialClaimTTL time.Duration // VM_CREDENTIAL_CLAIM_TTL (default 30m)
	OwnerWaitTimeout     time.Duration // OWNER_WAIT_TIMEOUT (default 45m)
	GatewayReadyTimeout  time.Duration // GATEWAY_READY_TIMEOUT (default 5m)
}

// LoadEnv loads the service's own .env with OVERRIDE semantics, matching
// gov_layer's config.LoadEnv. A missing .env is non-fatal.
func LoadEnv() {
	_ = godotenv.Overload(".env")
}

// Load reads configuration from the environment.
func Load() *Config {
	root := serviceRoot()

	dryRunVMs, err := ParseDryRunVMs(os.Getenv("DRY_RUN_VMS"))
	if err != nil {
		log.Fatalf("[config] DRY_RUN_VMS: %v", err)
	}

	return &Config{
		Port:    getEnv("PORT", "3002"),
		CORSRaw: os.Getenv("CORS_ORIGINS"),

		KeycloakBaseURL: os.Getenv("KEYCLOAK_BASE_URL"),
		KeycloakRealm:   os.Getenv("KEYCLOAK_REALM"),

		InternalServiceKey: os.Getenv("INTERNAL_SERVICE_KEY"),

		GHCRNamespace: os.Getenv("GHCR_NAMESPACE"),
		GHCRPullToken: os.Getenv("GHCR_PULL_TOKEN"),

		AzureServerClientID:       strings.TrimSpace(os.Getenv("AZURE_SERVER_CLIENT_ID")),
		AzureServerClientSecret:   strings.TrimSpace(os.Getenv("AZURE_SERVER_CLIENT_SECRET")),
		AzureServerTenantID:       strings.TrimSpace(os.Getenv("AZURE_SERVER_TENANT_ID")),
		AzureServerSubscriptionID: strings.TrimSpace(os.Getenv("AZURE_SERVER_SUBSCRIPTION_ID")),
		AzureServerResourceGroup:  strings.TrimSpace(os.Getenv("AZURE_SERVER_RESOURCE_GROUP")),
		AzShimPath:                resolvePath(root, getEnv("AZ_SHIM_PATH", filepath.Join("bin", "az-shim"))),
		AzureVMName:               strings.TrimSpace(getEnv("AZURE_VM_NAME", "FL-VM")),

		TerraformDir: getEnv("TERRAFORM_DIR", filepath.Join(root, "terraform", "participant-vm")),
		ServiceRoot:  root,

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

		DryRunVMs: dryRunVMs,

		AutoTeardown:     getEnvBool("AUTO_TEARDOWN", true),
		TeardownStateDir: resolvePath(root, getEnv("TEARDOWN_STATE_DIR", filepath.Join("state", "teardown"))),

		VMCredentialClaimTTL: getEnvDuration("VM_CREDENTIAL_CLAIM_TTL", 30*time.Minute),
		OwnerWaitTimeout:     getEnvDuration("OWNER_WAIT_TIMEOUT", 45*time.Minute),
		GatewayReadyTimeout:  getEnvDuration("GATEWAY_READY_TIMEOUT", 5*time.Minute),
	}
}

// ParseDryRunVMs parses DRY_RUN_VMS ("user=<host>,data-provider=<host>",
// plus optional "user:<username>=<host>" and "vm:<VM Name>=<host>" entries)
// into a key -> host map, keyed by role, "user:<username>" or
// "vm:<VM Name>". Empty input means dry-run is off.
func ParseDryRunVMs(raw string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	for _, entry := range strings.Split(raw, ",") {
		role, host, ok := strings.Cut(entry, "=")
		role, host = strings.TrimSpace(role), strings.TrimSpace(host)
		if !ok || role == "" || host == "" {
			return nil, fmt.Errorf("malformed entry %q (want role=host)", strings.TrimSpace(entry))
		}
		if name, isVM := strings.CutPrefix(role, "vm:"); isVM {
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("malformed entry %q (want vm:<VM Name>=host)", strings.TrimSpace(entry))
			}
		} else if name, isUser := strings.CutPrefix(role, "user:"); isUser {
			if strings.TrimSpace(name) == "" {
				return nil, fmt.Errorf("malformed entry %q (want user:<username>=host)", strings.TrimSpace(entry))
			}
		} else if role != "user" && role != "data-provider" {
			return nil, fmt.Errorf("unknown role %q (want user, data-provider, user:<username> or vm:<VM Name>)", role)
		}
		out[role] = host
	}
	return out, nil
}

// resolvePath makes a relative path relative to the service root.
func resolvePath(root, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(root, p)
}

// AzureServerConfigured reports whether the platform's Entra app for the
// server VM is configured. AZURE_SERVER_SUBSCRIPTION_ID is optional: when
// blank, the one subscription the app can see is used.
func (c *Config) AzureServerConfigured() bool {
	return c.AzureServerClientID != "" && c.AzureServerClientSecret != "" &&
		c.AzureServerTenantID != ""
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
