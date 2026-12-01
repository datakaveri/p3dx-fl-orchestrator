package provisioning

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/azuretarget"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
)

// TargetDiscoverer finds the subscription, resource group and location a
// provider's ARM token can reach (*azuretarget.Client in production).
type TargetDiscoverer interface {
	Discover(ctx context.Context, token string) (*azuretarget.Target, error)
}

// AzureAccessSource returns a data provider's stored Azure access for one
// submission (*govclient.Client in production).
type AzureAccessSource interface {
	AzureAccess(ctx context.Context, submissionID, providerUsername string) (*govclient.AzureAccess, error)
}

// createdByTag is the created_by tag on every VM the orchestrator creates.
const createdByTag = "p3dx-orchestrator"

// minTokenLifetime: a stored provider token must stay valid at least this
// long for terraform apply (VM creation plus the provisioners) to finish.
const minTokenLifetime = 10 * time.Minute

// azureRun is one run's Azure auth: env overrides for terraform (ARM_*,
// PATH, TF_VAR_*), and the messages for the "Azure access" / "Azure
// account" events. Never holds the token itself.
type azureRun struct {
	env            map[string]string
	accessMessage  string
	accountMessage string
}

// prepareAzure sets up how this run's terraform authenticates to Azure.
//
//   - server VM ("user"): the platform's own Entra app (client secret),
//     which azurerm reads natively from ARM_CLIENT_ID / ARM_CLIENT_SECRET /
//     ARM_TENANT_ID / ARM_SUBSCRIPTION_ID.
//   - client VM ("data-provider"): the provider's stored ARM token from
//     gov_layer, served to azurerm's Azure CLI auth by the az shim
//     (cmd/az-shim), installed as "az" in <workDir>/shim-bin and put first
//     on PATH. The token is written to <workDir>/arm-token (0600), which the
//     run's cleanup removes with workDir.
//
// basePath is the PATH terraform would otherwise get. Errors carry the
// codes the UI reacts to (AZURE_SERVER_NOT_CONFIGURED, AZURE_ACCESS_MISSING,
// AZURE_TOKEN_EXPIRED) as their message prefix.
func (p *Provisioner) prepareAzure(in RunAutoProvisionInput, workDir, basePath string, now time.Time) (*azureRun, error) {
	if in.Role != "data-provider" {
		cfg := p.cfg
		if !cfg.AzureServerConfigured() {
			return nil, errors.New("AZURE_SERVER_NOT_CONFIGURED: the platform's Azure app is not configured (AZURE_SERVER_CLIENT_ID, AZURE_SERVER_CLIENT_SECRET, AZURE_SERVER_TENANT_ID)")
		}
		tgt, err := p.serverAzureTarget()
		if err != nil {
			return nil, err
		}
		env := p.serverAuthEnv(tgt.SubscriptionID)
		env["TF_VAR_subscription_id"] = tgt.SubscriptionID
		env["TF_VAR_existing_resource_group"] = tgt.ResourceGroup
		env["TF_VAR_vm_name_override"] = p.vmName() // same one-name policy as clients
		env["TF_VAR_created_by"] = createdByTag
		if tgt.Location != "" {
			env["TF_VAR_location"] = tgt.Location
		}
		return &azureRun{
			env:            env,
			accessMessage:  "Using the platform's Azure app",
			accountMessage: fmt.Sprintf("Subscription %s, resource group %s", tgt.SubscriptionID, tgt.ResourceGroup),
		}, nil
	}

	if p.azure == nil || in.SubmissionID == "" {
		return nil, errors.New("AZURE_ACCESS_MISSING: a client VM needs an FL submission whose contract you signed with your Azure access")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	access, err := p.azure.AzureAccess(ctx, in.SubmissionID, in.Username)
	if errors.Is(err, govclient.ErrAzureAccessNotFound) {
		return nil, errors.New("AZURE_ACCESS_MISSING: no Azure access is stored for you on this session — add your Azure token when signing the contract")
	}
	if err != nil {
		return nil, fmt.Errorf("could not read your Azure access from the governance layer: %w", err)
	}
	tenant, exp, err := checkAccess(access, now, minTokenLifetime, true)
	if err != nil {
		return nil, err
	}

	// Where the VM goes: the one subscription and resource group the token
	// can see (AZURE_TARGET_NOT_FOUND / AZURE_TARGET_AMBIGUOUS otherwise).
	discover := p.target
	if discover == nil {
		discover = azuretarget.New()
	}
	target, err := discover.Discover(ctx, access.AccessToken)
	if err != nil {
		return nil, err
	}

	env, err := p.clientAuthEnv(workDir, basePath, access.AccessToken, tenant, target.SubscriptionID)
	if err != nil {
		return nil, err
	}
	env["TF_VAR_subscription_id"] = target.SubscriptionID
	env["TF_VAR_existing_resource_group"] = target.ResourceGroup
	env["TF_VAR_location"] = target.Location
	// The provider's Azure policy only allows one VM name.
	env["TF_VAR_vm_name_override"] = p.vmName()
	env["TF_VAR_created_by"] = createdByTag
	if access.VMSize != "" {
		env["TF_VAR_vm_size"] = access.VMSize
	}
	return &azureRun{
		env: env,
		accessMessage: fmt.Sprintf("Using %s's stored Azure token (valid until %s UTC)",
			in.Username, exp.UTC().Format("15:04")),
		accountMessage: fmt.Sprintf("Subscription %s, resource group %s (%s)", target.SubscriptionID, target.ResourceGroup, target.Location),
	}, nil
}

// serverAuthEnv is the azurerm auth env for the platform's own Entra app
// (client secret) in subscriptionID — server VM creation and teardown.
func (p *Provisioner) serverAuthEnv(subscriptionID string) map[string]string {
	cfg := p.cfg
	return map[string]string{
		"ARM_CLIENT_ID":       cfg.AzureServerClientID,
		"ARM_CLIENT_SECRET":   cfg.AzureServerClientSecret,
		"ARM_TENANT_ID":       cfg.AzureServerTenantID,
		"ARM_SUBSCRIPTION_ID": subscriptionID,
		"ARM_USE_CLI":         "false", // never fall back to a real az session
	}
}

// clientAuthEnv is the azurerm auth env for a provider's ARM token: the
// token goes to <workDir>/arm-token (0600) and the az shim is installed as
// <workDir>/shim-bin/az, first on PATH, so azurerm's Azure CLI auth gets it —
// client VM creation and teardown. The caller removes workDir.
func (p *Provisioner) clientAuthEnv(workDir, basePath, token, tenant, subscriptionID string) (map[string]string, error) {
	tokenFile := filepath.Join(workDir, "arm-token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		return nil, fmt.Errorf("write Azure token file: %w", err)
	}
	shimDir := filepath.Join(workDir, "shim-bin")
	if err := installShim(p.cfg.AzShimPath, shimDir); err != nil {
		return nil, err
	}
	return map[string]string{
		"PATH":                shimDir + string(os.PathListSeparator) + basePath,
		"P3DX_ARM_TOKEN_FILE": tokenFile,
		"ARM_TENANT_ID":       tenant,
		"ARM_SUBSCRIPTION_ID": subscriptionID,
		"ARM_USE_CLI":         "true",
	}, nil
}

// checkAccess returns a provider's stored access's tenant and expiry, or an
// AZURE_ACCESS_MISSING / AZURE_TOKEN_EXPIRED error when it has no tenant or
// expires within minLife. needExpiry: an unreadable expiry is an error too.
func checkAccess(access *govclient.AzureAccess, now time.Time, minLife time.Duration, needExpiry bool) (string, time.Time, error) {
	tenant := access.TenantID
	if tenant == "" {
		tenant = jwtTenant(access.AccessToken)
	}
	if tenant == "" {
		return "", time.Time{}, errors.New("AZURE_ACCESS_MISSING: your stored Azure access has no tenant — paste a fresh token to continue")
	}
	exp, ok := jwtExpiry(access.AccessToken)
	if !ok {
		exp = access.ExpiresAt
	}
	if exp.IsZero() {
		if !needExpiry {
			return tenant, exp, nil
		}
		return "", time.Time{}, errors.New("AZURE_TOKEN_EXPIRED: your stored Azure token has no readable expiry — paste a fresh token to continue")
	}
	if exp.Before(now.Add(minLife)) {
		verb := "expires"
		if !exp.After(now) {
			verb = "expired"
		}
		return "", time.Time{}, fmt.Errorf("AZURE_TOKEN_EXPIRED: your stored Azure token %s at %s UTC — paste a fresh token to continue",
			verb, exp.UTC().Format("15:04"))
	}
	return tenant, exp, nil
}

// TokenExpiry reads an ARM token's exp claim (no signature check).
func TokenExpiry(token string) (time.Time, bool) { return jwtExpiry(token) }

// serverAzureTarget is where server VMs go. AZURE_SERVER_SUBSCRIPTION_ID
// and AZURE_SERVER_RESOURCE_GROUP win when both are set; otherwise the blanks
// are filled from what the platform app's own token can see (exactly one
// subscription / resource group), looked up once and cached.
func (p *Provisioner) serverAzureTarget() (*azuretarget.Target, error) {
	cfg := p.cfg
	if cfg.AzureServerSubscriptionID != "" && cfg.AzureServerResourceGroup != "" {
		return &azuretarget.Target{SubscriptionID: cfg.AzureServerSubscriptionID, ResourceGroup: cfg.AzureServerResourceGroup}, nil
	}
	p.serverTargetMu.Lock()
	defer p.serverTargetMu.Unlock()
	if p.serverTgt != nil {
		return p.serverTgt, nil
	}
	find := p.serverTarget
	if find == nil {
		find = findServerTarget
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	tgt, err := find(ctx, cfg.AzureServerTenantID, cfg.AzureServerClientID, cfg.AzureServerClientSecret, cfg.AzureServerSubscriptionID)
	if err != nil {
		return nil, err
	}
	if cfg.AzureServerResourceGroup != "" && cfg.AzureServerResourceGroup != tgt.ResourceGroup {
		// An explicit resource group wins over the discovered one (same subscription).
		tgt = &azuretarget.Target{SubscriptionID: tgt.SubscriptionID, ResourceGroup: cfg.AzureServerResourceGroup}
	}
	p.serverTgt = tgt
	return tgt, nil
}

// findServerTarget signs in as the platform app and finds the one
// subscription (unless subID is given) and the one resource group it can see.
func findServerTarget(ctx context.Context, tenantID, clientID, clientSecret, subID string) (*azuretarget.Target, error) {
	c := azuretarget.New()
	token, err := c.ClientCredentialsToken(ctx, tenantID, clientID, clientSecret)
	if err != nil {
		return nil, fmt.Errorf("AZURE_SERVER_NOT_CONFIGURED: %w", err)
	}
	var tgt *azuretarget.Target
	if subID != "" {
		tgt, err = c.InSubscription(ctx, token, subID)
	} else {
		tgt, err = c.Discover(ctx, token)
	}
	if err != nil {
		// The messages are written for providers; make them about our app.
		msg := strings.ReplaceAll(err.Error(), "your Azure token", "the platform's Azure app")
		msg = strings.ReplaceAll(msg, "limit its role assignment to the one resource group for the FL VM", "set AZURE_SERVER_SUBSCRIPTION_ID / AZURE_SERVER_RESOURCE_GROUP")
		msg = strings.ReplaceAll(msg, "check the role assignment on your resource group", "give the app a role on the resource group for server VMs")
		return nil, errors.New("AZURE_SERVER_NOT_CONFIGURED: " + msg)
	}
	return tgt, nil
}

// vmName is the Azure VM name (AZURE_VM_NAME, default FL-VM).
func (p *Provisioner) vmName() string {
	if n := p.cfg.AzureVMName; n != "" {
		return n
	}
	return "FL-VM"
}

// installShim copies the az shim binary to <dir>/az (0700).
func installShim(src, dir string) error {
	bin, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("AZ_SHIM_MISSING: the az shim is not at %s (build it with `make build` or `go build -o bin/az-shim ./cmd/az-shim`, or set AZ_SHIM_PATH): %w", src, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "az"), bin, 0o700)
}

type jwtClaims struct {
	Exp json.Number `json:"exp"`
	TID string      `json:"tid"`
}

// readJWTClaims decodes a JWT's payload (no signature check).
func readJWTClaims(token string) (jwtClaims, bool) {
	var claims jwtClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return claims, false
	}
	return claims, json.Unmarshal(payload, &claims) == nil
}

// jwtTenant reads a JWT's tid claim, "" if unreadable.
func jwtTenant(token string) string {
	c, _ := readJWTClaims(token)
	return c.TID
}

// jwtExpiry reads a JWT's exp claim.
func jwtExpiry(token string) (time.Time, bool) {
	claims, ok := readJWTClaims(token)
	if !ok {
		return time.Time{}, false
	}
	exp, err := claims.Exp.Float64()
	if err != nil || exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(exp), 0), true
}

// isConflictingAzureAuthVar reports env vars that would make azurerm (or
// go-azure-sdk) pick another auth method than the one this run set up:
// inherited service principal, certificate, managed identity or OIDC
// settings, and the Azure SDK's AZURE_CLIENT_* equivalents.
func isConflictingAzureAuthVar(key string) bool {
	switch key {
	case "ARM_CLIENT_ID", "ARM_CLIENT_SECRET", "ARM_USE_MSI", "ARM_USE_OIDC", "ARM_USE_CLI",
		"ARM_USE_AKS_WORKLOAD_IDENTITY", "ARM_MSI_ENDPOINT", "ARM_AUXILIARY_TENANT_IDS",
		"ARM_TENANT_ID", "ARM_SUBSCRIPTION_ID":
		return true
	}
	for _, prefix := range []string{"ARM_CLIENT_CERTIFICATE", "ARM_CLIENT_SECRET_FILE", "ARM_CLIENT_ID_FILE",
		"ARM_OIDC_", "AZURE_CLIENT_", "AZURE_FEDERATED_TOKEN"} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// stripEnv drops every KEY=VALUE entry whose key matches drop.
func stripEnv(env []string, drop func(key string) bool) []string {
	out := env[:0:0]
	for _, kv := range env {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if !drop(key) {
			out = append(out, kv)
		}
	}
	return out
}
