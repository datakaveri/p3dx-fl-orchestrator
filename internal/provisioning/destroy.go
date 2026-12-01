package provisioning

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
)

// RunInfoFile is written next to a run's terraform state (see RunInfo).
const RunInfoFile = "run.json"

// RunInfo records who a run's VM is for and the non-secret TF_VAR values
// it was applied with, so teardown can `terraform destroy` its state with
// the very same values. Secrets (tokens, client secrets) are never in it.
type RunInfo struct {
	SubmissionID string            `json:"submission_id"`
	Role         string            `json:"role"`
	Username     string            `json:"username"`
	StateKey     string            `json:"state_key,omitempty"`
	TFVars       map[string]string `json:"tf_vars,omitempty"` // TF_VAR_<name> -> value
	CreatedAt    string            `json:"created_at,omitempty"`
}

// ErrTokenNeeded: tearing down a client VM needs a (fresh) ARM token from
// its provider — none is stored, it expires within minDestroyTokenLifetime,
// or Azure rejected it.
var ErrTokenNeeded = errors.New("AZURE_TOKEN_NEEDED")

// minDestroyTokenLifetime: a provider token must stay valid this long for a
// teardown to be tried with it.
const minDestroyTokenLifetime = 5 * time.Minute

// tfVarsNeverPersisted are TF_VARs never written to run.json: secrets, and
// per-run file paths that are gone after the run.
var tfVarsNeverPersisted = map[string]bool{
	"TF_VAR_ghcr_token": true, "TF_VAR_gov_layer_token": true,
	"TF_VAR_ssh_public_key_path": true, "TF_VAR_ssh_private_key_path": true,
	"TF_VAR_destroying": true,
}

// persistableTFVars keeps the TF_VAR_* entries of env that may be stored.
func persistableTFVars(env map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		if !strings.HasPrefix(k, "TF_VAR_") || tfVarsNeverPersisted[k] {
			continue
		}
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "password") {
			continue
		}
		out[k] = v
	}
	return out
}

func writeRunInfo(stateDir string, info RunInfo) error {
	if info.CreatedAt == "" {
		info.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	b, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(stateDir, "."+RunInfoFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(stateDir, RunInfoFile))
}

// ReadRunInfo reads <stateDir>/run.json; os.ErrNotExist when the run
// predates it.
func ReadRunInfo(stateDir string) (*RunInfo, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, RunInfoFile))
	if err != nil {
		return nil, err
	}
	var info RunInfo
	if err := json.Unmarshal(b, &info); err != nil {
		return nil, fmt.Errorf("%s: %w", RunInfoFile, err)
	}
	return &info, nil
}

// StateRoot is where runs' terraform state lives:
// <TerraformDir>/terraform.tfstate.d (real runs; dry runs under dry-run/).
func (p *Provisioner) StateRoot() string { return filepath.Join(p.tfDir, "terraform.tfstate.d") }

// stateTarget is what a run's terraform state says about where it lives.
type stateTarget struct {
	SubscriptionID string
	ResourceGroup  string // the existing resource group (data source); "" = terraform created one
	Location       string
	VMName         string
	VMGroup        string // the VM's resource group, existing or created
	VMSize         string
	AdminUsername  string
	CreatedBy      string
}

type tfState struct {
	Resources []struct {
		Mode      string `json:"mode"`
		Type      string `json:"type"`
		Instances []struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"instances"`
	} `json:"resources"`
}

var subscriptionInID = regexp.MustCompile(`(?i)^/subscriptions/([^/]+)/`)

// readStateTarget reconstructs a run's location from its terraform state
// (for runs without run.json): the VM's name, size, admin user, resource
// group, location and subscription (from its id), and whether the resource
// group was an existing one (data.azurerm_resource_group.existing).
func readStateTarget(statePath string) (*stateTarget, error) {
	b, err := os.ReadFile(statePath)
	if err != nil {
		return nil, err
	}
	var st tfState
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("terraform state %s: %w", statePath, err)
	}
	t := &stateTarget{}
	str := func(a map[string]any, k string) string { v, _ := a[k].(string); return v }
	for _, r := range st.Resources {
		if len(r.Instances) == 0 {
			continue
		}
		a := r.Instances[0].Attributes
		switch {
		case r.Mode == "data" && r.Type == "azurerm_resource_group":
			t.ResourceGroup = str(a, "name")
			if t.Location == "" {
				t.Location = str(a, "location")
			}
		case r.Mode == "managed" && r.Type == "azurerm_linux_virtual_machine":
			t.VMName = str(a, "name")
			t.VMGroup = str(a, "resource_group_name")
			t.VMSize = str(a, "size")
			t.AdminUsername = str(a, "admin_username")
			if l := str(a, "location"); l != "" {
				t.Location = l
			}
			if m := subscriptionInID.FindStringSubmatch(str(a, "id")); m != nil {
				t.SubscriptionID = m[1]
			}
			if tags, ok := a["tags"].(map[string]any); ok {
				t.CreatedBy, _ = tags["created_by"].(string)
			}
		}
	}
	// Any azurerm resource's id names the subscription if the VM is missing
	// (e.g. an apply that failed before creating it).
	if t.SubscriptionID == "" {
		for _, r := range st.Resources {
			for _, in := range r.Instances {
				if m := subscriptionInID.FindStringSubmatch(str(in.Attributes, "id")); m != nil {
					t.SubscriptionID = m[1]
					break
				}
			}
			if t.SubscriptionID != "" {
				break
			}
		}
	}
	return t, nil
}

// DescribeState names the VM a run's terraform state holds and its
// resource group ("" when unreadable), for progress messages.
func DescribeState(statePath string) (vmName, resourceGroup string) {
	t, err := readStateTarget(statePath)
	if err != nil {
		return "", ""
	}
	return t.VMName, t.VMGroup
}

// destroyVars are the TF_VAR values for destroying one run's state: the
// run's run.json when present, else reconstructed from the state itself.
func (p *Provisioner) destroyVars(in DestroyInput, stateDir string) (map[string]string, error) {
	if info, err := ReadRunInfo(stateDir); err == nil && len(info.TFVars) > 0 {
		vars := map[string]string{}
		for k, v := range info.TFVars {
			vars[k] = v
		}
		return vars, nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	t, err := readStateTarget(in.StatePath)
	if err != nil {
		return nil, err
	}
	stateKey := filepath.Base(stateDir)
	instKey := strings.TrimPrefix(strings.TrimPrefix(stateKey, in.Role), "-")
	vars := p.commonTFVars()
	vars["TF_VAR_role"] = in.Role
	vars["TF_VAR_participant_name"] = filepath.Base(filepath.Dir(stateDir))
	vars["TF_VAR_instance_key"] = instKey
	set := func(k, v string) {
		if v != "" {
			vars[k] = v
		}
	}
	set("TF_VAR_subscription_id", t.SubscriptionID)
	set("TF_VAR_existing_resource_group", t.ResourceGroup)
	set("TF_VAR_location", t.Location)
	set("TF_VAR_vm_size", t.VMSize)
	set("TF_VAR_admin_username", t.AdminUsername)
	set("TF_VAR_created_by", t.CreatedBy)
	if t.VMName != "" && t.VMName != vars["TF_VAR_participant_name"] {
		vars["TF_VAR_vm_name_override"] = t.VMName
	}
	return vars, nil
}

// DestroyInput names one run's terraform state to tear down.
type DestroyInput struct {
	SubmissionID string
	Role         string // "user" | "data-provider"
	Username     string // the provider (data-provider role)
	StatePath    string // <StateRoot>/<VMName>/<stateKey>/terraform.tfstate
	// Token, if set, is the provider's ARM token to use instead of the one
	// stored in gov_layer (fl-teardown -token).
	Token string
	// PlanOnly runs `terraform plan -destroy` and deletes nothing.
	PlanOnly bool
	// OnLine, if set, gets terraform's output lines (never a token).
	OnLine func(line string)
}

// DestroyResult is what a teardown did.
type DestroyResult struct {
	// Summary: terraform's "will be destroyed" / "Destruction complete" /
	// "Plan:" / "Destroy complete!" lines.
	Summary []string
}

var (
	summaryLineRe = regexp.MustCompile(`will be destroyed|Destruction complete|^Plan:|Destroy complete!|No changes|has been deleted|^Error:`)
	// azurerm's messages when ARM refuses a bearer token.
	authFailureRe = regexp.MustCompile(`(?i)StatusCode=401|status code 401|InvalidAuthenticationToken|ExpiredAuthenticationToken|AuthenticationFailed|token is expired|Unauthorized`)
)

// Destroy tears one run's VM and its resources down with `terraform
// destroy` against the run's existing state, authenticated exactly like
// its creation: the platform app for the server VM, the provider's stored
// (or given) ARM token through the az shim for a client VM. The same
// TF_VAR values as the apply come from run.json (or the state); the SSH
// key variables point at a throwaway keypair (the run's own key is gone,
// and the VM is going away). On success the run's state dir is removed.
// A client VM without a usable token returns an error wrapping
// ErrTokenNeeded.
func (p *Provisioner) Destroy(ctx context.Context, in DestroyInput) (*DestroyResult, error) {
	stateDir := filepath.Dir(in.StatePath)
	root := p.StateRoot()
	rel, err := filepath.Rel(root, in.StatePath)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("state %s is not under %s", in.StatePath, root)
	}
	if strings.HasPrefix(rel, "dry-run"+string(filepath.Separator)) {
		return nil, errors.New("dry-run state is never torn down")
	}
	if _, err := os.Stat(in.StatePath); err != nil {
		return nil, fmt.Errorf("terraform state: %w", err)
	}

	vars, err := p.destroyVars(in, stateDir)
	if err != nil {
		return nil, err
	}
	subID := vars["TF_VAR_subscription_id"]

	workDir, err := os.MkdirTemp("", "p3dx-vm-destroy-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(workDir)

	basePath := baseEnvOverrides()["PATH"]
	var authEnv map[string]string
	if in.Role == "data-provider" {
		token := in.Token
		access := &govclient.AzureAccess{AccessToken: token}
		if token == "" {
			if p.azure == nil {
				return nil, fmt.Errorf("%w: no gov_layer to read %s's Azure token from", ErrTokenNeeded, in.Username)
			}
			got, err := p.azure.AzureAccess(ctx, in.SubmissionID, in.Username)
			if errors.Is(err, govclient.ErrAzureAccessNotFound) {
				return nil, fmt.Errorf("%w: no Azure token is stored for %s", ErrTokenNeeded, in.Username)
			}
			if err != nil {
				return nil, fmt.Errorf("could not read %s's Azure access from the governance layer: %w", in.Username, err)
			}
			access = got
		}
		tenant, _, err := checkAccess(access, time.Now(), minDestroyTokenLifetime, in.Token == "")
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTokenNeeded, err)
		}
		if subID == "" {
			return nil, fmt.Errorf("no subscription recorded for %s's VM", in.Username)
		}
		authEnv, err = p.clientAuthEnv(workDir, basePath, access.AccessToken, tenant, subID)
		if err != nil {
			return nil, err
		}
	} else {
		if !p.cfg.AzureServerConfigured() {
			return nil, errors.New("AZURE_SERVER_NOT_CONFIGURED: the platform's Azure app is not configured (AZURE_SERVER_CLIENT_ID, AZURE_SERVER_CLIENT_SECRET, AZURE_SERVER_TENANT_ID)")
		}
		if subID == "" {
			subID = p.cfg.AzureServerSubscriptionID
			vars["TF_VAR_subscription_id"] = subID
		}
		if subID == "" {
			return nil, errors.New("no subscription recorded for the server VM (set AZURE_SERVER_SUBSCRIPTION_ID)")
		}
		authEnv = p.serverAuthEnv(subID)
	}

	keyPath := filepath.Join(workDir, "id_ed25519")
	plainEnv := mergeEnv(mergeMaps(baseEnvOverrides(), map[string]string{"TF_IN_AUTOMATION": "1"}))
	if _, _, err := runCommand("ssh-keygen", []string{"-t", "ed25519", "-N", "", "-f", keyPath, "-C", "p3dx-teardown"}, "", plainEnv, nil); err != nil {
		return nil, err
	}
	vars["TF_VAR_ssh_public_key_path"] = keyPath + ".pub"
	vars["TF_VAR_ssh_private_key_path"] = keyPath
	vars["TF_VAR_destroying"] = "true"
	vars["TF_PLUGIN_CACHE_DIR"] = p.pluginCacheDir
	vars["TF_IN_AUTOMATION"] = "1"
	tfEnv := stripEnv(mergeEnv(mergeMaps(mergeMaps(baseEnvOverrides(), vars), authEnv)), func(key string) bool {
		_, ours := authEnv[key]
		return !ours && isConflictingAzureAuthVar(key)
	})

	runTfDir, err := p.copyTerraformSource(workDir, false)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(p.pluginCacheDir, 0o755); err != nil {
		return nil, err
	}

	res := &DestroyResult{}
	var all []string
	onLine := func(line string) {
		all = append(all, line)
		if summaryLineRe.MatchString(line) {
			res.Summary = append(res.Summary, line)
		}
		if in.OnLine != nil {
			in.OnLine(line)
		}
	}
	p.initMu.Lock()
	_, _, err = runCommand("terraform", []string{"init", "-input=false", "-no-color", "-backend-config=path=" + in.StatePath}, runTfDir, tfEnv, nil)
	p.initMu.Unlock()
	if err != nil {
		return res, err
	}
	args := []string{"destroy", "-auto-approve", "-input=false", "-no-color"}
	if in.PlanOnly {
		args = []string{"plan", "-destroy", "-input=false", "-no-color"}
	}
	if _, _, err = runCommand("terraform", args, runTfDir, tfEnv, onLine); err != nil {
		if in.Role == "data-provider" && authFailureRe.MatchString(strings.Join(all, "\n")+"\n"+err.Error()) {
			return res, fmt.Errorf("%w: Azure rejected %s's token", ErrTokenNeeded, in.Username)
		}
		return res, err
	}
	if in.PlanOnly {
		return res, nil
	}
	if err := os.RemoveAll(stateDir); err != nil {
		return res, fmt.Errorf("VM destroyed, but its state dir could not be removed: %w", err)
	}
	_ = os.Remove(filepath.Dir(stateDir)) // the submission's dir, once empty
	return res, nil
}
