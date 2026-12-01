package provisioning

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/azuretarget"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// fakeAzure is a stub AzureAccessSource.
type fakeAzure struct {
	access  *govclient.AzureAccess
	err     error
	gotSub  string
	gotUser string
}

func (f *fakeAzure) AzureAccess(_ context.Context, sub, user string) (*govclient.AzureAccess, error) {
	f.gotSub, f.gotUser = sub, user
	return f.access, f.err
}

// fakeTarget is a stub TargetDiscoverer.
type fakeTarget struct {
	err      error
	gotToken string
}

func (f *fakeTarget) Discover(_ context.Context, token string) (*azuretarget.Target, error) {
	f.gotToken = token
	if f.err != nil {
		return nil, f.err
	}
	return &azuretarget.Target{SubscriptionID: "prov-sub", ResourceGroup: "rg-prov", Location: "southindia"}, nil
}

// fakeJWT is an unsigned JWT with the given exp.
func fakeJWT(exp time.Time) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." +
		enc([]byte(`{"tid":"t-guid","exp":`+strconv.FormatInt(exp.Unix(), 10)+`}`)) + ".sig"
}

type rmFixture struct {
	p      *Provisioner
	target *fakeTarget
	store  *vmsession.Store
	log    string
	tfDir  string
	tmp    string
	runDir string
}

// newRMFixture builds a fake HOME with fake az/terraform/ssh-keygen in
// ~/.local/bin (found first via baseEnvOverrides) plus a stub terraform tree.
func newRMFixture(t *testing.T, dry map[string]string) *rmFixture {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	// exec.Command resolves the binary via the *process* PATH (cmd.Env only
	// affects the child), so the fake dir must be on the test process's PATH.
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, k := range []string{"TF_VAR_existing_vm_ip", "TF_VAR_admin_username", "TF_VAR_created_by",
		"GATEWAY_KEYCLOAK_JWKS_URL", "GATEWAY_IMAGE", "NO_PUBLIC_IP",
		"ARM_CLIENT_ID", "ARM_CLIENT_SECRET", "ARM_TENANT_ID", "ARM_SUBSCRIPTION_ID", "ARM_USE_CLI", "ARM_USE_MSI",
		"AZURE_CLIENT_SECRET", "P3DX_ARM_TOKEN_FILE", "TF_VAR_existing_resource_group", "TF_VAR_vm_name_override",
		"TF_VAR_vm_size", "TF_VAR_subscription_id", "TF_VAR_location", "FAKE_TF_FAIL", "TF_VAR_destroying", "TF_VAR_role"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	logf := filepath.Join(tmp, "calls.log")

	prelude := `#!/bin/bash
LOG='` + logf + `'
{ echo "CMD $(basename "$0") $*"
  for v in ARM_CLIENT_ID ARM_CLIENT_SECRET ARM_TENANT_ID ARM_SUBSCRIPTION_ID ARM_USE_CLI ARM_USE_MSI \
           AZURE_CLIENT_SECRET P3DX_ARM_TOKEN_FILE TF_VAR_subscription_id TF_VAR_existing_resource_group \
           TF_VAR_vm_name_override TF_VAR_vm_size TF_VAR_location; do
    echo "ENV $v=$(printenv $v || echo '<unset>')"
  done
  echo "ENV TF_VAR_created_by=${TF_VAR_created_by-<unset>}"
  echo "ENV TF_VAR_existing_vm_ip=${TF_VAR_existing_vm_ip-<unset>}"
  echo "ENV TF_VAR_admin_username=${TF_VAR_admin_username-<unset>}"
  echo "ENV TF_VAR_participant_name=${TF_VAR_participant_name-<unset>}"
  echo "ENV TF_VAR_instance_key=${TF_VAR_instance_key-<unset>}"
} >> "$LOG"
`
	script := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(prelude+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A real az on the test PATH must never be reached.
	script("az", "echo REALAZ; exit 1\n")
	// Stand-in for bin/az-shim: terraform below calls `az` and logs which one answered.
	shim := filepath.Join(tmp, "az-shim")
	if err := os.WriteFile(shim, []byte("#!/bin/bash\necho \"SHIM $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script("ssh-keygen", `
while [ $# -gt 0 ]; do [ "$1" = -f ] && f="$2"; shift; done
echo priv > "$f"; echo pub > "$f.pub"
`)
	script("terraform", `
echo "TFCWD main.tf=$(head -1 main.tf)" >> "$LOG"
if [ "$1" = init ] && [ -n "$P3DX_ARM_TOKEN_FILE" ]; then
  { echo "AZ $(az account show -o=json 2>&1)"
    echo "TOKENMODE $(stat -c %a "$P3DX_ARM_TOKEN_FILE")"
    echo "PATHHEAD $(basename "${PATH%%:*}")"; } >> "$LOG"
fi
if [ "$1" = destroy ] || [ "$1" = plan ]; then
  { echo "ENV TF_VAR_destroying=${TF_VAR_destroying-<unset>}"
    echo "ENV TF_VAR_role=${TF_VAR_role-<unset>}"
    echo "ENV TF_VAR_admin_username=${TF_VAR_admin_username-<unset>}"
    echo "SSHKEY $( [ -f "$TF_VAR_ssh_public_key_path" ] && echo present || echo missing)"
    [ -n "$P3DX_ARM_TOKEN_FILE" ] && echo "PATHHEAD $(basename "${PATH%%:*}") TOKEN $(cat "$P3DX_ARM_TOKEN_FILE" | head -c 6)"; } >> "$LOG"
  if [ -n "$FAKE_TF_FAIL" ]; then echo "$FAKE_TF_FAIL"; exit 1; fi
  echo "azurerm_linux_virtual_machine.this: Destruction complete after 1m2s"
  echo "Destroy complete! Resources: 8 destroyed."
fi
if [ "$1" = output ]; then
  ip=192.0.2.99; [ -n "$NO_PUBLIC_IP" ] && ip=
  echo '{"ssh_command":{"value":"ssh x@192.0.2.99"},"vm_name":{"value":"vm-out"},"public_ip_address":{"value":"'$ip'"}}'
fi
exit 0
`)

	repoRoot := filepath.Join(tmp, "repo")
	svcRoot := filepath.Join(repoRoot, "svc")
	tfDir := filepath.Join(svcRoot, "terraform", "participant-vm")
	write := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"main.tf", "variables.tf", "outputs.tf", "versions.tf"} {
		write(filepath.Join(tfDir, f), "REAL "+f+"\n")
	}
	for _, f := range []string{"main.tf", "outputs.tf", "versions.tf"} {
		write(filepath.Join(tfDir, "dry-run", f), "DRYRUN "+f+"\n")
	}
	write(filepath.Join(repoRoot, "Flotilla_Deployment", "generate_dataset.py"), "py")

	store := vmsession.NewStore()
	cfg := &config.Config{ServiceRoot: svcRoot, TerraformDir: tfDir, SSHUser: "azureuser", SSHPort: "22", DryRunVMs: dry,
		AzShimPath:          shim,
		AzureServerClientID: "srv-app", AzureServerClientSecret: "srv-secret",
		AzureServerTenantID: "srv-tenant", AzureServerSubscriptionID: "srv-sub"}
	target := &fakeTarget{}
	p := &Provisioner{
		cfg: cfg, store: store, tfDir: tfDir, repoRoot: repoRoot, target: target,
		// The platform app's resource group, as its token would reveal it.
		serverTarget: func(_ context.Context, _, _, _, sub string) (*azuretarget.Target, error) {
			return &azuretarget.Target{SubscriptionID: sub, ResourceGroup: "rg-srv-disc", Location: "centralindia"}, nil
		},
		flow:               flauto.NewManager(store, nil, 12345),
		provisioningLogDir: filepath.Join(svcRoot, "logs"),
		pluginCacheDir:     filepath.Join(tfDir, ".terraform-plugin-cache"),
		privateKeys:        map[string]string{},
	}
	return &rmFixture{p: p, target: target, store: store, log: logf, tfDir: tfDir, tmp: tmp}
}

func (f *rmFixture) run(t *testing.T, role string) (string, []vmsession.Event) {
	t.Helper()
	return f.runAs(t, "alice", role)
}

func (f *rmFixture) runAs(t *testing.T, username, role string) (string, []vmsession.Event) {
	t.Helper()
	return f.runIn(t, RunAutoProvisionInput{Username: username, Role: role, VMName: "My VM", RunKey: "rk"})
}

func (f *rmFixture) runIn(t *testing.T, in RunAutoProvisionInput) (string, []vmsession.Event) {
	t.Helper()
	tok := f.store.CreateToken(in.Username, in.Role)
	in.Token = tok
	f.p.RunAutoProvision(in)
	snap, ok := f.store.Get(tok)
	if !ok {
		t.Fatal("no session")
	}
	b, _ := os.ReadFile(f.log)
	return string(b), snap.Events
}

func hasEvent(evs []vmsession.Event, step, status string) bool {
	for _, e := range evs {
		if e.Step == step && e.Status == status {
			return true
		}
	}
	return false
}

func TestRunAutoProvisionServerUsesPlatformApp(t *testing.T) {
	f := newRMFixture(t, nil)
	// Inherited credentials of another kind must not reach terraform.
	t.Setenv("ARM_USE_MSI", "true")
	t.Setenv("AZURE_CLIENT_SECRET", "inherited")
	log, evs := f.run(t, "user")

	for _, want := range []string{
		"CMD ssh-keygen -t ed25519",
		"CMD terraform init -input=false -no-color -backend-config=path=" + filepath.Join(f.tfDir, "terraform.tfstate.d", "my-vm", "user", "terraform.tfstate") + "\n",
		"CMD terraform apply -auto-approve -input=false -no-color",
		"CMD terraform output -json",
		"ENV ARM_CLIENT_ID=srv-app\n",
		"ENV ARM_CLIENT_SECRET=srv-secret\n",
		"ENV ARM_TENANT_ID=srv-tenant\n",
		"ENV ARM_SUBSCRIPTION_ID=srv-sub\n",
		"ENV ARM_USE_CLI=false\n",
		"ENV ARM_USE_MSI=<unset>",
		"ENV AZURE_CLIENT_SECRET=<unset>",
		"ENV P3DX_ARM_TOKEN_FILE=<unset>",
		"ENV TF_VAR_subscription_id=srv-sub\n",
		"ENV TF_VAR_existing_resource_group=rg-srv-disc\n",
		"ENV TF_VAR_vm_name_override=FL-VM\n",
		"ENV TF_VAR_created_by=p3dx-orchestrator",
		"ENV TF_VAR_existing_vm_ip=<unset>",
		"ENV TF_VAR_participant_name=my-vm",
		"ENV TF_VAR_instance_key=\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q\n%s", want, log)
		}
	}
	if strings.Contains(log, "CMD az ") || strings.Contains(log, "dry-run") {
		t.Errorf("az or dry-run in a real server run:\n%s", log)
	}
	if !strings.Contains(log, "TFCWD main.tf=REAL main.tf") {
		t.Errorf("terraform did not see the real main.tf:\n%s", log)
	}
	if !hasEvent(evs, "Azure access", "running") || !hasEvent(evs, "Azure access", "ok") || !hasEvent(evs, "Azure account", "ok") {
		t.Errorf("missing azure events: %+v", evs)
	}
	if !hasMessage(evs, "Azure access", "Using the platform's Azure app") {
		t.Errorf("azure access message: %+v", evs)
	}
	last := evs[len(evs)-1]
	if last.Step != "Creating VM" || last.Status != "done" || !strings.Contains(last.Message, "vm-out") {
		t.Errorf("last event = %+v", last)
	}
}

func TestRunAutoProvisionServerExistingRG(t *testing.T) {
	f := newRMFixture(t, nil)
	f.p.cfg.AzureServerResourceGroup = "rg-platform"
	log, _ := f.run(t, "user")
	if !strings.Contains(log, "ENV TF_VAR_existing_resource_group=rg-platform\n") {
		t.Errorf("existing RG not passed:\n%s", log)
	}
}

func TestRunAutoProvisionServerNotConfigured(t *testing.T) {
	f := newRMFixture(t, nil)
	f.p.cfg.AzureServerClientSecret = ""
	log, evs := f.run(t, "user")
	if strings.Contains(log, "CMD terraform") || strings.Contains(log, "CMD az") {
		t.Errorf("nothing may run without the platform app:\n%s", log)
	}
	if !hasErrorPrefix(evs, "AZURE_SERVER_NOT_CONFIGURED:") {
		t.Errorf("want AZURE_SERVER_NOT_CONFIGURED, got %+v", evs)
	}
}

// providerRun runs a data-provider VM for bob on submission sub-1, with no
// public IP so the post-apply gateway steps are skipped.
func (f *rmFixture) providerRun(t *testing.T, az *fakeAzure) (string, []vmsession.Event) {
	t.Helper()
	t.Setenv("NO_PUBLIC_IP", "1")
	f.p.azure = az
	return f.runIn(t, RunAutoProvisionInput{Username: "bob", Role: "data-provider", RunKey: "rk-bob", SubmissionID: "sub-1"})
}

func TestRunAutoProvisionProviderUsesStoredToken(t *testing.T) {
	f := newRMFixture(t, nil)
	// Inherited service-principal creds would make azurerm skip the shim.
	t.Setenv("ARM_CLIENT_ID", "inherited-app")
	t.Setenv("ARM_CLIENT_SECRET", "inherited-secret")
	t.Setenv("AZURE_CLIENT_SECRET", "inherited")
	exp := time.Now().Add(time.Hour)
	tok := fakeJWT(exp)
	az := &fakeAzure{access: &govclient.AzureAccess{TenantID: "t-guid", VMSize: "Standard_D2s_v5", AccessToken: tok}}
	log, evs := f.providerRun(t, az)

	if az.gotSub != "sub-1" || az.gotUser != "bob" {
		t.Errorf("gov asked for %q/%q", az.gotSub, az.gotUser)
	}
	if f.target.gotToken != tok {
		t.Errorf("target discovery did not get the stored token")
	}
	for _, want := range []string{
		"CMD terraform apply -auto-approve -input=false -no-color",
		"AZ SHIM account show -o=json", // the shim, not a real az, answered
		"TOKENMODE 600",
		"PATHHEAD shim-bin",
		"ENV ARM_CLIENT_ID=<unset>",
		"ENV ARM_CLIENT_SECRET=<unset>",
		"ENV AZURE_CLIENT_SECRET=<unset>",
		"ENV ARM_TENANT_ID=t-guid\n",
		"ENV ARM_SUBSCRIPTION_ID=prov-sub\n",
		"ENV ARM_USE_CLI=true\n",
		"ENV TF_VAR_subscription_id=prov-sub\n",
		"ENV TF_VAR_existing_resource_group=rg-prov\n",
		"ENV TF_VAR_location=southindia\n",
		"ENV TF_VAR_vm_name_override=FL-VM\n",
		"ENV TF_VAR_vm_size=Standard_D2s_v5\n",
		"ENV TF_VAR_created_by=p3dx-orchestrator",
		"ENV TF_VAR_instance_key=bob\n",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q\n%s", want, log)
		}
	}
	wantMsg := "Using bob's stored Azure token (valid until " + exp.UTC().Format("15:04") + " UTC)"
	if !hasMessage(evs, "Azure access", wantMsg) {
		t.Errorf("want %q, got %+v", wantMsg, evs)
	}
	for _, e := range evs {
		if strings.Contains(e.Message, tok) {
			t.Errorf("token leaked into event %+v", e)
		}
	}
	if last := evs[len(evs)-1]; last.Step != "Creating VM" || last.Status != "done" {
		t.Errorf("last event = %+v", last)
	}
}

func TestRunAutoProvisionProviderErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		az     *fakeAzure
		target error
		prefix string
	}{
		{"not found", &fakeAzure{err: govclient.ErrAzureAccessNotFound}, nil, "AZURE_ACCESS_MISSING:"},
		{"expiring soon", &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(5 * time.Minute))}}, nil, "AZURE_TOKEN_EXPIRED: your stored Azure token expires at"},
		{"expired", &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(-time.Hour))}}, nil, "AZURE_TOKEN_EXPIRED: your stored Azure token expired at"},
		{"opaque token, expires_at fallback", &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: "opaque", ExpiresAt: time.Now().Add(time.Minute)}}, nil, "AZURE_TOKEN_EXPIRED:"},
		{"target ambiguous", &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(time.Hour))}},
			errors.New("AZURE_TARGET_AMBIGUOUS: your Azure token can see 2 resource groups (a, b)"), "AZURE_TARGET_AMBIGUOUS:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRMFixture(t, nil)
			f.target.err = tc.target
			log, evs := f.providerRun(t, tc.az)
			if strings.Contains(log, "CMD terraform") {
				t.Errorf("terraform ran:\n%s", log)
			}
			if !hasErrorPrefix(evs, tc.prefix) {
				t.Errorf("want an error starting %q, got %+v", tc.prefix, evs)
			}
		})
	}
}

func TestRunAutoProvisionProviderShimMissing(t *testing.T) {
	f := newRMFixture(t, nil)
	f.p.cfg.AzShimPath = filepath.Join(f.tmp, "nope")
	_, evs := f.providerRun(t, &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(time.Hour))}})
	if !hasErrorPrefix(evs, "AZ_SHIM_MISSING:") {
		t.Errorf("want AZ_SHIM_MISSING, got %+v", evs)
	}
}

func hasMessage(evs []vmsession.Event, step, msg string) bool {
	for _, e := range evs {
		if e.Step == step && e.Message == msg {
			return true
		}
	}
	return false
}

func hasErrorPrefix(evs []vmsession.Event, prefix string) bool {
	for _, e := range evs {
		if e.Status == "error" && strings.HasPrefix(e.Message, prefix) {
			return true
		}
	}
	return false
}

func TestRunAutoProvisionDryRunMode(t *testing.T) {
	f := newRMFixture(t, map[string]string{"user": "192.0.2.10"})
	log, evs := f.run(t, "user")

	if strings.Contains(log, "CMD az ") {
		t.Errorf("az must not run in dry-run:\n%s", log)
	}
	for _, want := range []string{
		"TFCWD main.tf=DRYRUN main.tf",
		"ENV TF_VAR_existing_vm_ip=192.0.2.10",
		"ENV TF_VAR_admin_username=azureuser",
		"ENV TF_VAR_created_by=dry-run",
		"-backend-config=path=" + filepath.Join(f.tfDir, "terraform.tfstate.d", "dry-run", "my-vm", "user", "terraform.tfstate"),
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q\n%s", want, log)
		}
	}
	if strings.Contains(log, "TFCWD main.tf=REAL") {
		t.Errorf("real main.tf seen in dry-run:\n%s", log)
	}
	last := evs[len(evs)-1]
	if last.Step != "Creating VM" || last.Status != "done" {
		t.Errorf("last event = %+v", last)
	}
}

func TestRunAutoProvisionDryRunVMNameWins(t *testing.T) {
	// "My VM" slugifies to my-vm, the fixture's participant name.
	f := newRMFixture(t, map[string]string{"user": "192.0.2.10", "vm:My VM": "192.0.2.30", "vm:other": "192.0.2.40"})
	log, _ := f.run(t, "user")

	if !strings.Contains(log, "ENV TF_VAR_existing_vm_ip=192.0.2.30") {
		t.Errorf("want the vm:My VM host, got:\n%s", log)
	}
}

func TestRunAutoProvisionDryRunUserWins(t *testing.T) {
	// Every VM of a submission shares one name, so the caller picks the VM.
	f := newRMFixture(t, map[string]string{"data-provider": "192.0.2.10", "vm:My VM": "192.0.2.30", "user:bob": "192.0.2.50"})
	log, _ := f.runAs(t, "bob", "data-provider")

	for _, want := range []string{
		"ENV TF_VAR_existing_vm_ip=192.0.2.50",
		"ENV TF_VAR_instance_key=bob\n",
		"-backend-config=path=" + filepath.Join(f.tfDir, "terraform.tfstate.d", "dry-run", "my-vm", "data-provider-bob", "terraform.tfstate"),
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q\n%s", want, log)
		}
	}
}

func TestDryRunHostFor(t *testing.T) {
	vms := map[string]string{"data-provider": "192.0.2.20", "vm:Client 2": "192.0.2.30", "user:Alice": "192.0.2.40"}
	for _, tc := range []struct{ role, username, name, want string }{
		{"data-provider", "bob", "client-2", "192.0.2.30"},
		{"data-provider", "bob", "client-1", "192.0.2.20"},
		{"data-provider", "alice", "client-2", "192.0.2.40"}, // user: beats vm:
		{"user", "alice", "p3dx-fl-1a2b3c4d5e", "192.0.2.40"},
		{"user", "bob", "client-1", ""},
	} {
		if got := dryRunHostFor(vms, tc.role, tc.username, tc.name); got != tc.want {
			t.Errorf("dryRunHostFor(%q, %q, %q) = %q, want %q", tc.role, tc.username, tc.name, got, tc.want)
		}
	}
}

func TestVMName(t *testing.T) {
	for _, tc := range []struct{ sub, vmName, user, want string }{
		{"gov-1a2b3c4d-5e6f-7a8b-9c0d-112233445566", "ignored", "alice", "p3dx-fl-1a2b3c4d5e"},
		{"GOV-1A2B3C4D-5E6F", "", "alice", "p3dx-fl-gov1a2b3c4"}, // only a lowercase gov- prefix is the gov_layer one
		{"abc-de", "", "alice", "p3dx-fl-abcde"},
		{"", "My VM", "alice", "my-vm"},
		{"", "  ", "Alice.Smith", "alice-smith"},
		{"", "", "", "participant"},
		{"---", "My VM", "alice", "my-vm"}, // nothing usable in the submission id
	} {
		got := VMName(tc.sub, tc.vmName, tc.user)
		if got != tc.want {
			t.Errorf("VMName(%q, %q, %q) = %q, want %q", tc.sub, tc.vmName, tc.user, got, tc.want)
		}
		if !participantNameRe.MatchString(got) {
			t.Errorf("VMName(%q, ...) = %q fails terraform's participant_name validation", tc.sub, got)
		}
	}
}

// participantNameRe is variables.tf's participant_name validation.
var participantNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?$`)

func TestInstanceKey(t *testing.T) {
	for _, tc := range []struct{ role, user, want string }{
		{"user", "operator", ""},
		{"data-provider", "Bob", "bob"},
		{"data-provider", "provider.with.a-long-name", "provider-with-a"}, // cut at 16, trailing dash trimmed
		{"data-provider", "", "participant"},
	} {
		got := instanceKey(tc.role, tc.user)
		if got != tc.want {
			t.Errorf("instanceKey(%q, %q) = %q, want %q", tc.role, tc.user, got, tc.want)
		}
		if !regexp.MustCompile(`^[a-z0-9-]{0,16}$`).MatchString(got) {
			t.Errorf("instanceKey %q fails terraform's instance_key validation", got)
		}
	}
}

func TestRunAutoProvisionDryRunMissingRole(t *testing.T) {
	f := newRMFixture(t, map[string]string{"data-provider": "192.0.2.20"})
	log, evs := f.run(t, "user")

	if log != "" {
		t.Errorf("no external command should run, got:\n%s", log)
	}
	if len(evs) == 0 || evs[len(evs)-1].Status != "error" {
		t.Errorf("want trailing error event, got %+v", evs)
	}
	if !hasEvent(evs, "Provisioning failed", "error") && !hasAnyError(evs) {
		t.Errorf("no error event: %+v", evs)
	}
}

func hasAnyError(evs []vmsession.Event) bool {
	for _, e := range evs {
		if e.Status == "error" {
			return true
		}
	}
	return false
}

func TestRunAutoProvisionServerDiscoversTarget(t *testing.T) {
	f := newRMFixture(t, nil)
	f.p.cfg.AzureServerSubscriptionID = ""
	f.p.cfg.AzureServerResourceGroup = ""
	calls := 0
	f.p.serverTarget = func(_ context.Context, tenant, id, secret, sub string) (*azuretarget.Target, error) {
		calls++
		if tenant != "srv-tenant" || id == "" || secret == "" || sub != "" {
			t.Errorf("serverTarget got tenant=%q id=%q secretSet=%v sub=%q", tenant, id, secret != "", sub)
		}
		return &azuretarget.Target{SubscriptionID: "found-sub", ResourceGroup: "rg-found", Location: "centralindia"}, nil
	}
	log, _ := f.run(t, "user")
	for _, want := range []string{"ENV ARM_SUBSCRIPTION_ID=found-sub\n", "ENV TF_VAR_subscription_id=found-sub\n",
		"ENV TF_VAR_existing_resource_group=rg-found\n", "ENV TF_VAR_location=centralindia\n"} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %q in:\n%s", want, log)
		}
	}
	if _, err := f.p.serverAzureTarget(); err != nil || calls != 1 {
		t.Errorf("want cached lookup, calls=%d err=%v", calls, err)
	}
}
