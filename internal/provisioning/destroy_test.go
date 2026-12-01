package provisioning

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
)

func copyFixtureState(t *testing.T, dst string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "provider.tfstate"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadStateTarget(t *testing.T) {
	tgt, err := readStateTarget(filepath.Join("testdata", "provider.tfstate"))
	if err != nil {
		t.Fatal(err)
	}
	want := stateTarget{SubscriptionID: "00000000-1111-2222-3333-444444444444", ResourceGroup: "rg-vm-token-client",
		Location: "centralindia", VMName: "token-vm", VMGroup: "rg-vm-token-client", VMSize: "Standard_B2s_v2",
		AdminUsername: "azureuser", CreatedBy: "p3dx-orchestrator"}
	if *tgt != want {
		t.Fatalf("got %+v\nwant %+v", *tgt, want)
	}
	if vm, rg := DescribeState(filepath.Join("testdata", "provider.tfstate")); vm != "token-vm" || rg != "rg-vm-token-client" {
		t.Fatalf("DescribeState = %q %q", vm, rg)
	}
}

func TestRunAutoProvisionWritesRunInfo(t *testing.T) {
	f := newRMFixture(t, nil)
	f.p.cfg.GHCRPullToken = "ghcr-secret"
	tok := fakeJWT(time.Now().Add(time.Hour))
	f.providerRun(t, &fakeAzure{access: &govclient.AzureAccess{TenantID: "t-guid", AccessToken: tok}})
	dir := filepath.Join(f.tfDir, "terraform.tfstate.d", "p3dx-fl-sub1", "data-provider-bob")
	info, err := ReadRunInfo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.SubmissionID != "sub-1" || info.Role != "data-provider" || info.Username != "bob" || info.StateKey != "data-provider-bob" {
		t.Fatalf("info = %+v", info)
	}
	for k, want := range map[string]string{
		"TF_VAR_subscription_id": "prov-sub", "TF_VAR_existing_resource_group": "rg-prov",
		"TF_VAR_location": "southindia", "TF_VAR_vm_name_override": "FL-VM", "TF_VAR_instance_key": "bob",
		"TF_VAR_participant_name": "p3dx-fl-sub1", "TF_VAR_role": "data-provider",
	} {
		if info.TFVars[k] != want {
			t.Errorf("%s = %q, want %q", k, info.TFVars[k], want)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, RunInfoFile))
	for _, secret := range []string{tok, "ghcr-secret", "ssh_private_key_path", "ARM_"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("run.json holds %q:\n%s", secret, raw)
		}
	}
}

func TestDestroyProviderWithRunInfo(t *testing.T) {
	f := newRMFixture(t, nil)
	// Inherited service-principal creds would make azurerm skip the shim.
	t.Setenv("ARM_CLIENT_ID", "inherited-app")
	az := &fakeAzure{access: &govclient.AzureAccess{TenantID: "t-guid", AccessToken: fakeJWT(time.Now().Add(time.Hour))}}
	f.providerRun(t, az)
	statePath := filepath.Join(f.tfDir, "terraform.tfstate.d", "p3dx-fl-sub1", "data-provider-bob", "terraform.tfstate")
	copyFixtureState(t, statePath)
	_ = os.Truncate(f.log, 0)

	newTok := fakeJWT(time.Now().Add(30 * time.Minute))
	az.access = &govclient.AzureAccess{TenantID: "t-guid", AccessToken: newTok}
	res, err := f.p.Destroy(context.Background(), DestroyInput{SubmissionID: "sub-1", Role: "data-provider", Username: "bob", StatePath: statePath})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.log)
	log := string(b)
	for _, want := range []string{
		"CMD terraform init -input=false -no-color -backend-config=path=" + statePath,
		"CMD terraform destroy -auto-approve -input=false -no-color",
		"ENV TF_VAR_destroying=true",
		"ENV ARM_CLIENT_ID=<unset>",
		"ENV ARM_USE_CLI=true\n",
		"ENV ARM_TENANT_ID=t-guid\n",
		"ENV ARM_SUBSCRIPTION_ID=prov-sub\n",
		"ENV TF_VAR_existing_resource_group=rg-prov\n",
		"ENV TF_VAR_instance_key=bob\n",
		"SSHKEY present",
		"PATHHEAD shim-bin TOKEN " + newTok[:6],
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q\n%s", want, log)
		}
	}
	if len(res.Summary) != 2 || !strings.HasPrefix(res.Summary[1], "Destroy complete!") {
		t.Errorf("summary = %v", res.Summary)
	}
	if _, err := os.Stat(filepath.Dir(statePath)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state dir not removed: %v", err)
	}
}

// A run from before run.json: the TF_VARs come from the state itself.
func TestDestroyReconstructsFromState(t *testing.T) {
	f := newRMFixture(t, nil)
	statePath := filepath.Join(f.tfDir, "terraform.tfstate.d", "p3dx-fl-5f5caae957", "data-provider-prov-a", "terraform.tfstate")
	copyFixtureState(t, statePath)
	_, err := f.p.Destroy(context.Background(), DestroyInput{SubmissionID: "gov-5f5caae9-57", Role: "data-provider",
		Username: "prov-a", StatePath: statePath, Token: fakeJWT(time.Now().Add(time.Hour)), PlanOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.log)
	log := string(b)
	for _, want := range []string{
		"CMD terraform plan -destroy -input=false -no-color",
		"ENV TF_VAR_participant_name=p3dx-fl-5f5caae957\n",
		"ENV TF_VAR_instance_key=prov-a\n",
		"ENV TF_VAR_role=data-provider\n",
		"ENV TF_VAR_subscription_id=00000000-1111-2222-3333-444444444444\n",
		"ENV ARM_SUBSCRIPTION_ID=00000000-1111-2222-3333-444444444444\n",
		"ENV TF_VAR_existing_resource_group=rg-vm-token-client\n",
		"ENV TF_VAR_location=centralindia\n",
		"ENV TF_VAR_vm_name_override=token-vm\n",
		"ENV TF_VAR_vm_size=Standard_B2s_v2\n",
		"ENV TF_VAR_admin_username=azureuser\n",
		"ENV TF_VAR_destroying=true",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %q\n%s", want, log)
		}
	}
	if strings.Contains(log, "CMD terraform destroy") {
		t.Error("plan-only ran destroy")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Errorf("plan removed the state: %v", err)
	}
}

func TestDestroyServerUsesPlatformApp(t *testing.T) {
	f := newRMFixture(t, nil)
	statePath := filepath.Join(f.tfDir, "terraform.tfstate.d", "p3dx-fl-sub1", "user", "terraform.tfstate")
	copyFixtureState(t, statePath)
	if _, err := f.p.Destroy(context.Background(), DestroyInput{SubmissionID: "sub-1", Role: "user", StatePath: statePath}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.log)
	for _, want := range []string{"ENV ARM_CLIENT_ID=srv-app\n", "ENV ARM_CLIENT_SECRET=srv-secret\n", "ENV ARM_USE_CLI=false\n",
		"ENV TF_VAR_role=user\n", "ENV TF_VAR_instance_key=\n", "CMD terraform destroy"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("log missing %q\n%s", want, b)
		}
	}
}

func TestDestroyNeedsToken(t *testing.T) {
	statePath := func(f *rmFixture) string {
		p := filepath.Join(f.tfDir, "terraform.tfstate.d", "p3dx-fl-sub1", "data-provider-bob", "terraform.tfstate")
		copyFixtureState(t, p)
		return p
	}
	for name, az := range map[string]*fakeAzure{
		"none stored":  {err: govclient.ErrAzureAccessNotFound},
		"expired":      {access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(-time.Minute))}},
		"expires soon": {access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(3 * time.Minute))}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRMFixture(t, nil)
			f.p.azure = az
			sp := statePath(f)
			_, err := f.p.Destroy(context.Background(), DestroyInput{SubmissionID: "sub-1", Role: "data-provider", Username: "bob", StatePath: sp})
			if !errors.Is(err, ErrTokenNeeded) {
				t.Fatalf("err = %v", err)
			}
			b, _ := os.ReadFile(f.log)
			if strings.Contains(string(b), "CMD terraform") {
				t.Errorf("terraform ran without a usable token:\n%s", b)
			}
		})
	}
	t.Run("rejected by Azure", func(t *testing.T) {
		f := newRMFixture(t, nil)
		f.p.azure = &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(time.Hour))}}
		t.Setenv("FAKE_TF_FAIL", `Error: deleting Virtual Machine: unexpected status 401 (401 Unauthorized) with error: InvalidAuthenticationTokenExpired`)
		sp := statePath(f)
		_, err := f.p.Destroy(context.Background(), DestroyInput{SubmissionID: "sub-1", Role: "data-provider", Username: "bob", StatePath: sp})
		if !errors.Is(err, ErrTokenNeeded) {
			t.Fatalf("err = %v", err)
		}
		if _, err := os.Stat(sp); err != nil {
			t.Errorf("state removed after a failed destroy: %v", err)
		}
	})
	t.Run("other failure", func(t *testing.T) {
		f := newRMFixture(t, nil)
		f.p.azure = &fakeAzure{access: &govclient.AzureAccess{TenantID: "t", AccessToken: fakeJWT(time.Now().Add(time.Hour))}}
		t.Setenv("FAKE_TF_FAIL", "Error: deleting Network Interface: Conflict NicReservedForAnotherVm")
		_, err := f.p.Destroy(context.Background(), DestroyInput{SubmissionID: "sub-1", Role: "data-provider", Username: "bob", StatePath: statePath(f)})
		if err == nil || errors.Is(err, ErrTokenNeeded) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestDestroyRefusesDryRunAndForeignState(t *testing.T) {
	f := newRMFixture(t, nil)
	dry := filepath.Join(f.tfDir, "terraform.tfstate.d", "dry-run", "p3dx-fl-sub1", "user", "terraform.tfstate")
	copyFixtureState(t, dry)
	if _, err := f.p.Destroy(context.Background(), DestroyInput{Role: "user", StatePath: dry}); err == nil {
		t.Fatal("dry-run state destroyed")
	}
	foreign := filepath.Join(f.tmp, "elsewhere", "terraform.tfstate")
	copyFixtureState(t, foreign)
	if _, err := f.p.Destroy(context.Background(), DestroyInput{Role: "user", StatePath: foreign}); err == nil {
		t.Fatal("state outside the state root destroyed")
	}
}
