package provisioning

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// fakeInfra scripts the infra manager: events then either outputs or an error.
type fakeInfra struct {
	dryRun    bool
	healthErr error
	events    []infraclient.Event
	outputs   infraclient.Outputs
	jobErr    error
	req       infraclient.CreateRequest
}

func (f *fakeInfra) Health(context.Context) (*infraclient.Health, error) {
	return &infraclient.Health{OK: true, DryRun: f.dryRun}, f.healthErr
}

func (f *fakeInfra) CreateDeployment(_ context.Context, req infraclient.CreateRequest) (string, bool, error) {
	f.req = req
	return "job-1", false, nil
}

func (f *fakeInfra) Wait(_ context.Context, _ string, onEvent func(infraclient.Event)) (*infraclient.Job, error) {
	for _, e := range f.events {
		onEvent(e)
	}
	return &infraclient.Job{State: infraclient.JobSucceeded, Outputs: f.outputs}, f.jobErr
}

func newRun(t *testing.T, infra Infra) (*Provisioner, string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	store := vmsession.NewStore()
	p := New(&config.Config{SSHUser: "azureuser", SSHPort: "22"}, store, flauto.NewManager(store, nil, 12345), nil, nil, infra)
	return p, store.CreateToken("alice", "user")
}

func (p *Provisioner) events(token string) []string {
	snap, _ := p.store.Get(token)
	var out []string
	for _, e := range snap.Events {
		out = append(out, e.Step+"|"+e.Status+"|"+e.Message)
	}
	return out
}

func TestRunCreatesVMThroughInfraManager(t *testing.T) {
	infra := &fakeInfra{
		events:  []infraclient.Event{{Seq: 1, Step: "Terraform init", Status: "running"}, {Seq: 2, Step: "VM setup", Status: "running", Message: "Pulling images"}},
		outputs: infraclient.Outputs{PublicIP: "20.1.2.3", VMName: "FL-VM", SSHCommand: "ssh x@20.1.2.3"},
	}
	p, token := newRun(t, infra)
	p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user", VMName: "My VM", RunKey: "rk"})

	got := strings.Join(p.events(token), "\n")
	for _, want := range []string{
		`Starting|running|Provisioning VM "my-vm" for alice (user).`,
		"SSH key|running|", "SSH key|ok|",
		"Terraform init|running|", "VM setup|running|Pulling images",
		`Creating VM|done|VM "FL-VM" created. Connect: ssh x@20.1.2.3 Download your SSH key below.`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("events missing %q:\n%s", want, got)
		}
	}
	r := infra.req
	if r.Workload != "fl" || r.Name != "my-vm" || r.Role != "user" || r.Owner != "alice" || r.InstanceKey != "" ||
		!strings.HasPrefix(r.SSHPublicKey, "ssh-ed25519 ") || !strings.Contains(r.SSHPrivateKey, "PRIVATE KEY") {
		t.Errorf("request = %+v", r)
	}
	key, ok := p.TakePrivateKey(token)
	if !ok || key != r.SSHPrivateKey {
		t.Errorf("stashed key does not match the one sent")
	}
	if _, ok := p.TakePrivateKey(token); ok {
		t.Error("key must be handed out only once")
	}
	if p.IsProvisioning("rk") {
		t.Error("run key still active")
	}
}

func TestRunProviderRequestAndDryRunWording(t *testing.T) {
	infra := &fakeInfra{dryRun: true}
	p, token := newRun(t, infra)
	p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "Bob", Role: "data-provider", SubmissionID: "gov-1a2b3c4d-5e6f", RunKey: "rk"})

	r := infra.req
	if r.Group != "gov-1a2b3c4d-5e6f" || r.Name != "p3dx-fl-1a2b3c4d5e" || r.InstanceKey != "bob" || r.Owner != "Bob" {
		t.Errorf("request = %+v", r)
	}
	if first := p.events(token)[0]; first != `Starting|running|Provisioning VM "p3dx-fl-1a2b3c4d5e" for Bob (data-provider) in dry-run mode.` {
		t.Errorf("first event = %q", first)
	}
}

func TestRunPreVMFailureShowsInfraMessageAndOffersNoKey(t *testing.T) {
	msg := "AZURE_TOKEN_EXPIRED: your stored Azure token expired"
	infra := &fakeInfra{
		events: []infraclient.Event{{Seq: 1, Step: "Azure access", Status: "error", Message: msg}},
		jobErr: &infraclient.Error{Code: "AZURE_TOKEN_EXPIRED", Message: msg},
	}
	p, token := newRun(t, infra)
	p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user", RunKey: "rk"})

	evs := p.events(token)
	if evs[len(evs)-2] != "Azure access|error|"+msg {
		t.Errorf("events = %v", evs)
	}
	if last := evs[len(evs)-1]; last != "Provisioning failed|error|"+msg {
		t.Errorf("last event = %q", last)
	}
	if _, ok := p.TakePrivateKey(token); ok {
		t.Error("a failure before any VM exists must not offer a key")
	}
}

func TestRunTerraformFailureKeepsKey(t *testing.T) {
	infra := &fakeInfra{jobErr: &infraclient.Error{Code: "TERRAFORM_FAILED", Message: "boom"}}
	p, token := newRun(t, infra)
	p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user", RunKey: "rk"})
	if _, ok := p.TakePrivateKey(token); !ok {
		t.Error("a failure after terraform started must keep the key: the VM may exist")
	}
}

func TestRunInfraDownFailsBeforeStarting(t *testing.T) {
	p, token := newRun(t, &fakeInfra{healthErr: errors.New("infra manager: connection refused")})
	p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user", RunKey: "rk"})
	if evs := p.events(token); len(evs) != 1 || !strings.HasPrefix(evs[0], "Provisioning failed|error|infra manager") {
		t.Errorf("events = %v", evs)
	}
}

func TestDuplicateRunKeyIsRefused(t *testing.T) {
	p, token := newRun(t, &fakeInfra{})
	p.activeRunKeys.Store("rk", struct{}{})
	p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user", RunKey: "rk"})
	if evs := p.events(token); len(evs) != 1 || !strings.HasPrefix(evs[0], "Starting|error|") {
		t.Errorf("events = %v", evs)
	}
}
