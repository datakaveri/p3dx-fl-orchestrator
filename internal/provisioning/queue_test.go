package provisioning

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
)

func TestJobVMNameUsesTheEndOfTheID(t *testing.T) {
	a, b := VMName("job-1760000000000-abc123def"), VMName("job-1760000000001-abc123xyz")
	if a != "p3dx-fl-0abc123def" || b != "p3dx-fl-1abc123xyz" {
		t.Fatalf("names = %q %q", a, b)
	}
}

func TestRunReturnsErrorsQuietlyAndUsesTheGroup(t *testing.T) {
	boom := &infraclient.Error{Code: "TERRAFORM_FAILED", Message: "terraform said secret things"}
	infra := &fakeInfra{jobErr: boom,
		events: []infraclient.Event{{Seq: 1, Step: "Azure access", Status: "error", Message: "AZURE_X: secret things"}}}
	p, token := newRun(t, infra)
	var jobs []string
	err := p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user",
		JobID: "job-1-a", Group: "contract-7", RunKey: "rk", Ctx: context.Background(),
		OnJob: func(id string) { jobs = append(jobs, id) }})
	if !errors.Is(err, error(boom)) {
		t.Fatalf("err = %v", err)
	}
	if infra.req.Group != "contract-7" || len(jobs) != 1 || jobs[0] != "job-1" {
		t.Fatalf("group %q jobs %v", infra.req.Group, jobs)
	}
	if got := strings.Join(p.events(token), "\n"); strings.Contains(got, "secret things") || strings.Contains(got, "Provisioning failed") {
		t.Fatalf("events:\n%s", got)
	}
}

func TestRunSkipsGatewayStepsOnceAborted(t *testing.T) {
	// post is nil: reaching the gateway steps would crash.
	infra := &fakeInfra{outputs: infraclient.Outputs{PublicIP: "20.1.2.3"}}
	p, token := newRun(t, infra)
	p.flow.Abort("job-1-a")
	err := p.RunAutoProvision(RunAutoProvisionInput{Token: token, Username: "alice", Role: "user",
		JobID: "job-1-a", RunKey: "rk"})
	if !errors.Is(err, flauto.ErrAborted) {
		t.Fatalf("err = %v", err)
	}
}
