package httpapi

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/memdb"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
)

// tdInfra is a fake infra manager with the session's two VMs; bob's VM
// needs a fresh token until fail["bob"] is cleared.
type tdInfra struct {
	mu   sync.Mutex
	deps []infraclient.Deployment
	fail map[string]bool // owner -> needs a token
	jobs map[string]error
}

func (d *tdInfra) Health(context.Context) (*infraclient.Health, error) {
	return &infraclient.Health{OK: true}, nil
}

func (d *tdInfra) ListDeployments(context.Context, string, string) ([]infraclient.Deployment, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]infraclient.Deployment(nil), d.deps...), nil
}

func (d *tdInfra) Destroy(_ context.Context, _, _, stateKey string, _ bool) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, dep := range d.deps {
		if dep.StateKey != stateKey {
			continue
		}
		if d.fail[dep.Owner] {
			d.jobs = map[string]error{stateKey: &infraclient.Error{Code: "AZURE_TOKEN_NEEDED", Message: "AZURE_TOKEN_NEEDED: expired"}}
		} else {
			d.jobs = map[string]error{}
			d.deps = append(d.deps[:i], d.deps[i+1:]...)
		}
		break
	}
	return stateKey, nil
}

func (d *tdInfra) Wait(_ context.Context, id string, _ func(infraclient.Event)) (*infraclient.Job, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.jobs[id]; err != nil {
		return &infraclient.Job{State: infraclient.JobFailed}, err
	}
	return &infraclient.Job{State: infraclient.JobSucceeded}, nil
}

type tdJobs struct{}

func (tdJobs) ContractParties(context.Context, string) (*fljob.Parties, error) {
	return &fljob.Parties{UserName: "alice", DataProviders: []string{"bob"}}, nil
}

func withTeardown(t *testing.T, s *Server) *tdInfra {
	d := &tdInfra{fail: map[string]bool{"bob": true}, deps: []infraclient.Deployment{
		{StateKey: "user", Role: "user", Owner: "alice"},
		{StateKey: "data-provider-bob", Role: "data-provider", Owner: "bob"},
	}}
	s.teardown = teardown.New(teardown.Options{Database: memdb.New(), Infra: d, Jobs: tdJobs{}, Panels: s.store})
	return d
}

func waitTeardown(t *testing.T, s *Server, status string) *teardown.Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec, err := s.teardown.Get("job-1")
		if err == nil && rec.Status == status && !s.teardown.Running("job-1") {
			return rec
		}
		if time.Now().After(deadline) {
			t.Fatalf("teardown not %s: %+v %v", status, rec, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTeardownEndpoints(t *testing.T) {
	s := newTestServer(t)
	d := withTeardown(t, s)
	h := s.Handler()
	owner := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "alice"})}
	stranger := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "dave"})}
	// Neither a data provider of the session nor a realm role is enough.
	provider := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "bob"})}
	operator := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "op",
		"realm_access": map[string]any{"roles": []any{"fl-orchestrator"}}})}

	// Nothing yet.
	if rec, _ := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/teardown?jobId=job-1", owner, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET before = %d", rec.Code)
	}
	if _, err := s.teardown.Retry("job-1", "bob"); !errors.Is(err, teardown.ErrNoPending) {
		t.Fatalf("retry before = %v", err)
	}
	// Only the owner.
	for name, who := range map[string]map[string]string{"stranger": stranger, "provider": provider, "operator": operator} {
		rec, out := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", who, map[string]string{"jobId": "job-1"})
		if rec.Code != http.StatusForbidden || out["error"] != "NOT_SESSION_OWNER" {
			t.Fatalf("%s POST = %d %v", name, rec.Code, out)
		}
		if rec, _ := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/teardown?jobId=job-1", who, nil); rec.Code != http.StatusForbidden {
			t.Fatalf("%s GET = %d", name, rec.Code)
		}
	}
	if rec, _ := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", owner, map[string]string{"jobId": "job-2"}); rec.Code != http.StatusForbidden {
		t.Fatalf("another's session = %d", rec.Code)
	}
	if rec, out := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", owner, map[string]string{"jobId": "nope"}); rec.Code != http.StatusNotFound || out["error"] != "NO_CONTRACT" {
		t.Fatalf("no such job = %d %v", rec.Code, out)
	}
	if rec, out := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", owner, map[string]string{}); rec.Code != http.StatusBadRequest || out["error"] != "MISSING_JOB_ID" {
		t.Fatalf("no jobId = %d %v", rec.Code, out)
	}
	if rec, _ := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", owner, map[string]string{"jobId": "job-1"}); rec.Code != http.StatusAccepted {
		t.Fatalf("owner POST = %d", rec.Code)
	}
	rec := waitTeardown(t, s, teardown.RecordIncomplete)
	if len(rec.Parts) != 2 {
		t.Fatalf("parts = %+v", rec.Parts)
	}
	r, out := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/teardown?jobId=job-1", owner, nil)
	record, _ := out["teardown"].(map[string]any)
	if r.Code != http.StatusOK || record["jobId"] != "job-1" {
		t.Fatalf("owner GET = %d %v", r.Code, out)
	}

	d.mu.Lock()
	d.fail["bob"] = false
	d.mu.Unlock()
	if _, err := s.teardown.Retry("job-1", "bob"); err != nil {
		t.Fatalf("retry = %v", err)
	}
	waitTeardown(t, s, teardown.RecordDone)
	if _, err := s.teardown.Retry("job-1", "bob"); !errors.Is(err, teardown.ErrNoPending) {
		t.Fatalf("retry after done = %v", err)
	}
}
