package httpapi

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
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

type tdGov struct{}

func (tdGov) ContractParties(context.Context, string) (*govclient.Parties, error) {
	return &govclient.Parties{UserName: "alice", DataProviders: []string{"bob"}}, nil
}
func (tdGov) TeardownNotify(context.Context, govclient.TeardownNotice) error { return nil }

func withTeardown(t *testing.T, s *Server) *tdInfra {
	d := &tdInfra{fail: map[string]bool{"bob": true}, deps: []infraclient.Deployment{
		{StateKey: "user", Role: "user", Owner: "alice"},
		{StateKey: "data-provider-bob", Role: "data-provider", Owner: "bob"},
	}}
	s.teardown = teardown.New(teardown.Options{StateDir: t.TempDir(), Infra: d, Gov: tdGov{}, Panels: s.store})
	return d
}

func waitTeardown(t *testing.T, s *Server, status string) *teardown.Record {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec, err := s.teardown.Get("sub-1")
		if err == nil && rec.Status == status {
			return rec
		}
		if time.Now().After(deadline) {
			t.Fatalf("teardown not %s: %+v %v", status, rec, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTeardownEndpoints(t *testing.T) {
	s := newTestServer(t, internalKey)
	d := withTeardown(t, s)
	h := s.Handler()
	owner := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "alice"})}
	stranger := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "dave"})}
	operator := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "op",
		"realm_access": map[string]any{"roles": []any{"fl-orchestrator"}}})}
	internal := map[string]string{"X-Internal-Key": internalKey}

	// Nothing yet.
	if rec, _ := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/teardown?submissionId=sub-1", owner, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET before = %d", rec.Code)
	}
	if rec, out := do(t, h, http.MethodPost, "/p3dx/internal/fl/teardown-retry", internal,
		map[string]string{"submission_id": "sub-1", "provider_username": "bob"}); rec.Code != http.StatusNotFound || out["error"] != "NO_PENDING_TEARDOWN" {
		t.Fatalf("retry before = %d %v", rec.Code, out)
	}
	// Only the owner or the operator.
	if rec, _ := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", stranger, map[string]string{"submissionId": "sub-1"}); rec.Code != http.StatusForbidden {
		t.Fatalf("stranger POST = %d", rec.Code)
	}
	if rec, _ := do(t, h, http.MethodPost, "/p3dx/vm-provisioning/teardown", operator, map[string]string{"submissionId": "sub-1"}); rec.Code != http.StatusAccepted {
		t.Fatalf("operator POST = %d", rec.Code)
	}
	rec := waitTeardown(t, s, teardown.RecordIncomplete)
	if len(rec.Parts) != 2 {
		t.Fatalf("parts = %+v", rec.Parts)
	}
	if r, out := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/teardown?submissionId=sub-1", owner, nil); r.Code != http.StatusOK || out["teardown"] == nil {
		t.Fatalf("owner GET = %d %v", r.Code, out)
	}
	if r, _ := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/teardown?submissionId=sub-1", stranger, nil); r.Code != http.StatusForbidden {
		t.Fatalf("stranger GET = %d", r.Code)
	}

	// Retry needs the internal key.
	if r, _ := do(t, h, http.MethodPost, "/p3dx/internal/fl/teardown-retry", nil,
		map[string]string{"submission_id": "sub-1", "provider_username": "bob"}); r.Code != http.StatusUnauthorized {
		t.Fatalf("retry without key = %d", r.Code)
	}
	d.mu.Lock()
	d.fail["bob"] = false
	d.mu.Unlock()
	if r, out := do(t, h, http.MethodPost, "/p3dx/internal/fl/teardown-retry", internal,
		map[string]string{"submission_id": "sub-1", "provider_username": "bob"}); r.Code != http.StatusAccepted {
		t.Fatalf("retry = %d %v", r.Code, out)
	}
	waitTeardown(t, s, teardown.RecordDone)
	if r, _ := do(t, h, http.MethodPost, "/p3dx/internal/fl/teardown-retry", internal,
		map[string]string{"submission_id": "sub-1", "provider_username": "bob"}); r.Code != http.StatusNotFound {
		t.Fatalf("retry after done = %d", r.Code)
	}
}
