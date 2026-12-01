package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
)

type tdDestroyer struct {
	root string
	mu   sync.Mutex
	fail map[string]bool // username -> needs a token
}

func (d *tdDestroyer) StateRoot() string { return d.root }

func (d *tdDestroyer) Destroy(_ context.Context, in provisioning.DestroyInput) (*provisioning.DestroyResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail[in.Username] {
		return nil, fmt.Errorf("%w: expired", provisioning.ErrTokenNeeded)
	}
	_ = os.RemoveAll(filepath.Dir(in.StatePath))
	return &provisioning.DestroyResult{}, nil
}

type tdGov struct{}

func (tdGov) ContractParties(context.Context, string) (*govclient.Parties, error) {
	return &govclient.Parties{UserName: "alice", DataProviders: []string{"bob"}}, nil
}
func (tdGov) TeardownNotify(context.Context, govclient.TeardownNotice) error { return nil }

func withTeardown(t *testing.T, s *Server) *tdDestroyer {
	d := &tdDestroyer{root: t.TempDir(), fail: map[string]bool{"bob": true}}
	for _, key := range []string{"user", "data-provider-bob"} {
		dir := filepath.Join(d.root, provisioning.VMName("sub-1", "", ""), key)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(`{"version":4,"resources":[]}`), 0o644)
	}
	s.teardown = teardown.New(teardown.Options{StateDir: t.TempDir(), Destroyer: d, Gov: tdGov{}, Panels: s.store})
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
