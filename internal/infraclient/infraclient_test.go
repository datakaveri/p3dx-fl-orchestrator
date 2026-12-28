package infraclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "k3y"

// newTestClient serves h behind the key check.
func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Internal-Key") != testKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"status":"FAILED","error":"UNAUTHORIZED"}`))
			return
		}
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL+"/", testKey)
	c.PollInterval = time.Millisecond
	return c
}

func TestCreateDeploymentAndDestroy(t *testing.T) {
	var got map[string]any
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"SUCCESS","jobId":"j1"}`))
	})
	id, _, err := c.CreateDeployment(context.Background(), CreateRequest{Workload: "fl", Name: "p3dx-fl-1", Role: "user", Owner: "alice"})
	if err != nil || id != "j1" || got["workload"] != "fl" || got["owner"] != "alice" {
		t.Fatalf("create = %q, %v, body %v", id, err, got)
	}
	id, err = c.Destroy(context.Background(), "fl", "p3dx-fl-1", "user", true)
	if err != nil || id != "j1" || got["stateKey"] != "user" || got["planOnly"] != true {
		t.Fatalf("destroy = %q, %v, body %v", id, err, got)
	}
}

func TestErrorsAreTyped(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"status":"FAILED","error":"DEPLOYMENT_NOT_FOUND","message":"no such state"}`))
	})
	_, err := c.Destroy(context.Background(), "fl", "n", "user", false)
	if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrTokenNeeded) || err.Error() != "no such state" {
		t.Fatalf("err = %v", err)
	}
	// A wrong key is an error too, with its code.
	bad := New(strings.TrimSuffix(c.base, "/infra/v1"), "wrong")
	if _, err := bad.Health(context.Background()); err == nil || !strings.Contains(err.Error(), "UNAUTHORIZED") {
		t.Fatalf("health with wrong key: %v", err)
	}
}

func TestListDeploymentsAndHealth(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/infra/v1/health":
			_, _ = w.Write([]byte(`{"status":"SUCCESS","ok":true,"dryRun":true}`))
		case "/infra/v1/deployments":
			if r.URL.Query().Get("workload") != "fl" || r.URL.Query().Get("name") != "p3dx-fl-1" {
				t.Errorf("query = %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"status":"SUCCESS","deployments":[{"stateKey":"user","role":"user","owner":"bob","vmName":"FL-VM","resourceGroup":"rg"}]}`))
		}
	})
	if h, err := c.Health(context.Background()); err != nil || !h.OK || !h.DryRun {
		t.Fatalf("health = %+v, %v", h, err)
	}
	ds, err := c.ListDeployments(context.Background(), "fl", "p3dx-fl-1")
	if err != nil || len(ds) != 1 || ds[0].Owner != "bob" || ds[0].ResourceGroup != "rg" {
		t.Fatalf("deployments = %+v, %v", ds, err)
	}
}

func TestWaitDeliversEventsOnceAndReturnsResult(t *testing.T) {
	var polls atomic.Int32
	var afters []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		afters = append(afters, r.URL.Query().Get("after"))
		switch polls.Add(1) {
		case 1:
			_, _ = w.Write([]byte(`{"job":{"state":"running","events":[{"seq":1,"step":"A","status":"running"},{"seq":2,"step":"B","status":"ok"}]}}`))
		case 2:
			_, _ = w.Write([]byte(`{"job":{"state":"running","events":[]}}`))
		default:
			_, _ = w.Write([]byte(`{"job":{"state":"succeeded","events":[{"seq":3,"step":"C","status":"ok"}],"outputs":{"publicIp":"20.1.2.3"}}}`))
		}
	})
	var steps []string
	job, err := c.Wait(context.Background(), "j1", func(e Event) { steps = append(steps, e.Step) })
	if err != nil || job.Outputs.PublicIP != "20.1.2.3" {
		t.Fatalf("job = %+v, %v", job, err)
	}
	if strings.Join(steps, "") != "ABC" || strings.Join(afters, ",") != "0,2,2" {
		t.Errorf("steps = %v, after = %v", steps, afters)
	}
}

func TestWaitFailedJobIsATypedError(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"job":{"state":"failed","summary":["Error: x"],"error":{"code":"AZURE_TOKEN_NEEDED","message":"AZURE_TOKEN_NEEDED: expired"}}}`))
	})
	job, err := c.Wait(context.Background(), "j1", nil)
	if !errors.Is(err, ErrTokenNeeded) || err.Error() != "AZURE_TOKEN_NEEDED: expired" || job == nil || len(job.Summary) != 1 {
		t.Fatalf("job = %+v, err = %v", job, err)
	}
}

func TestWaitToleratesBlipsButNotForever(t *testing.T) {
	var polls atomic.Int32
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if polls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"job":{"state":"succeeded"}}`))
	})
	if _, err := c.Wait(context.Background(), "j1", nil); err != nil {
		t.Fatalf("one blip should be survived: %v", err)
	}

	down := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	if _, err := down.Wait(context.Background(), "j1", nil); err == nil {
		t.Fatal("persistent failure should end the wait")
	}
	gone := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"JOB_NOT_FOUND"}`))
	})
	if _, err := gone.Wait(context.Background(), "j1", nil); err == nil || !strings.Contains(err.Error(), "JOB_NOT_FOUND") {
		t.Fatalf("err = %v", err)
	}
}

func TestTokens(t *testing.T) {
	var query []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/infra/v1/tokens" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		query = append(query, r.URL.RawQuery)
		_, _ = w.Write([]byte(`{"status":"SUCCESS","tokens":[{"group":"c1","owner":"alice","expiresAt":"2026-12-26T10:00:00Z"}]}`))
	})
	got, err := c.Tokens(context.Background(), "fl", "c1", "")
	if err != nil || len(got) != 1 || got[0].Owner != "alice" || got[0].Group != "c1" ||
		!got[0].ExpiresAt.Equal(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("tokens = %+v, %v", got, err)
	}
	if _, err := c.Tokens(context.Background(), "fl", "", "bob"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(query, " ") != "group=c1&workload=fl owner=bob&workload=fl" {
		t.Fatalf("queries = %v", query)
	}
}
