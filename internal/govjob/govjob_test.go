package govjob

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

type gov struct {
	mu       sync.Mutex
	got      []string // messages, in the order gov_layer finished handling them
	status   int
	body     string
	slow     time.Duration
	lastPath string
	lastAuth string
	last     map[string]any
}

func (g *gov) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	g.mu.Lock()
	slow := g.slow
	g.mu.Unlock()
	time.Sleep(slow)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastPath, g.lastAuth, g.last = r.Method+" "+r.URL.Path, r.Header.Get("Authorization"), in
	message, _ := in["message"].(string)
	g.got = append(g.got, message)
	if g.status != 0 {
		w.WriteHeader(g.status)
	}
	_, _ = w.Write([]byte(g.body))
}

func (g *gov) set(f func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f()
}

func (g *gov) messages() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.got)
}

func newGov(t *testing.T) (*gov, *Client) {
	g := &gov{body: `{"status":"SUCCESS","stop":false}`}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, New(srv.URL+"/api/v1/", func() (string, error) { return "svc", nil })
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSend(t *testing.T) {
	g, c := newGov(t)
	stop, err := c.Send(context.Background(), "job-1-a", Report{Status: Completed, Message: "m", Output: map[string]int{"rounds": 3}})
	if err != nil || stop {
		t.Fatal(stop, err)
	}
	if g.lastPath != "PUT /api/v1/jobs/job-1-a/status" || g.lastAuth != "Bearer svc" || g.last["status"] != "completed" ||
		g.last["output"].(map[string]any)["rounds"] != 3.0 {
		t.Fatalf("%q %q %v", g.lastPath, g.lastAuth, g.last)
	}
	for _, tc := range []struct {
		status   int
		body     string
		want     error
		answered bool
	}{
		{200, `{"stop":true}`, nil, true},
		{404, `{"error":"JOB_NOT_FOUND"}`, ErrNotFound, true},
		{409, `{"error":"JOB_ENDED"}`, ErrEnded, true},
		{404, `page not found`, nil, false}, // a proxy, not gov_layer
		{403, `{"error":"FORBIDDEN"}`, nil, false},
		{503, ``, nil, false},
	} {
		g.set(func() { g.status, g.body = tc.status, tc.body })
		stop, err := c.Send(context.Background(), "job-1-a", Report{Status: Running})
		if stop != (tc.status == 200) || (tc.want != nil && !errors.Is(err, tc.want)) || Answered(err) != tc.answered {
			t.Errorf("%d %s: stop=%t err=%v answered=%t", tc.status, tc.body, stop, err, Answered(err))
		}
	}
}

func TestReporterSendsChangesAndHeartbeats(t *testing.T) {
	g, c := newGov(t)
	r := NewReporter(c, "job-1-a", "ready", true, 100*time.Millisecond, time.Second, time.Second, func(error) {})
	defer r.Close()
	time.Sleep(30 * time.Millisecond)
	if n := len(g.messages()); n != 0 {
		t.Fatalf("repeated what was already reported: %v", g.messages())
	}
	r.Progress("one")
	wait(t, "one", func() bool { return slices.Contains(g.messages(), "one") })
	before := len(g.messages())
	r.Progress("one") // no change: nothing to send now
	time.Sleep(30 * time.Millisecond)
	if len(g.messages()) != before {
		t.Fatalf("sent twice: %v", g.messages())
	}
	wait(t, "a heartbeat", func() bool { return len(g.messages()) > before+1 })
}

func TestReporterRetries(t *testing.T) {
	g, c := newGov(t)
	g.status = 503
	r := NewReporter(c, "job-1-a", "first", false, time.Hour, 20*time.Millisecond, time.Second, func(error) {})
	defer r.Close()
	wait(t, "retries", func() bool { return len(g.messages()) >= 3 })
	g.set(func() { g.status = 0 })
	r.Progress("second")
	wait(t, "second", func() bool { return slices.Contains(g.messages(), "second") })
}

func TestCloseWaitsSoNothingFollowsTheFinalReport(t *testing.T) {
	g, c := newGov(t)
	g.slow = 150 * time.Millisecond
	r := NewReporter(c, "job-1-a", "progress", false, 10*time.Millisecond, 10*time.Millisecond, time.Second, func(error) {})
	time.Sleep(50 * time.Millisecond) // a report is in flight
	r.Progress("late progress")
	r.Close()
	g.set(func() { g.slow = 0 })
	if _, err := c.Send(context.Background(), "job-1-a", Report{Status: Completed, Message: "final"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	got := g.messages()
	if got[len(got)-1] != "final" || slices.Index(got, "progress") != 0 {
		t.Fatalf("order = %v", got)
	}
}

func TestReporterSaysWhenToStop(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   error
	}{
		{200, `{"stop":true}`, ErrStop},
		{409, `{"error":"JOB_ENDED"}`, ErrEnded},
		{404, `{"error":"JOB_NOT_FOUND"}`, ErrNotFound},
	} {
		g, c := newGov(t)
		g.status, g.body = tc.status, tc.body
		got := make(chan error, 10)
		r := NewReporter(c, "job-1-a", "x", false, 10*time.Millisecond, 10*time.Millisecond, time.Second,
			func(err error) { got <- err })
		select {
		case err := <-got:
			if !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not told to stop")
		}
		time.Sleep(50 * time.Millisecond)
		if len(g.messages()) != 1 || len(got) != 0 {
			t.Errorf("kept reporting after the stop: %v", g.messages())
		}
		r.Close()
	}
}
