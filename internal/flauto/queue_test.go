package flauto

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

type watcher struct {
	mu    sync.Mutex
	got   []string
	ended chan error
}

func newWatcher() *watcher { return &watcher{ended: make(chan error, 4)} }

func (w *watcher) add(s string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.got = append(w.got, s)
}
func (w *watcher) Clients(id string, connected, expected int) {
	w.add(fmt.Sprintf("clients %s %d/%d", id, connected, expected))
}
func (w *watcher) Round(id string, round, max int) {
	w.add(fmt.Sprintf("round %s %d/%d", id, round, max))
}
func (w *watcher) Ended(_ string, err error) { w.ended <- err }

func (w *watcher) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-w.ended:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher was not told the session ended")
		return nil
	}
}

var oneRound = &govclient.FLRunConfig{NumRounds: 1, LocalEpochs: 1, LearningRate: 0.001, BatchSize: 4}

// watched is a session against a stub gateway with two clients connected.
func watched(t *testing.T, src FLConfigSource) (*Manager, *gateway, *watcher, *vmsession.Store, string) {
	g := newGateway(t)
	store := vmsession.NewStore()
	run := store.CreateToken("owner", "user")
	m := NewManager(store, staticToken("svc-token"), g.port)
	w := newWatcher()
	m.SetWatcher(w)
	m.SetWaits(5*time.Second, 10*time.Millisecond, 10*time.Millisecond)
	m.SetFLConfigSource(src)
	m.SetSessionEndHook(func(string) { t.Error("the session-end hook ran although someone is watching") })
	if err := m.SetGatewayCA("sub-1", g.caPEM(), testPin); err != nil {
		t.Fatal(err)
	}
	m.RegisterOwnerVM("sub-1", "127.0.0.1", run)
	return m, g, w, store, run
}

func events(store *vmsession.Store, run string) string {
	snap, _ := store.Get(run)
	var b strings.Builder
	for _, e := range snap.Events {
		fmt.Fprintf(&b, "%s|%s|%s\n", e.Step, e.Status, e.Message)
	}
	return b.String()
}

func TestWatcherFollowsTheSession(t *testing.T) {
	m, g, w, store, run := watched(t, &stubFLConfig{fl: oneRound})
	m.RegisterExpectedProviders("sub-1", 2)
	if err := w.wait(t); err != nil {
		t.Fatal(err)
	}
	<-g.execDone
	time.Sleep(50 * time.Millisecond)
	w.mu.Lock()
	got := strings.Join(w.got, ",")
	w.mu.Unlock()
	if got != "clients sub-1 2/2,round sub-1 0/1" {
		t.Fatalf("watcher got %q", got)
	}
	if ev := events(store, run); strings.Contains(ev, "Collecting output") || !strings.Contains(ev, "FL session|done|done") {
		t.Fatalf("events:\n%s", ev)
	}
}

func TestWatcherIsToldWhatWentWrong(t *testing.T) {
	// The contract cannot be read.
	m, _, w, store, run := watched(t, &stubFLConfig{err: testErr("boom")})
	m.RegisterExpectedProviders("sub-1", 2)
	if err := w.wait(t); err == nil || errors.Is(err, ErrNotJoined) {
		t.Fatalf("err = %v", err)
	}
	if ev := events(store, run); strings.Contains(ev, "|error|") {
		t.Fatalf("flauto reported it too:\n%s", ev)
	}
	// Not everyone joins in time.
	m, _, w, store, run = watched(t, &stubFLConfig{fl: oneRound})
	m.SetWaits(80*time.Millisecond, 10*time.Millisecond, 0)
	m.RegisterExpectedProviders("sub-1", 3)
	if err := w.wait(t); !errors.Is(err, ErrNotJoined) {
		t.Fatalf("err = %v", err)
	}
	if ev := events(store, run); strings.Contains(ev, "|error|") {
		t.Fatalf("flauto reported it too:\n%s", ev)
	}
}

// Without a watcher, giving up on clients now ends the session, or its VMs
// would run for ever.
func TestGiveUpOnClientsEndsTheSession(t *testing.T) {
	g := newGateway(t)
	store := vmsession.NewStore()
	run := store.CreateToken("owner", "user")
	m := NewManager(store, staticToken("svc-token"), g.port)
	m.SetWaits(80*time.Millisecond, 10*time.Millisecond, 0)
	ended := make(chan string, 4)
	m.SetSessionEndHook(func(id string) { ended <- id })
	_ = m.SetGatewayCA("sub-1", g.caPEM(), testPin)
	m.RegisterOwnerVM("sub-1", "127.0.0.1", run)
	m.RegisterExpectedProviders("sub-1", 3)
	waitHook(t, ended, "sub-1")
	time.Sleep(60 * time.Millisecond)
	if len(ended) != 0 {
		t.Fatal("ended more than once")
	}
	if ev := events(store, run); strings.Count(ev, "Waiting for clients|error|Gave up") != 1 {
		t.Fatalf("events:\n%s", ev)
	}
}

func TestAbortReleasesAWaitingClientRun(t *testing.T) {
	m := NewManager(vmsession.NewStore(), staticToken("x"), 1)
	ctx := m.Context("sub-1")
	got := make(chan error, 1)
	go func() {
		_, _, err := m.WaitOwnerIP("sub-1", time.Minute)
		got <- err
	}()
	time.Sleep(20 * time.Millisecond)
	m.Abort("sub-1")
	select {
	case err := <-got:
		if !errors.Is(err, ErrAborted) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for the server VM")
	}
	// One that asks only now must not wait for a "new" session either.
	start := time.Now()
	if _, _, err := m.WaitOwnerIP("sub-1", time.Minute); !errors.Is(err, ErrAborted) || time.Since(start) > time.Second {
		t.Fatalf("late waiter: %v after %s", err, time.Since(start))
	}
	m.PrepareOwnerRun("sub-1")
	if !m.Aborted("sub-1") || ctx.Err() == nil || m.Context("sub-1").Err() == nil || m.Aborted("sub-2") {
		t.Fatal("an aborted session was replaced")
	}
}

func TestAbortCancelsExecuteCommandAndSilencesTheSession(t *testing.T) {
	m, g, w, store, run := watched(t, &stubFLConfig{fl: oneRound})
	hold := make(chan struct{})
	g.mu.Lock()
	g.execHold = hold // training that never ends
	g.mu.Unlock()
	defer func() {
		close(hold)
		<-g.execDone // the stub's own handler
	}()
	m.RegisterExpectedProviders("sub-1", 2)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(events(store, run), "Starting FL session|ok") {
		if time.Now().After(deadline) {
			t.Fatal("not started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)
	before := events(store, run)
	aborted := make(chan struct{})
	go func() { m.Abort("sub-1"); close(aborted) }()
	select {
	case <-aborted: // it waits for the session's goroutines
	case <-time.After(5 * time.Second):
		t.Fatal("execute_command was not cancelled")
	}
	time.Sleep(30 * time.Millisecond)
	if after := events(store, run); after != before {
		t.Fatalf("events after the abort:\n%s", after)
	}
	if len(w.ended) != 0 {
		t.Fatal("the watcher was told about an aborted session")
	}
	m.RegisterExpectedProviders("sub-1", 2)
	m.RegisterOwnerVM("sub-1", "127.0.0.1", run)
	if events(store, run) != before {
		t.Fatal("an aborted session started again")
	}
}

func TestAbortStopsPolling(t *testing.T) {
	m, g, _, _, _ := watched(t, &stubFLConfig{fl: oneRound})
	m.RegisterExpectedProviders("sub-1", 3) // never enough
	time.Sleep(50 * time.Millisecond)
	m.Abort("sub-1")
	g.mu.Lock()
	polls := len(g.auths)
	g.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	g.mu.Lock()
	defer g.mu.Unlock()
	if polls == 0 || len(g.auths) != polls {
		t.Fatalf("polls: %d then %d", polls, len(g.auths))
	}
}

func TestFetchOutput(t *testing.T) {
	gw, _ := queryPastGateway(t, 0)
	ssh := &fakeSSH{files: map[string][]byte{"model_sub_1_round_2.pt": []byte("weights")}}
	m, _ := setupOutputManager(t, gw, newGovFake(t), ssh)
	src, err := m.FetchOutput(context.Background(), "sub/1")
	if err != nil {
		t.Fatal(err)
	}
	if src.Round != 2 || src.Size != 7 || src.File != "model_sub_1_round_2.pt" || !strings.Contains(string(src.Metrics), "accuracy") {
		t.Fatalf("%+v", src)
	}
	var b strings.Builder
	if err := src.Stream(&b); err != nil || b.String() != "weights" {
		t.Fatal(b.String(), err)
	}
	_, _ = src.Inspect([]byte("script"))
	ssh.mu.Lock()
	last := ssh.remotes[len(ssh.remotes)-1]
	ssh.mu.Unlock()
	if last != "sudo python3 - ~/'flotilla/deployment/checkpoints'/'model_sub_1_round_2.pt'" {
		t.Fatalf("inspector ran as %q", last)
	}
	m.DropOwnerAccess("sub/1")
	if _, err := m.FetchOutput(context.Background(), "sub/1"); err == nil {
		t.Fatal("the saved SSH key was kept")
	}
}

func TestCheckFLConfig(t *testing.T) {
	if err := CheckFLConfig(oneRound); err != nil {
		t.Fatal(err)
	}
	if CheckFLConfig(nil) == nil || CheckFLConfig(&govclient.FLRunConfig{}) == nil || ModelID() != "FedAT_CNN" {
		t.Fatal("wrong answer")
	}
}

// The network changes during training: the connection breaks, the training on
// the VMs does not.
func TestLostConnectionIsNotTheEndOfTheTraining(t *testing.T) {
	for _, c := range []struct {
		name, then string // what the gateway says some time after the break
		fails      bool
	}{{"training finishes later", "idle", false}, {"server VM is gone", "", true}} {
		t.Run(c.name, func(t *testing.T) {
			m, g, w, store, run := watched(t, &stubFLConfig{fl: oneRound})
			m.lostWait = 150 * time.Millisecond
			hold := make(chan struct{})
			g.mu.Lock()
			g.execHold, g.status = hold, "running"
			g.mu.Unlock()
			defer func() { close(hold); <-g.execDone }()
			m.RegisterExpectedProviders("sub-1", 2)
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				g.mu.Lock()
				started := g.execBody != nil
				g.mu.Unlock()
				if started {
					break
				}
				if time.Now().After(end) {
					t.Fatal("not started")
				}
			}
			g.srv.CloseClientConnections()
			time.Sleep(400 * time.Millisecond) // longer than lostWait: reachable and running is fine
			if len(w.ended) != 0 {
				t.Fatalf("ended while still training: %v", <-w.ended)
			}
			g.mu.Lock()
			g.status = c.then
			g.mu.Unlock()
			if err := w.wait(t); (err != nil) != c.fails {
				t.Fatalf("err = %v", err)
			}
			if done := strings.Contains(events(store, run), "FL session|done|"); done == c.fails {
				t.Fatalf("events:\n%s", events(store, run))
			}
		})
	}
}

// A client's VM vanishes: the training server waits for it for ever.
func TestLostClientEndsAStuckTraining(t *testing.T) {
	m, g, w, store, run := watched(t, &stubFLConfig{fl: oneRound})
	m.lostWait = 150 * time.Millisecond
	var round atomic.Int64
	hold := make(chan struct{})
	g.mu.Lock()
	g.execHold = hold
	g.latestGM = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=global_model_round_%d.pt", round.Load()))
	}
	g.mu.Unlock()
	defer func() { close(hold); <-g.execDone }()
	m.RegisterExpectedProviders("sub-1", 2)
	quiet := func(what string, step func()) {
		t.Helper()
		for i := 0; i < 8; i++ {
			step()
			time.Sleep(50 * time.Millisecond)
		}
		if len(w.ended) != 0 {
			t.Fatalf("%s: ended with %v", what, <-w.ended)
		}
	}
	quiet("a long round with everyone there", func() {})
	g.lost.Store(true)
	quiet("one is gone, the rest get on with it", func() { round.Add(1) })
	if err := w.wait(t); !errors.Is(err, ErrClientLost) {
		t.Fatalf("err = %v", err)
	}
	m.Abort("sub-1")
	if len(w.ended) != 0 || strings.Contains(events(store, run), "|error|") {
		t.Fatalf("told twice: %s", events(store, run))
	}
}
