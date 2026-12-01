package flauto

import (
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

func waitHook(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	select {
	case got := <-ch:
		if got != want {
			t.Fatalf("hook for %q, want %q", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session-end hook not called")
	}
}

func TestSessionEndHookAfterOutputCollection(t *testing.T) {
	g := newGateway(t)
	store := vmsession.NewStore()
	runTok := store.CreateToken("owner", "user")
	m := NewManager(store, staticToken("svc-token"), g.port)
	m.SetFLConfigSource(&stubFLConfig{fl: &govclient.FLRunConfig{NumRounds: 1, LocalEpochs: 1, LearningRate: 0.001, BatchSize: 4}})
	_ = m.SetGatewayCA("sub-1", g.caPEM(), testPin)
	m.RegisterOwnerVM("sub-1", "127.0.0.1", runTok)
	ended := make(chan string, 1)
	m.SetSessionEndHook(func(id string) {
		// The output was collected (or tried) before the VMs go away.
		snap, _ := store.Get(runTok)
		collected := false
		for _, e := range snap.Events {
			if e.Step == "Collecting output" && e.Status != "running" {
				collected = true
			}
		}
		if !collected {
			t.Errorf("hook ran before output collection finished: %+v", snap.Events)
		}
		ended <- id
	})
	m.startSession("sub-1", m.getOrCreate("sub-1"))
	waitHook(t, ended, "sub-1")
}

func TestSessionEndHookOnError(t *testing.T) {
	g := newGateway(t)
	store := vmsession.NewStore()
	runTok := store.CreateToken("owner", "user")
	m := NewManager(store, staticToken("svc-token"), g.port)
	m.SetFLConfigSource(&stubFLConfig{err: testErr("gov down")})
	_ = m.SetGatewayCA("sub-1", g.caPEM(), testPin)
	m.RegisterOwnerVM("sub-1", "127.0.0.1", runTok)
	ended := make(chan string, 1)
	m.SetSessionEndHook(func(id string) { ended <- id })
	m.startSession("sub-1", m.getOrCreate("sub-1"))
	waitHook(t, ended, "sub-1")
}
