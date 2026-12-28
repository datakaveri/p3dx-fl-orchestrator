package teardown

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
)

// busy is an infra manager still creating the VM for the first `left` destroy
// calls, which it refuses as the real one does.
type busy struct {
	*fakeInfra
	mu   sync.Mutex
	left int
}

func (b *busy) Destroy(ctx context.Context, workload, name, stateKey string, planOnly bool) (string, error) {
	b.mu.Lock()
	still := b.left > 0
	b.left--
	b.mu.Unlock()
	if still {
		return "", &infraclient.Error{Code: "DEPLOYMENT_BUSY", Message: "another operation is already running for this deployment"}
	}
	return b.fakeInfra.Destroy(ctx, workload, name, stateKey, planOnly)
}

func TestDestroyWaitsOutACreationAndThenDeletes(t *testing.T) {
	for name, c := range map[string]struct {
		refusals int
		wait     time.Duration
		want     string
	}{
		"over soon":        {10, time.Minute, StatusDeleted},
		"never over":       {1 << 30, 50 * time.Millisecond, StatusFailed},
		"no waiting asked": {1, 0, StatusFailed},
	} {
		f := newFixture(t, false)
		f.addRun("user", "owner", true)
		m := New(Options{StateDir: f.state, Infra: &busy{fakeInfra: f.d, left: c.refusals}})
		m.BusyWait, m.BusyRetry = c.wait, time.Millisecond
		rec, err := m.Run(context.Background(), sub)
		if err != nil {
			t.Fatal(err)
		}
		p := partBy(rec, "")
		if p.Status != c.want {
			t.Fatalf("%s: part = %+v", name, p)
		}
		if c.want == StatusFailed && !strings.Contains(p.Message, "already running") {
			t.Fatalf("%s: message = %q", name, p.Message)
		}
	}
}

func TestRunningAndUnfinished(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-b", true)
	f.d.setErr("prov-b", tokenNeeded("expired"))
	if f.m.Running(sub) || len(f.m.Unfinished()) != 0 {
		t.Fatal("nothing yet")
	}
	if _, err := f.m.Start(sub); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.m.Running(sub) {
		if time.Now().After(deadline) {
			t.Fatal("never finished")
		}
		time.Sleep(5 * time.Millisecond)
	}
	left := f.m.Unfinished()
	if len(left) != 1 || left[0].SubmissionID != sub || partBy(left[0], "prov-b").Status != StatusNeedsToken {
		t.Fatalf("unfinished = %+v", left)
	}
	f.d.setErr("prov-b", nil)
	if _, err := f.m.Run(context.Background(), sub); err != nil {
		t.Fatal(err)
	}
	if left := f.m.Unfinished(); len(left) != 0 {
		t.Fatalf("unfinished = %+v", left)
	}
}

// Starting again while a run is going lists the VMs anew while others read the
// record (run with -race).
func TestStartDuringARunIsSafeToRead(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-a", true)
	for i := 0; i < 20; i++ {
		if _, err := f.m.Start(sub); err != nil {
			t.Fatal(err)
		}
		_, _ = f.m.Get(sub)
		_, _ = f.m.Retry(sub, "prov-a")
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.m.Running(sub) {
		if time.Now().After(deadline) {
			t.Fatal("never finished")
		}
		_, _ = f.m.Get(sub)
		time.Sleep(time.Millisecond)
	}
}
