package teardown_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/memdb"
	. "github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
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
		m := New(Options{Database: f.db, Infra: &busy{fakeInfra: f.d, left: c.refusals}})
		m.BusyWait, m.BusyRetry = c.wait, time.Millisecond
		rec, err := m.Run(context.Background(), testJob)
		if err != nil {
			t.Fatal(err)
		}
		p := partBy(rec, "")
		if p.Status != c.want {
			t.Fatalf("%s: part = %+v", name, p)
		}
		if c.want == StatusFailed && p.Message != "It could not be deleted yet. The platform keeps trying by itself." {
			t.Fatalf("%s: message = %q", name, p.Message)
		}
	}
}

func TestRunningAndUnfinished(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-b", true)
	f.d.setErr("prov-b", tokenNeeded("expired"))
	if f.m.Running(testJob) || len(unfinished(t, f.m)) != 0 {
		t.Fatal("nothing yet")
	}
	if _, err := f.m.Start(testJob); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.m.Running(testJob) {
		if time.Now().After(deadline) {
			t.Fatal("never finished")
		}
		time.Sleep(5 * time.Millisecond)
	}
	left := unfinished(t, f.m)
	if len(left) != 1 || left[0].JobID != testJob || partBy(left[0], "prov-b").Status != StatusNeedsToken {
		t.Fatalf("unfinished = %+v", left)
	}
	f.d.setErr("prov-b", nil)
	if _, err := f.m.Run(context.Background(), testJob); err != nil {
		t.Fatal(err)
	}
	if left := unfinished(t, f.m); len(left) != 0 {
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
		if _, err := f.m.Start(testJob); err != nil {
			t.Fatal(err)
		}
		_, _ = f.m.Get(testJob)
		_, _ = f.m.Retry(testJob, "prov-a")
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.m.Running(testJob) {
		if time.Now().After(deadline) {
			t.Fatal("never finished")
		}
		_, _ = f.m.Get(testJob)
		time.Sleep(time.Millisecond)
	}
}

func unfinished(t *testing.T, m *Manager) []*Record {
	t.Helper()
	out, err := m.Unfinished(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A database that is away is not "nothing unfinished": the list waits for it,
// and what could not be saved is saved once it is back.
func TestUnfinishedWaitsForTheDatabase(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-b", true)
	f.d.setErr("prov-b", tokenNeeded("expired"))
	if _, err := f.m.Run(context.Background(), testJob); err != nil {
		t.Fatal(err)
	}
	f.db.SetDown(true)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if out, err := f.m.Unfinished(ctx); err == nil {
		t.Fatalf("answered %+v without the database", out)
	}
	back := time.AfterFunc(200*time.Millisecond, func() { f.db.SetDown(false) })
	defer back.Stop()
	if left := unfinished(t, f.m); len(left) != 1 {
		t.Fatalf("unfinished = %+v", left)
	}
}

// downAfterList goes away once the run has its record, so every save fails.
type downAfterList struct {
	*fakeInfra
	db *memdb.DB
}

func (d downAfterList) ListDeployments(ctx context.Context, workload, name string) ([]infraclient.Deployment, error) {
	d.db.SetDown(true)
	return d.fakeInfra.ListDeployments(ctx, workload, name)
}

func TestARecordThatCouldNotBeSavedIsSavedLater(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	m := New(Options{Database: f.db, Infra: downAfterList{f.d, f.db}})
	rec, err := m.Run(context.Background(), testJob)
	if err != nil || rec.Status != RecordDone {
		t.Fatalf("%+v %v", rec, err)
	}
	// Memory is the truth meanwhile.
	if got, err := m.Get(testJob); err != nil || got.Status != RecordDone {
		t.Fatalf("while away: %+v %v", got, err)
	}
	f.db.SetDown(false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if left := m.Flush(ctx); left != 0 {
		t.Fatalf("%d records unsaved", left)
	}
	saved, err := f.db.LoadTeardown(ctx, testJob)
	if err != nil || saved.Status != RecordDone {
		t.Fatalf("saved = %+v %v", saved, err)
	}
}
