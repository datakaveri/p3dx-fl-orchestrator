package teardown

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

const sub = "gov-5f5caae9-57aa"

// fakeInfra is an in-memory infra manager: it lists deployments and drops
// one when its destroy job succeeds, like the real one.
type fakeInfra struct {
	mu     sync.Mutex
	deps   []infraclient.Deployment
	errs   map[string]error // owner ("" = server) -> job error
	dryRun bool
	listed error
	jobs   map[string]error
	got    []destroyCall
}

type destroyCall struct {
	name, stateKey string
	planOnly       bool
}

func (f *fakeInfra) Health(context.Context) (*infraclient.Health, error) {
	return &infraclient.Health{OK: true, DryRun: f.dryRun}, nil
}

func (f *fakeInfra) ListDeployments(_ context.Context, workload, name string) ([]infraclient.Deployment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if workload != "fl" || name != provisioning.VMName(sub, "", "") {
		return nil, nil
	}
	return append([]infraclient.Deployment(nil), f.deps...), f.listed
}

func (f *fakeInfra) Destroy(_ context.Context, _, name, stateKey string, planOnly bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, destroyCall{name, stateKey, planOnly})
	var owner string
	for i, d := range f.deps {
		if d.StateKey != stateKey {
			continue
		}
		owner = d.Owner
		if f.errs[owner] == nil && !planOnly {
			f.deps = append(f.deps[:i], f.deps[i+1:]...)
		}
		break
	}
	if f.jobs == nil {
		f.jobs = map[string]error{}
	}
	f.jobs[stateKey] = f.errs[owner]
	return stateKey, nil
}

func (f *fakeInfra) Wait(_ context.Context, id string, _ func(infraclient.Event)) (*infraclient.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	job := &infraclient.Job{State: infraclient.JobSucceeded, Summary: []string{"Destroy complete! Resources: 7 destroyed."}}
	if err := f.jobs[id]; err != nil {
		job.State, job.Summary = infraclient.JobFailed, nil
		return job, err
	}
	return job, nil
}

func (f *fakeInfra) setErr(user string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errs == nil {
		f.errs = map[string]error{}
	}
	f.errs[user] = err
}

// tokenNeeded is the job error the infra manager reports for an unusable
// provider token.
func tokenNeeded(detail string) error {
	return &infraclient.Error{Code: "AZURE_TOKEN_NEEDED", Message: "AZURE_TOKEN_NEEDED: " + detail}
}

type fakeGov struct {
	mu      sync.Mutex
	parties *govclient.Parties
	notes   []govclient.TeardownNotice
}

func (g *fakeGov) ContractParties(context.Context, string) (*govclient.Parties, error) {
	if g.parties == nil {
		return nil, govclient.ErrNoContract
	}
	return g.parties, nil
}

func (g *fakeGov) TeardownNotify(_ context.Context, n govclient.TeardownNotice) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.notes = append(g.notes, n)
	return nil
}

func (g *fakeGov) kinds() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, n := range g.notes {
		out = append(out, n.Kind+":"+n.ProviderUsername)
	}
	sort.Strings(out)
	return out
}

type fixture struct {
	m     *Manager
	d     *fakeInfra
	gov   *fakeGov
	store *vmsession.Store
	state string // record dir
}

// addRun adds a deployment; withOwner = the infra manager knows its owner
// (it has a run.json), otherwise the owner is "" like an old run's.
func (f *fixture) addRun(role, user string, withOwner bool) {
	d := infraclient.Deployment{StateKey: provisioning.StateKey(role, user), Role: role,
		VMName: "token-vm", ResourceGroup: "rg-" + role}
	if withOwner {
		d.Owner = user
	}
	f.d.deps = append(f.d.deps, d)
}

func newFixture(t *testing.T, dryRun bool) *fixture {
	d := &fakeInfra{dryRun: dryRun}
	gov := &fakeGov{}
	store := vmsession.NewStore()
	stateDir := filepath.Join(t.TempDir(), "teardown")
	m := New(Options{StateDir: stateDir, Infra: d, Gov: gov, Panels: store})
	return &fixture{m: m, d: d, gov: gov, store: store, state: stateDir}
}

func partBy(rec *Record, user string) *Part {
	for _, p := range rec.Parts {
		if user == "" && p.Role == "user" {
			return p
		}
		if user != "" && p.Role == "data-provider" && strings.EqualFold(p.Username, user) {
			return p
		}
	}
	return nil
}

func TestRunDeletesEveryPartAndNotifies(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-a", true)
	f.addRun("data-provider", "prov-b", true)

	rec, err := f.m.Run(context.Background(), sub)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != RecordDone || len(rec.Parts) != 3 {
		t.Fatalf("record = %+v", rec)
	}
	for _, p := range rec.Parts {
		if p.Status != StatusDeleted {
			t.Errorf("part %s = %s", p.StateKey, p.Status)
		}
	}
	if len(f.d.deps) != 0 {
		t.Errorf("deployments left: %+v", f.d.deps)
	}
	want := []string{"done:prov-a", "done:prov-b", "session_done:"}
	if got := f.gov.kinds(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("notices = %v, want %v", got, want)
	}
	// Persisted: a fresh manager (a restart) reads the same record.
	m2 := New(Options{StateDir: f.state, Infra: f.d})
	got, err := m2.Get(sub)
	if err != nil || got.Status != RecordDone || !got.SessionNotified {
		t.Fatalf("reloaded = %+v, %v", got, err)
	}
	// Running again does not notify session_done twice.
	f.m.Run(context.Background(), sub)
	if n := len(f.gov.kinds()); n != 3 {
		t.Errorf("notices after rerun = %v", f.gov.kinds())
	}
}

func TestNeedsTokenThenRetry(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-b", true)
	f.d.setErr("prov-b", tokenNeeded("your stored Azure token expired at 10:00 UTC"))

	rec, _ := f.m.Run(context.Background(), sub)
	if rec.Status != RecordIncomplete {
		t.Fatalf("status = %s", rec.Status)
	}
	if p := partBy(rec, "prov-b"); p == nil || p.Status != StatusNeedsToken || strings.Contains(p.Message, "AZURE_TOKEN_NEEDED") {
		t.Fatalf("prov-b part = %+v", p)
	}
	if p := partBy(rec, ""); p.Status != StatusDeleted {
		t.Fatalf("server part = %+v", p)
	}
	if got := fmt.Sprint(f.gov.kinds()); got != "[token_needed:prov-b]" {
		t.Fatalf("notices = %s", got)
	}
	if !strings.Contains(rec.Message, "waiting on prov-b") {
		t.Errorf("message = %q", rec.Message)
	}

	// No pending part for another provider.
	if _, err := f.m.Retry(sub, "prov-z"); !errors.Is(err, ErrNoPending) {
		t.Fatalf("retry prov-z: %v", err)
	}
	// gov_layer got a fresh token: the retry deletes the part.
	f.d.setErr("prov-b", nil)
	if _, err := f.m.Retry(sub, "PROV-B"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		rec, _ = f.m.Get(sub)
		if rec.Status == RecordDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retry did not finish: %+v", rec)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := fmt.Sprint(f.gov.kinds()); got != "[done:prov-b session_done: token_needed:prov-b]" {
		t.Fatalf("notices = %s", got)
	}
	// Nothing left to retry.
	if _, err := f.m.Retry(sub, "prov-b"); !errors.Is(err, ErrNoPending) {
		t.Fatalf("second retry: %v", err)
	}
}

func TestServerFailureNotifiesSessionFailed(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-a", true)
	f.d.setErr("owner", &infraclient.Error{Code: "TERRAFORM_FAILED", Message: "terraform destroy failed: exit status 1: Error: deleting Virtual Machine: boom\nmore"})
	rec, _ := f.m.Run(context.Background(), sub)
	p := partBy(rec, "")
	if p.Status != StatusFailed || p.Message != "Error: deleting Virtual Machine: boom" {
		t.Fatalf("server part = %+v", p)
	}
	if got := fmt.Sprint(f.gov.kinds()); got != "[done:prov-a session_failed:]" {
		t.Fatalf("notices = %s", got)
	}
}

func TestDryRunModeSkips(t *testing.T) {
	f := newFixture(t, true)
	f.addRun("user", "owner", true)
	rec, err := f.m.Run(context.Background(), sub)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != RecordSkipped || rec.Parts[0].Status != StatusSkipped {
		t.Fatalf("record = %+v", rec)
	}
	if len(f.d.got) != 0 || len(f.d.deps) != 1 {
		t.Fatalf("infra manager asked to destroy in dry-run mode: %+v", f.d.got)
	}
}

func TestDiscoveryWithoutRunInfoUsesContract(t *testing.T) {
	f := newFixture(t, false)
	f.gov.parties = &govclient.Parties{UserName: "owner", DataProviders: []string{"Prov A", "prov-b"}}
	f.addRun("user", "owner", false)
	f.addRun("data-provider", "Prov A", false) // state key data-provider-prov-a
	f.addRun("data-provider", "stranger", false)
	rec, _ := f.m.Run(context.Background(), sub)
	if p := partBy(rec, "Prov A"); p == nil || p.Status != StatusDeleted || p.StateKey != "data-provider-prov-a" {
		t.Fatalf("prov a part = %+v", rec.Parts)
	}
	if p := partBy(rec, ""); p == nil || p.Status != StatusDeleted {
		t.Fatalf("server part = %+v", rec.Parts)
	}
	var unknown *Part
	for _, p := range rec.Parts {
		if p.StateKey == "data-provider-stranger" {
			unknown = p
		}
	}
	if unknown == nil || unknown.Status != StatusFailed || unknown.Username != "" {
		t.Fatalf("unmatched part = %+v", unknown)
	}
}

func TestDryRunJobErrorSkipsPart(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.d.setErr("owner", &infraclient.Error{Code: "DRY_RUN", Message: "DRY_RUN: never torn down"})
	rec, _ := f.m.Run(context.Background(), sub)
	if p := partBy(rec, ""); p.Status != StatusSkipped {
		t.Fatalf("server part = %+v", p)
	}
	if got := f.gov.kinds(); len(got) != 0 {
		t.Fatalf("notices = %v", got)
	}
}

func TestListFailureIsAnErrorNotAnEmptyTeardown(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.d.listed = errors.New("infra manager down")
	if _, err := f.m.Run(context.Background(), sub); err == nil {
		t.Fatal("want the list error")
	}
	if _, err := f.m.Get(sub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a failed listing must not write a record: %v", err)
	}
}

func TestVanishedDeploymentCountsAsDeleted(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-a", true)
	f.d.setErr("prov-a", tokenNeeded("expired"))
	f.m.Run(context.Background(), sub)
	// prov-a's VM is deleted by hand; the retry finds nothing left.
	f.d.mu.Lock()
	f.d.deps = nil
	f.d.mu.Unlock()
	rec, _ := f.m.Run(context.Background(), sub)
	if rec.Status != RecordDone || partBy(rec, "prov-a").Message != "terraform state already removed" {
		t.Fatalf("record = %+v", rec)
	}
}

func steps(store *vmsession.Store, token string) []string {
	snap, _ := store.Get(token)
	var out []string
	for _, e := range snap.Events {
		out = append(out, e.Step+"|"+e.Status+"|"+e.Message)
	}
	return out
}

func TestPanelEvents(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	f.addRun("data-provider", "prov-a", true)
	f.addRun("data-provider", "prov-b", true)
	f.d.setErr("prov-b", tokenNeeded("expired"))
	srv := f.store.CreateRun(vmsession.RunInfo{Username: "operator", Role: "user", SubmissionID: sub})
	provA := f.store.CreateRun(vmsession.RunInfo{Username: "prov-a", Role: "data-provider", SubmissionID: sub})
	provB := f.store.CreateRun(vmsession.RunInfo{Username: "prov-b", Role: "data-provider", SubmissionID: sub})
	other := f.store.CreateRun(vmsession.RunInfo{Username: "prov-a", Role: "data-provider", SubmissionID: "other"})

	f.m.Run(context.Background(), sub)

	got := strings.Join(steps(f.store, srv), "\n")
	for _, want := range []string{
		"Cleanup: server VM|running|Deleting token-vm in rg-user…",
		"Cleanup: server VM|ok|Deleted token-vm and its disk, network and IP in rg-user",
		"Cleanup: prov-a's VM|running|Deleting token-vm in rg-data-provider…",
		"Cleanup: prov-a's VM|ok|Deleted token-vm and its disk, network and IP in rg-data-provider",
		"Cleanup: prov-b's VM|running|Waiting for prov-b to paste a fresh Azure token",
		"Cleanup|error|2 of 3 VMs deleted — waiting on prov-b",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("server panel missing %q:\n%s", want, got)
		}
	}
	if last := steps(f.store, srv); !strings.HasPrefix(last[len(last)-1], "Cleanup|") {
		t.Errorf("summary is not last: %v", last)
	}
	a := strings.Join(steps(f.store, provA), "\n")
	if strings.Contains(a, "prov-b") || strings.Contains(a, "server VM") ||
		!strings.Contains(a, "Cleanup: your VM|ok|") || !strings.Contains(a, "Cleanup|done|Your VM was deleted") {
		t.Errorf("prov-a panel:\n%s", a)
	}
	b := strings.Join(steps(f.store, provB), "\n")
	if !strings.Contains(b, "Cleanup: your VM|running|Waiting for prov-b to paste a fresh Azure token") ||
		!strings.Contains(b, "Cleanup|error|") {
		t.Errorf("prov-b panel:\n%s", b)
	}
	if o := steps(f.store, other); len(o) != 0 {
		t.Errorf("another submission's panel got %v", o)
	}
	if snap, _ := f.store.Get(srv); snap.Status != "error" {
		t.Errorf("server run status = %s", snap.Status)
	}

	// Once everything is deleted the summary is done.
	f.d.setErr("prov-b", nil)
	f.m.Run(context.Background(), sub)
	s := steps(f.store, srv)
	if s[len(s)-1] != "Cleanup|done|All 3 VMs deleted" {
		t.Errorf("last server event = %q", s[len(s)-1])
	}
}

func TestNoPanelsWithoutRuns(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	rec, err := f.m.Run(context.Background(), sub) // the store has no runs for it
	if err != nil || rec.Status != RecordDone {
		t.Fatalf("%+v %v", rec, err)
	}
}

func TestPlanDeletesNothing(t *testing.T) {
	f := newFixture(t, false)
	f.addRun("user", "owner", true)
	parts, err := f.m.Plan(context.Background(), sub)
	if err != nil || len(parts) != 1 || !f.d.got[0].planOnly || len(parts[0].Summary) != 1 {
		t.Fatalf("%+v %v %+v", parts, err, f.d.got)
	}
	if len(f.d.deps) != 1 {
		t.Fatal("plan removed the VM")
	}
	if _, err := f.m.Get(sub); !errors.Is(err, ErrNotFound) {
		t.Fatalf("plan wrote a record: %v", err)
	}
}
