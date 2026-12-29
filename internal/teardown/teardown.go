// Package teardown deletes an FL session's VMs once the session is over:
// one destroy job per VM (the server VM and each provider's client VM), run
// by p3dx-infra-manager, which authenticates it like the VM's creation.
// Progress is kept per job in a record in the database (restart-safe).
package teardown

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/persist"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
)

// Part statuses.
const (
	StatusPending    = "pending"
	StatusDeleting   = "deleting"
	StatusDeleted    = "deleted"
	StatusNeedsToken = "needs_token"
	StatusFailed     = "failed"
	StatusSkipped    = "skipped"
)

// Record statuses.
const (
	RecordRunning    = "running"
	RecordDone       = "done"       // every part deleted
	RecordIncomplete = "incomplete" // some part needs a token or failed
	RecordSkipped    = "skipped"    // infra manager in dry-run mode: nothing torn down
)

// Part is one provisioning run's VM (one infra manager deployment).
type Part struct {
	Role          string   `json:"role"`
	Username      string   `json:"username"`
	StateKey      string   `json:"stateKey"`
	VMName        string   `json:"vmName,omitempty"`
	ResourceGroup string   `json:"resourceGroup,omitempty"`
	Status        string   `json:"status"`
	Message       string   `json:"message,omitempty"`
	Summary       []string `json:"summary,omitempty"` // terraform's destroy summary lines
	UpdatedAt     string   `json:"updatedAt"`
}

// Record is one job's teardown.
type Record struct {
	JobID     string  `json:"jobId"`
	Status    string  `json:"status"`
	Message   string  `json:"message,omitempty"`
	Parts     []*Part `json:"parts"`
	CreatedAt string  `json:"createdAt"`
	UpdatedAt string  `json:"updatedAt"`
}

var (
	// ErrNotFound: no teardown record for the job.
	ErrNotFound = errors.New("no teardown for this job")
	// ErrNoPending: the provider has no part waiting for a token or retry.
	ErrNoPending = errors.New("NO_PENDING_TEARDOWN")
)

// Infra is the infra manager side (*infraclient.Client): which VMs exist
// under a job's name, and destroy jobs.
type Infra interface {
	Health(ctx context.Context) (*infraclient.Health, error)
	ListDeployments(ctx context.Context, workload, name string) ([]infraclient.Deployment, error)
	Destroy(ctx context.Context, workload, name, stateKey string, planOnly bool) (string, error)
	Wait(ctx context.Context, infraJobID string, onEvent func(infraclient.Event)) (*infraclient.Job, error)
}

// Jobs is the saved jobs' side (*fljob.Store): the contract's providers, to
// tell whose a VM is that the infra manager lists without an owner.
type Jobs interface {
	ContractParties(ctx context.Context, jobID string) (*fljob.Parties, error)
}

// Database is where the records are kept.
type Database interface {
	// LoadTeardown returns the job's record, ErrNotFound if there is none.
	LoadTeardown(ctx context.Context, jobID string) (*Record, error)
	SaveTeardown(ctx context.Context, rec Record) error
	// UnfinishedTeardowns returns the records running or incomplete.
	UnfinishedTeardowns(ctx context.Context) ([]*Record, error)
}

// Options configure a Manager.
type Options struct {
	Database Database
	Infra    Infra
	Jobs     Jobs
	// Panels, if set, gets "Cleanup" events on the job's
	// provisioning panels (*vmsession.Store); see panels.go.
	Panels Panels
	// Progress, if set, gets one line per step.
	Progress func(line string)
}

// SetProgress sets Options.Progress (before any teardown starts).
func (m *Manager) SetProgress(f func(line string)) { m.o.Progress = f }

// Manager runs teardowns, one at a time per job.
type Manager struct {
	o Options

	// How long a destroy waits while the infra manager is still creating the
	// VM, since a failed session may still have one being created (0: it
	// fails at once), and how often it asks again (0: 5s). Set before any
	// teardown starts.
	BusyWait, BusyRetry time.Duration

	mu      sync.Mutex
	running map[string]*run // job -> in-flight run
	records map[string]*Record
	// unsaved is the newest state of each record not yet in the database.
	unsaved map[string]*Record
	saver   persist.Saver
}

type run struct{ again bool }

// New returns a Manager.
func New(o Options) *Manager {
	return &Manager{o: o, BusyWait: 10 * time.Minute, running: map[string]*run{}, records: map[string]*Record{},
		unsaved: map[string]*Record{}}
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// errRead: the database could not be asked for a record.
var errRead = errors.New("read teardown record")

// readRetry is how long a failed look at the database waits before the next.
const readRetry = time.Second

// load returns the job's record (in memory if a run holds it, or if it is not
// saved yet).
func (m *Manager) load(jobID string) (*Record, error) {
	m.mu.Lock()
	if rec, ok := m.records[jobID]; ok {
		m.mu.Unlock()
		return rec, nil
	}
	if rec, ok := m.unsaved[jobID]; ok {
		m.mu.Unlock()
		return clone(rec), nil
	}
	m.mu.Unlock()
	rec, err := m.o.Database.LoadTeardown(context.Background(), jobID)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w %s: %w", errRead, jobID, err)
	}
	// An empty id would list no VMs, and every part would pass for deleted.
	rec.JobID = jobID
	return rec, nil
}

// saveLocked notes rec's state to be saved (caller holds m.mu); flush writes it.
func (m *Manager) saveLocked(rec *Record) {
	rec.UpdatedAt = now()
	m.unsaved[rec.JobID] = clone(rec)
}

// flush writes the newest state of the job's record. A write that fails is
// tried again until it works.
func (m *Manager) flush(jobID string) {
	_ = m.saver.Save("teardown "+jobID, func() error {
		m.mu.Lock()
		rec := m.unsaved[jobID]
		m.mu.Unlock()
		if rec == nil {
			return nil
		}
		if err := m.o.Database.SaveTeardown(context.Background(), *rec); err != nil {
			return err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.unsaved[jobID] == rec {
			delete(m.unsaved, jobID)
		}
		return nil
	})
}

// Flush saves what could not be saved yet, until ctx ends.
func (m *Manager) Flush(ctx context.Context) int { return m.saver.Flush(ctx) }

// clone is a deep copy of rec.
func clone(rec *Record) *Record {
	b, _ := json.Marshal(rec)
	var out Record
	_ = json.Unmarshal(b, &out)
	return &out
}

// snapshot is a deep copy of rec, safe to hand out.
func (m *Manager) snapshot(rec *Record) *Record {
	if rec == nil {
		return &Record{Status: RecordRunning, Parts: []*Part{}}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return clone(rec)
}

// Get returns the job's teardown record (ErrNotFound if none).
func (m *Manager) Get(jobID string) (*Record, error) {
	rec, err := m.load(jobID)
	if err != nil {
		return nil, err
	}
	return m.snapshot(rec), nil
}

// discover merges the job's deployments, as the infra manager lists
// them, into rec. A part whose deployment is gone was deleted elsewhere.
func (m *Manager) discover(ctx context.Context, rec *Record) error {
	deps, err := m.o.Infra.ListDeployments(ctx, provisioning.Workload, provisioning.VMName(rec.JobID))
	if err != nil {
		return err
	}
	known := map[string]*Part{}
	for _, p := range rec.Parts {
		known[p.StateKey] = p
	}
	listed := map[string]bool{}
	var parties *fljob.Parties
	for _, d := range deps {
		listed[d.StateKey] = true
		p := known[d.StateKey]
		if p == nil {
			p = &Part{StateKey: d.StateKey, Status: StatusPending, UpdatedAt: now()}
			rec.Parts = append(rec.Parts, p)
			known[d.StateKey] = p
		} else if p.Status == StatusDeleted {
			// The VM came back (a new run for the same job).
			p.Status, p.Message, p.Summary = StatusPending, "", nil
		}
		p.Role, p.VMName, p.ResourceGroup = d.Role, d.VMName, d.ResourceGroup
		if d.Owner != "" {
			p.Username = d.Owner
		}
		if p.Role != "data-provider" || p.Username != "" {
			continue
		}
		// Listed without an owner (e.g. still being created): match its
		// instance key against the contract's providers.
		if parties == nil && m.o.Jobs != nil {
			c, cancel := context.WithTimeout(ctx, 15*time.Second)
			parties, _ = m.o.Jobs.ContractParties(c, rec.JobID)
			cancel()
		}
		if parties != nil {
			key := strings.TrimPrefix(d.StateKey, "data-provider-")
			for _, u := range parties.DataProviders {
				if provisioning.InstanceKey("data-provider", u) == key {
					p.Username = u
					break
				}
			}
		}
	}
	for _, p := range rec.Parts {
		if !listed[p.StateKey] && p.Status != StatusDeleted && p.Status != StatusSkipped {
			p.Status, p.Message, p.UpdatedAt = StatusDeleted, "terraform state already removed", now()
		}
	}
	sort.SliceStable(rec.Parts, func(i, j int) bool { return rec.Parts[i].StateKey < rec.Parts[j].StateKey })
	return nil
}

func retryable(status string) bool {
	switch status {
	case StatusPending, StatusDeleting, StatusNeedsToken, StatusFailed:
		return true
	}
	return false
}

// Start (re)starts the job's teardown in the background and returns
// its record: every part not yet deleted is tried (again). If a teardown
// is already running for it, it is run once more when that one ends.
func (m *Manager) Start(jobID string) (*Record, error) {
	m.mu.Lock()
	if r, ok := m.running[jobID]; ok {
		r.again = true
		rec := m.records[jobID]
		m.mu.Unlock()
		return m.snapshot(rec), nil
	}
	m.running[jobID] = &run{}
	m.mu.Unlock()

	rec, err := m.begin(context.Background(), jobID)
	if err != nil {
		m.mu.Lock()
		delete(m.running, jobID)
		m.mu.Unlock()
		return nil, err
	}
	snap := m.snapshot(rec)
	go m.loop(context.Background(), jobID, rec)
	return snap, nil
}

// Run tears the job's VMs down and waits for the result.
func (m *Manager) Run(ctx context.Context, jobID string) (*Record, error) {
	m.mu.Lock()
	if _, ok := m.running[jobID]; ok {
		m.mu.Unlock()
		return nil, errors.New("a teardown for this job is already running")
	}
	m.running[jobID] = &run{}
	m.mu.Unlock()
	rec, err := m.begin(ctx, jobID)
	if err != nil {
		m.mu.Lock()
		delete(m.running, jobID)
		m.mu.Unlock()
		return nil, err
	}
	m.loop(ctx, jobID, rec)
	return m.snapshot(rec), nil
}

// Running reports whether a teardown of the job is in progress.
func (m *Manager) Running(jobID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.running[jobID]
	return ok
}

// Unfinished returns the records that still have VMs to delete. It asks until
// the database answers; the error is ctx's.
func (m *Manager) Unfinished(ctx context.Context) ([]*Record, error) {
	saved, err := m.o.Database.UnfinishedTeardowns(ctx)
	for said := false; err != nil; saved, err = m.o.Database.UnfinishedTeardowns(ctx) {
		if !said {
			said = true
			log.Printf("[teardown] list unfinished teardowns, trying again: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(readRetry):
		}
	}
	// What is in memory is newer than what was saved.
	m.mu.Lock()
	defer m.mu.Unlock()
	newer := map[string]*Record{}
	for id, rec := range m.unsaved {
		newer[id] = rec
	}
	for id, rec := range m.records {
		newer[id] = rec
	}
	var out []*Record
	add := func(rec *Record) {
		if rec.JobID != "" && (rec.Status == RecordRunning || rec.Status == RecordIncomplete) {
			out = append(out, clone(rec))
		}
	}
	for _, rec := range saved {
		if newer[rec.JobID] == nil {
			add(rec)
		}
	}
	for _, rec := range newer {
		add(rec)
	}
	return out, nil
}

// Retry retries one provider's part if it needs a token or failed (flrun
// calls it once the provider pasted a fresh token). ErrNoPending otherwise.
func (m *Manager) Retry(jobID, username string) (*Record, error) {
	rec, err := m.load(jobID)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrNoPending
	}
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	found := false
	for _, p := range rec.Parts {
		if p.Role == "data-provider" && strings.EqualFold(p.Username, username) &&
			(p.Status == StatusNeedsToken || p.Status == StatusFailed) {
			found = true
		}
	}
	m.mu.Unlock()
	if !found {
		return nil, ErrNoPending
	}
	return m.Start(jobID)
}

// Resume restarts teardowns a restart interrupted (records still "running").
func (m *Manager) Resume() {
	unfinished, _ := m.Unfinished(context.Background())
	for _, rec := range unfinished {
		if rec.Status != RecordRunning {
			continue
		}
		log.Printf("[teardown] %s: resuming an interrupted teardown", rec.JobID)
		_, err := m.Start(rec.JobID)
		for errors.Is(err, errRead) {
			time.Sleep(readRetry)
			_, err = m.Start(rec.JobID)
		}
		if err != nil {
			log.Printf("[teardown] %s: resume: %v", rec.JobID, err)
		}
	}
}

// begin loads (or creates) the record, discovers parts and holds it in
// memory for the run.
func (m *Manager) begin(ctx context.Context, jobID string) (*Record, error) {
	rec, err := m.load(jobID)
	if errors.Is(err, ErrNotFound) {
		rec = &Record{JobID: jobID, CreatedAt: now()}
	} else if err != nil {
		return nil, err
	}
	if err := m.discover(ctx, rec); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.records[jobID] = rec
	m.mu.Unlock()
	return rec, nil
}

func (m *Manager) loop(ctx context.Context, jobID string, rec *Record) {
	defer func() {
		m.mu.Lock()
		delete(m.running, jobID)
		delete(m.records, jobID)
		m.mu.Unlock()
	}()
	for {
		m.once(ctx, rec)
		m.mu.Lock()
		r := m.running[jobID]
		again := r != nil && r.again
		if again {
			r.again = false
		}
		m.mu.Unlock()
		if !again {
			return
		}
		// On a copy: Get and Retry read rec while discover works.
		fresh := m.snapshot(rec)
		if err := m.discover(ctx, fresh); err != nil {
			log.Printf("[teardown] %s: list VMs: %v", jobID, err)
			continue
		}
		m.mu.Lock()
		*rec = *fresh
		m.mu.Unlock()
	}
}

// once runs every retryable part of rec concurrently, then settles the
// record's status.
func (m *Manager) once(ctx context.Context, rec *Record) {
	jobID := rec.JobID
	dryRun := m.dryRun(ctx)
	m.mu.Lock()
	if dryRun {
		for _, p := range rec.Parts {
			if p.Status != StatusDeleted {
				p.Status, p.Message, p.UpdatedAt = StatusSkipped, "dry-run mode: VMs are never torn down", now()
			}
		}
		rec.Status, rec.Message = RecordSkipped, "dry-run mode: nothing torn down"
		m.saveLocked(rec)
		m.mu.Unlock()
		m.flush(jobID)
		m.progress(rec.Message)
		m.panelSummary(jobID, "done", "Dry-run mode: the VMs are kept", nil)
		return
	}
	var todo []*Part
	for _, p := range rec.Parts {
		if retryable(p.Status) || p.Status == StatusSkipped {
			p.Status, p.Message, p.UpdatedAt = StatusPending, "", now()
			todo = append(todo, p)
		}
	}
	rec.Status, rec.Message = RecordRunning, ""
	m.saveLocked(rec)
	m.mu.Unlock()
	m.flush(jobID)

	if len(todo) > 0 {
		m.progress(fmt.Sprintf("Deleting %d VM(s) of job %s", len(todo), jobID))
	}
	var wg sync.WaitGroup
	for _, p := range todo {
		wg.Add(1)
		go func(p *Part) {
			defer wg.Done()
			m.part(ctx, rec, p)
		}(p)
	}
	wg.Wait()

	m.mu.Lock()
	deleted, total := 0, len(rec.Parts)
	var waiting []string
	for _, p := range rec.Parts {
		switch {
		case p.Status == StatusDeleted:
			deleted++
		case p.Role == "user":
			waiting = append(waiting, "the server VM")
		default:
			waiting = append(waiting, orUnknown(p.Username))
		}
	}
	if deleted == total {
		rec.Status = RecordDone
		rec.Message = fmt.Sprintf("%d VM(s) deleted", total)
		if total == 0 {
			rec.Message = "no VMs to delete"
		}
	} else {
		rec.Status = RecordIncomplete
		rec.Message = fmt.Sprintf("%d of %d VMs deleted — waiting on %s", deleted, total, strings.Join(waiting, ", "))
	}
	msg, status := rec.Message, rec.Status
	m.saveLocked(rec)
	m.mu.Unlock()
	m.flush(jobID)

	m.progress("Teardown " + status + ": " + msg)
	if status == RecordDone {
		m.panelSummary(jobID, "done", allDeletedMessage(total), todo)
	} else {
		m.panelSummary(jobID, "error", msg, todo)
	}
}

// dryRun reports whether the infra manager is in dry-run mode, where VMs are
// never torn down. An unreachable infra manager counts as not dry: the
// destroys then fail visibly and are retried.
func (m *Manager) dryRun(ctx context.Context) bool {
	h, err := m.o.Infra.Health(ctx)
	return err == nil && h.DryRun
}

// destroy runs one part's destroy (or, planOnly, `plan -destroy`) job and
// returns terraform's summary lines. A deployment that is already gone is
// no failure.
func (m *Manager) destroy(ctx context.Context, jobID string, p *Part, planOnly bool) ([]string, error) {
	every := m.BusyRetry
	if every <= 0 {
		every = 5 * time.Second
	}
	giveUp := time.Now().Add(m.BusyWait)
	for {
		infraJobID, err := m.o.Infra.Destroy(ctx, provisioning.Workload, provisioning.VMName(jobID), p.StateKey, planOnly)
		if errors.Is(err, infraclient.ErrNotFound) {
			return nil, nil
		}
		// The VM is still being created: ask again once that may be over.
		if errors.Is(err, infraclient.ErrBusy) && time.Now().Before(giveUp) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(every):
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		job, err := m.o.Infra.Wait(ctx, infraJobID, nil)
		var summary []string
		if job != nil {
			summary = job.Summary
		}
		return summary, err
	}
}

// part destroys one part's VM and records the outcome.
func (m *Manager) part(ctx context.Context, rec *Record, p *Part) {
	jobID := rec.JobID
	set := func(status, msg string, summary []string) {
		m.mu.Lock()
		p.Status, p.Message, p.UpdatedAt = status, msg, now()
		if summary != nil {
			p.Summary = summary
		}
		m.saveLocked(rec)
		m.mu.Unlock()
		m.flush(jobID)
	}
	where := orDefault(p.VMName, "the VM")
	if p.ResourceGroup != "" {
		where += " in " + p.ResourceGroup
	}
	if p.Role == "data-provider" && p.Username == "" {
		reason := "cannot tell which provider this VM (" + p.StateKey + ") belongs to; delete it by hand"
		set(StatusFailed, reason, nil)
		m.panelPart(jobID, p, "error", reason)
		return
	}
	set(StatusDeleting, "", nil)
	m.panelPart(jobID, p, "running", "Deleting "+where+"…")

	summary, err := m.destroy(ctx, jobID, p, false)
	switch {
	case err == nil:
		set(StatusDeleted, "", summary)
		m.panelPart(jobID, p, "ok", "Deleted "+orDefault(p.VMName, "the VM")+" and its disk, network and IP"+inGroup(p.ResourceGroup))
	case errors.Is(err, infraclient.ErrDryRun):
		set(StatusSkipped, "dry-run mode: VMs are never torn down", summary)
	case errors.Is(err, infraclient.ErrTokenNeeded) && p.Role == "data-provider":
		msg := strings.TrimPrefix(err.Error(), infraclient.CodeTokenNeeded+": ")
		set(StatusNeedsToken, msg, summary)
		m.panelPart(jobID, p, "running", "Waiting for "+p.Username+" to paste a fresh Azure token")
	default:
		// The infra manager's own text goes to the log only.
		reason := "It could not be deleted yet. The platform keeps trying by itself."
		set(StatusFailed, reason, summary)
		m.panelPart(jobID, p, "error", reason)
		log.Printf("[teardown] %s: %s: %v", jobID, p.StateKey, err)
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown provider"
	}
	return s
}

func (m *Manager) progress(line string) {
	if m.o.Progress != nil {
		m.o.Progress(line)
	}
}

// PlanPart is one part's `terraform plan -destroy` summary.
type PlanPart struct {
	Part    Part
	Summary []string
	Err     error
}

// Plan shows what tearing the job down would delete, deleting nothing
// and writing no record.
func (m *Manager) Plan(ctx context.Context, jobID string) ([]PlanPart, error) {
	rec := &Record{JobID: jobID}
	if err := m.discover(ctx, rec); err != nil {
		return nil, err
	}
	var out []PlanPart
	for _, p := range rec.Parts {
		pp := PlanPart{Part: *p}
		switch {
		case p.Status == StatusDeleted:
		case p.Role == "data-provider" && p.Username == "":
			pp.Err = errors.New("unknown provider for this VM")
		default:
			pp.Summary, pp.Err = m.destroy(ctx, jobID, p, true)
		}
		out = append(out, pp)
	}
	return out, nil
}
