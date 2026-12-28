// Package teardown deletes an FL session's VMs once the session is over:
// one destroy job per VM (the server VM and each provider's client VM), run
// by p3dx-infra-manager, which authenticates it like the VM's creation.
// Progress is kept per submission in a JSON record (restart-safe), and
// gov_layer is told when a provider must paste a fresh ARM token, and when
// parts or the whole session are deleted.
package teardown

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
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
	Role     string `json:"role"`
	Username string `json:"username"`
	StateKey string `json:"stateKey"`
	// StatePath is only read from records written before the infra manager.
	StatePath     string   `json:"statePath,omitempty"`
	VMName        string   `json:"vmName,omitempty"`
	ResourceGroup string   `json:"resourceGroup,omitempty"`
	Status        string   `json:"status"`
	Message       string   `json:"message,omitempty"`
	Summary       []string `json:"summary,omitempty"` // terraform's destroy summary lines
	UpdatedAt     string   `json:"updatedAt"`
}

// Record is one submission's teardown, persisted as <dir>/<submission>.json.
type Record struct {
	SubmissionID string  `json:"submissionId"`
	Status       string  `json:"status"`
	Message      string  `json:"message,omitempty"`
	Parts        []*Part `json:"parts"`
	CreatedAt    string  `json:"createdAt"`
	UpdatedAt    string  `json:"updatedAt"`
	// SessionNotified: gov_layer was told the whole session is deleted.
	SessionNotified bool `json:"sessionNotified,omitempty"`
}

var (
	// ErrNotFound: no teardown record for the submission.
	ErrNotFound = errors.New("no teardown for this submission")
	// ErrNoPending: the provider has no part waiting for a token or retry.
	ErrNoPending = errors.New("NO_PENDING_TEARDOWN")
)

// Infra is the infra manager side (*infraclient.Client): which VMs exist
// under a submission's name, and destroy jobs.
type Infra interface {
	Health(ctx context.Context) (*infraclient.Health, error)
	ListDeployments(ctx context.Context, workload, name string) ([]infraclient.Deployment, error)
	Destroy(ctx context.Context, workload, name, stateKey string, planOnly bool) (string, error)
	Wait(ctx context.Context, jobID string, onEvent func(infraclient.Event)) (*infraclient.Job, error)
}

// Gov is the gov_layer side (*govclient.Client): the contract's providers
// (to map an old run's state dir to its provider) and the notifications.
type Gov interface {
	ContractParties(ctx context.Context, submissionID string) (*govclient.Parties, error)
	TeardownNotify(ctx context.Context, n govclient.TeardownNotice) error
}

// Options configure a Manager.
type Options struct {
	StateDir string // where records live (TEARDOWN_STATE_DIR)
	Infra    Infra
	Gov      Gov
	// Panels, if set, gets "Cleanup" events on the submission's
	// provisioning panels (*vmsession.Store); see panels.go.
	Panels Panels
	// Progress, if set, gets one line per step (fl-teardown's output).
	Progress func(line string)
}

// SetProgress sets Options.Progress (before any teardown starts).
func (m *Manager) SetProgress(f func(line string)) { m.o.Progress = f }

// Manager runs teardowns, one at a time per submission.
type Manager struct {
	o Options

	// How long a destroy waits while the infra manager is still creating the
	// VM (0: it fails at once), and how often it asks again (0: 5s). Set
	// before any teardown starts.
	BusyWait, BusyRetry time.Duration
	// PlainReasons: what went wrong is said in plain words; the infra
	// manager's own text goes to the log only.
	PlainReasons bool

	mu      sync.Mutex
	running map[string]*run // submission -> in-flight run
	records map[string]*Record
	fileMu  sync.Mutex
}

type run struct{ again bool }

// New returns a Manager.
func New(o Options) *Manager {
	return &Manager{o: o, running: map[string]*run{}, records: map[string]*Record{}}
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.-]`)

func (m *Manager) path(submissionID string) string {
	return filepath.Join(m.o.StateDir, unsafeName.ReplaceAllString(submissionID, "_")+".json")
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// load returns the submission's record (in memory if a run holds it).
func (m *Manager) load(submissionID string) (*Record, error) {
	m.mu.Lock()
	if rec, ok := m.records[submissionID]; ok {
		m.mu.Unlock()
		return rec, nil
	}
	m.mu.Unlock()
	b, err := os.ReadFile(m.path(submissionID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("teardown record %s: %w", submissionID, err)
	}
	return &rec, nil
}

// save writes rec atomically (caller holds m.mu or owns rec).
func (m *Manager) save(rec *Record) {
	rec.UpdatedAt = now()
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		log.Printf("[teardown] %s: encode record: %v", rec.SubmissionID, err)
		return
	}
	m.fileMu.Lock()
	defer m.fileMu.Unlock()
	if err := os.MkdirAll(m.o.StateDir, 0o700); err != nil {
		log.Printf("[teardown] %s: %v", rec.SubmissionID, err)
		return
	}
	ignore := filepath.Join(m.o.StateDir, ".gitignore")
	if _, err := os.Stat(ignore); os.IsNotExist(err) {
		_ = os.WriteFile(ignore, []byte("*\n"), 0o600)
	}
	dst := m.path(rec.SubmissionID)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		err = os.Rename(tmp, dst)
		if err != nil {
			log.Printf("[teardown] %s: save record: %v", rec.SubmissionID, err)
		}
	} else {
		log.Printf("[teardown] %s: save record: %v", rec.SubmissionID, err)
	}
}

// snapshot is a deep copy of rec, safe to hand out.
func (m *Manager) snapshot(rec *Record) *Record {
	if rec == nil {
		return &Record{Status: RecordRunning, Parts: []*Part{}}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(rec)
	var out Record
	_ = json.Unmarshal(b, &out)
	return &out
}

// Get returns the submission's teardown record (ErrNotFound if none).
func (m *Manager) Get(submissionID string) (*Record, error) {
	rec, err := m.load(submissionID)
	if err != nil {
		return nil, err
	}
	return m.snapshot(rec), nil
}

// discover merges the submission's deployments, as the infra manager lists
// them, into rec. A part whose deployment is gone was deleted elsewhere.
func (m *Manager) discover(ctx context.Context, rec *Record) error {
	deps, err := m.o.Infra.ListDeployments(ctx, provisioning.Workload, provisioning.VMName(rec.SubmissionID, "", ""))
	if err != nil {
		return err
	}
	known := map[string]*Part{}
	for _, p := range rec.Parts {
		known[p.StateKey] = p
	}
	listed := map[string]bool{}
	var parties *govclient.Parties
	for _, d := range deps {
		listed[d.StateKey] = true
		p := known[d.StateKey]
		if p == nil {
			p = &Part{StateKey: d.StateKey, Status: StatusPending, UpdatedAt: now()}
			rec.Parts = append(rec.Parts, p)
			known[d.StateKey] = p
		} else if p.Status == StatusDeleted {
			// The VM came back (a new run for the same submission).
			p.Status, p.Message, p.Summary = StatusPending, "", nil
		}
		p.Role, p.VMName, p.ResourceGroup = d.Role, d.VMName, d.ResourceGroup
		if d.Owner != "" {
			p.Username = d.Owner
		}
		if p.Role != "data-provider" || p.Username != "" {
			continue
		}
		// An old run without run.json has no owner: match its instance key
		// against the contract's providers.
		if parties == nil && m.o.Gov != nil {
			c, cancel := context.WithTimeout(ctx, 15*time.Second)
			parties, _ = m.o.Gov.ContractParties(c, rec.SubmissionID)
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

// Start (re)starts the submission's teardown in the background and returns
// its record: every part not yet deleted is tried (again). If a teardown
// is already running for it, it is run once more when that one ends.
func (m *Manager) Start(submissionID string) (*Record, error) {
	m.mu.Lock()
	if r, ok := m.running[submissionID]; ok {
		r.again = true
		rec := m.records[submissionID]
		m.mu.Unlock()
		return m.snapshot(rec), nil
	}
	m.running[submissionID] = &run{}
	m.mu.Unlock()

	rec, err := m.begin(context.Background(), submissionID)
	if err != nil {
		m.mu.Lock()
		delete(m.running, submissionID)
		m.mu.Unlock()
		return nil, err
	}
	snap := m.snapshot(rec)
	go m.loop(context.Background(), submissionID, rec)
	return snap, nil
}

// Run tears the submission's VMs down and waits for the result (fl-teardown).
func (m *Manager) Run(ctx context.Context, submissionID string) (*Record, error) {
	m.mu.Lock()
	if _, ok := m.running[submissionID]; ok {
		m.mu.Unlock()
		return nil, errors.New("a teardown for this submission is already running")
	}
	m.running[submissionID] = &run{}
	m.mu.Unlock()
	rec, err := m.begin(ctx, submissionID)
	if err != nil {
		m.mu.Lock()
		delete(m.running, submissionID)
		m.mu.Unlock()
		return nil, err
	}
	m.loop(ctx, submissionID, rec)
	return m.snapshot(rec), nil
}

// Running reports whether a teardown of the submission is in progress.
func (m *Manager) Running(submissionID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.running[submissionID]
	return ok
}

// Unfinished returns the records that still have VMs to delete.
func (m *Manager) Unfinished() []*Record {
	var out []*Record
	entries, _ := os.ReadDir(m.o.StateDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.o.StateDir, e.Name()))
		if err != nil {
			continue
		}
		var rec Record
		if json.Unmarshal(b, &rec) != nil || rec.SubmissionID == "" {
			continue
		}
		if rec.Status == RecordRunning || rec.Status == RecordIncomplete {
			out = append(out, &rec)
		}
	}
	return out
}

// Retry retries one provider's part if it needs a token or failed (gov_layer
// calls it once the provider pasted a fresh token). ErrNoPending otherwise.
func (m *Manager) Retry(submissionID, username string) (*Record, error) {
	rec, err := m.load(submissionID)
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
	return m.Start(submissionID)
}

// Resume restarts teardowns a restart interrupted (records still "running").
func (m *Manager) Resume() {
	entries, _ := os.ReadDir(m.o.StateDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.o.StateDir, e.Name()))
		if err != nil {
			continue
		}
		var rec Record
		if json.Unmarshal(b, &rec) != nil || rec.Status != RecordRunning || rec.SubmissionID == "" {
			continue
		}
		log.Printf("[teardown] %s: resuming an interrupted teardown", rec.SubmissionID)
		if _, err := m.Start(rec.SubmissionID); err != nil {
			log.Printf("[teardown] %s: resume: %v", rec.SubmissionID, err)
		}
	}
}

// begin loads (or creates) the record, discovers parts and holds it in
// memory for the run.
func (m *Manager) begin(ctx context.Context, submissionID string) (*Record, error) {
	rec, err := m.load(submissionID)
	if errors.Is(err, ErrNotFound) {
		rec = &Record{SubmissionID: submissionID, CreatedAt: now()}
	} else if err != nil {
		return nil, err
	}
	if err := m.discover(ctx, rec); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.records[submissionID] = rec
	m.mu.Unlock()
	return rec, nil
}

func (m *Manager) loop(ctx context.Context, submissionID string, rec *Record) {
	defer func() {
		m.mu.Lock()
		delete(m.running, submissionID)
		delete(m.records, submissionID)
		m.mu.Unlock()
	}()
	for {
		m.once(ctx, rec)
		m.mu.Lock()
		r := m.running[submissionID]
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
			log.Printf("[teardown] %s: list VMs: %v", submissionID, err)
			continue
		}
		m.mu.Lock()
		*rec = *fresh
		m.mu.Unlock()
	}
}

// once runs every retryable part of rec concurrently, then settles the
// record's status and the session notification.
func (m *Manager) once(ctx context.Context, rec *Record) {
	sub := rec.SubmissionID
	dryRun := m.dryRun(ctx)
	m.mu.Lock()
	if dryRun {
		for _, p := range rec.Parts {
			if p.Status != StatusDeleted {
				p.Status, p.Message, p.UpdatedAt = StatusSkipped, "dry-run mode: VMs are never torn down", now()
			}
		}
		rec.Status, rec.Message = RecordSkipped, "dry-run mode: nothing torn down"
		m.save(rec)
		m.mu.Unlock()
		m.progress(rec.Message)
		m.panelSummary(sub, "done", "Dry-run mode: the VMs are kept", nil)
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
	m.save(rec)
	m.mu.Unlock()

	if len(todo) > 0 {
		m.progress(fmt.Sprintf("Deleting %d VM(s) of submission %s", len(todo), sub))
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
	notifySession := false
	if deleted == total {
		rec.Status = RecordDone
		rec.Message = fmt.Sprintf("%d VM(s) deleted", total)
		if total == 0 {
			rec.Message = "no VMs to delete"
		}
		notifySession = total > 0 && !rec.SessionNotified
		rec.SessionNotified = rec.SessionNotified || notifySession
	} else {
		rec.Status = RecordIncomplete
		rec.Message = fmt.Sprintf("%d of %d VMs deleted — waiting on %s", deleted, total, strings.Join(waiting, ", "))
	}
	msg, status := rec.Message, rec.Status
	m.save(rec)
	m.mu.Unlock()

	m.progress("Teardown " + status + ": " + msg)
	if status == RecordDone {
		m.panelSummary(sub, "done", allDeletedMessage(total), todo)
	} else {
		m.panelSummary(sub, "error", msg, todo)
	}
	if notifySession {
		m.notify(sub, "", govclient.TeardownSessionDone, msg)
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
func (m *Manager) destroy(ctx context.Context, sub string, p *Part, planOnly bool) ([]string, error) {
	every := m.BusyRetry
	if every <= 0 {
		every = 5 * time.Second
	}
	giveUp := time.Now().Add(m.BusyWait)
	for {
		id, err := m.o.Infra.Destroy(ctx, provisioning.Workload, provisioning.VMName(sub, "", ""), p.StateKey, planOnly)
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
		job, err := m.o.Infra.Wait(ctx, id, nil)
		var summary []string
		if job != nil {
			summary = job.Summary
		}
		return summary, err
	}
}

// part destroys one part's VM and records the outcome.
func (m *Manager) part(ctx context.Context, rec *Record, p *Part) {
	sub := rec.SubmissionID
	set := func(status, msg string, summary []string) {
		m.mu.Lock()
		p.Status, p.Message, p.UpdatedAt = status, msg, now()
		if summary != nil {
			p.Summary = summary
		}
		m.save(rec)
		m.mu.Unlock()
	}
	where := orDefault(p.VMName, "the VM")
	if p.ResourceGroup != "" {
		where += " in " + p.ResourceGroup
	}
	if p.Role == "data-provider" && p.Username == "" {
		reason := "cannot tell which provider this VM (" + p.StateKey + ") belongs to; delete it by hand"
		set(StatusFailed, reason, nil)
		m.panelPart(sub, p, "error", reason)
		return
	}
	set(StatusDeleting, "", nil)
	m.panelPart(sub, p, "running", "Deleting "+where+"…")

	summary, err := m.destroy(ctx, sub, p, false)
	notifyProvider := p.Role == "data-provider"
	switch {
	case err == nil:
		set(StatusDeleted, "", summary)
		m.panelPart(sub, p, "ok", "Deleted "+orDefault(p.VMName, "the VM")+" and its disk, network and IP"+inGroup(p.ResourceGroup))
		if notifyProvider {
			m.notify(sub, p.Username, govclient.TeardownDone, "Your FL client VM for this session was deleted.")
		}
	case errors.Is(err, infraclient.ErrDryRun):
		set(StatusSkipped, "dry-run mode: VMs are never torn down", summary)
	case errors.Is(err, infraclient.ErrTokenNeeded) && p.Role == "data-provider":
		msg := strings.TrimPrefix(err.Error(), infraclient.CodeTokenNeeded+": ")
		set(StatusNeedsToken, msg, summary)
		m.panelPart(sub, p, "running", "Waiting for "+p.Username+" to paste a fresh Azure token")
		m.notify(sub, p.Username, govclient.TeardownTokenNeeded,
			"Paste a fresh Azure token so your FL client VM can be deleted ("+msg+").")
	default:
		reason := shortReason(err)
		if m.PlainReasons {
			reason = "It could not be deleted yet. The platform keeps trying by itself."
		}
		set(StatusFailed, reason, summary)
		m.panelPart(sub, p, "error", reason)
		log.Printf("[teardown] %s: %s: %v", sub, p.StateKey, err)
		if notifyProvider {
			m.notify(sub, p.Username, govclient.TeardownFailed, "Your FL client VM could not be deleted: "+reason)
		}
		if p.Role == "user" {
			m.notify(sub, "", govclient.TeardownSessionFailed, "The session's server VM could not be deleted: "+reason)
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown provider"
	}
	return s
}

// shortReason keeps an error to one readable line for a notification.
func shortReason(err error) string {
	msg := err.Error()
	// terraform's own "Error: ..." line says more than the exit status.
	if i := strings.Index(msg, "Error: "); i >= 0 {
		msg = msg[i:]
	}
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	return msg
}

func (m *Manager) progress(line string) {
	if m.o.Progress != nil {
		m.o.Progress(line)
	}
}

// notify is best effort: errors are logged, never returned.
func (m *Manager) notify(sub, provider, kind, msg string) {
	if m.o.Gov == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := m.o.Gov.TeardownNotify(ctx, govclient.TeardownNotice{
		SubmissionID: sub, ProviderUsername: provider, Kind: kind, Message: msg,
	}); err != nil {
		log.Printf("[teardown] %s: notify gov_layer (%s, %q): %v", sub, kind, provider, err)
	}
}

// PlanPart is one part's `terraform plan -destroy` summary.
type PlanPart struct {
	Part    Part
	Summary []string
	Err     error
}

// Plan shows what tearing the submission down would delete, deleting nothing
// and writing no record.
func (m *Manager) Plan(ctx context.Context, submissionID string) ([]PlanPart, error) {
	rec := &Record{SubmissionID: submissionID}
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
			pp.Summary, pp.Err = m.destroy(ctx, submissionID, p, true)
		}
		out = append(out, pp)
	}
	return out, nil
}
