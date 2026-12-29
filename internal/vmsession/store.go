// Package vmsession is the relay for VM-provisioning progress, ported from
// p3dx-aaa/src/services/vmProvisioning.service.js. Backs the progress SSE
// stream and the runs list.
//
// A Store made with NewPersistentStore also keeps every run in the database,
// so a participant can reopen a run's progress panel days later and after an
// orchestrator restart. Secrets never enter a Session: the run's SSH private
// key stays in provisioning's memory only.
package vmsession

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/persist"
)

// DefaultRetention is how long a run is kept after its last change — long
// enough to reopen a finished FL run's panel well after the session.
const DefaultRetention = 30 * 24 * time.Hour

// Event is one reported provisioning step.
type Event struct {
	Step    string `json:"step"`
	Command string `json:"command,omitempty"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	At      string `json:"at"`
	// Round/MaxRounds: structured progress of a "Training round" event.
	Round     int `json:"round,omitempty"`
	MaxRounds int `json:"max_rounds,omitempty"`
}

// RunInfo describes a run when it is created.
type RunInfo struct {
	Username string
	Role     string
	JobID    string
	VMName   string
	// OutputOwner is the job's output owner on a server ("user") VM
	// run, who can list it even when it is not their own.
	OutputOwner string
}

// Session tracks one provisioning run; it is also the saved record.
type Session struct {
	// Token is kept in the record (encrypted) because the run is looked up by
	// it (the SSE stream, the runs list).
	Token       string    `json:"token,omitempty"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	JobID       string    `json:"jobId,omitempty"`
	VMName      string    `json:"vmName,omitempty"`
	OutputOwner string    `json:"outputOwner,omitempty"`
	Status      string    `json:"status"`
	VMReady     bool      `json:"vmReady"`
	Events      []Event   `json:"events"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`

	// Failed latches Status at "error", whatever is reported later.
	Failed bool `json:"failed,omitempty"`
	// rev counts changes: the SSE stream re-sends on any change (an event
	// replaced in place keeps len(Events)).
	rev uint64
}

// Database is where the runs are kept.
type Database interface {
	LoadRuns(ctx context.Context) ([]Session, error)
	SaveRun(ctx context.Context, run Session) error
	DeleteRun(ctx context.Context, token string) error
}

// Store is a thread-safe token -> Session map, optionally persisted.
type Store struct {
	mu        sync.Mutex
	sessions  map[string]*Session
	retention time.Duration

	db    Database // nil = memory only
	saver persist.Saver
	// keep names the jobs whose runs a restart does not end.
	keep []func(jobID string) bool
}

// NewStore returns a memory-only store (tests).
func NewStore() *Store {
	return &Store{sessions: make(map[string]*Session), retention: DefaultRetention}
}

// NewPersistentStore returns a store that keeps every run in db and loads the
// runs already there. A run that was still provisioning when the previous
// process stopped can never finish (its terraform child and SSH key died with
// it), so it is marked failed — unless keep says its job carries on (a queued
// job that is still waiting).
func NewPersistentStore(ctx context.Context, db Database, retention time.Duration, keep ...func(jobID string) bool) (*Store, error) {
	s := NewStore()
	s.keep = keep
	if retention > 0 {
		s.retention = retention
	}
	s.db = db
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// save keeps the run as it is now, or forgets it when it is gone. A save that
// fails is tried again until it works.
func (s *Store) save(token string) {
	if s.db == nil {
		return
	}
	sum := sha256.Sum256([]byte(token)) // the key is logged: not the token
	_ = s.saver.Save("run "+hex.EncodeToString(sum[:8]), func() error {
		s.mu.Lock()
		session, ok := s.sessions[token]
		var run Session
		if ok {
			run = *session
			run.Events = slices.Clone(session.Events)
		}
		s.mu.Unlock()
		if !ok {
			return s.db.DeleteRun(context.Background(), token)
		}
		return s.db.SaveRun(context.Background(), run)
	})
}

// Flush saves what could not be saved yet, until ctx ends.
func (s *Store) Flush(ctx context.Context) int { return s.saver.Flush(ctx) }

// CanAccess reports whether username may use the run's token for a
// sensitive action: it is their run, or a server VM run whose output they own.
func (s *Store) CanAccess(token, username string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.sessions[token]
	return ok && username != "" && (r.Username == username || (r.Role == "user" && r.OutputOwner == username))
}

func (s *Store) load(ctx context.Context) error {
	saved, err := s.db.LoadRuns(ctx)
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-s.retention)
	var changed []string // to be saved, or deleted
	s.mu.Lock()
	for _, session := range saved {
		token := session.Token
		if session.UpdatedAt.Before(cutoff) {
			changed = append(changed, token)
			continue
		}
		if session.Events == nil {
			session.Events = []Event{}
		}
		// A run that names a VM may die before its first event.
		if !session.VMReady && !s.kept(session.JobID) &&
			(session.Status == "running" || (session.Status == "idle" && session.VMName != "")) {
			// Not via appendLocked: that would latch VMReady, but this run
			// has no VM key to download — it died with the old process.
			session.Events = append(session.Events, Event{
				Step: "Provisioning failed", Status: "error", Message: "Orchestrator restarted",
				At: nowStamp(),
			})
			session.Status = "error"
			session.UpdatedAt = time.Now()
			changed = append(changed, token)
		}
		session.rev = 1
		s.sessions[token] = &session
	}
	s.mu.Unlock()
	for _, token := range changed {
		s.save(token)
	}
	return nil
}

func (s *Store) kept(jobID string) bool {
	return slices.ContainsFunc(s.keep, func(k func(string) bool) bool { return k(jobID) })
}

func nowStamp() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00") }

// dropExpiredLocked forgets runs untouched for longer than the retention and
// returns their tokens, for save to delete.
func (s *Store) dropExpiredLocked() (gone []string) {
	cutoff := time.Now().Add(-s.retention)
	for token, session := range s.sessions {
		if session.UpdatedAt.Before(cutoff) {
			delete(s.sessions, token)
			gone = append(gone, token)
		}
	}
	return gone
}

// CreateRun mints a run token carrying the run's job/VM details.
func (s *Store) CreateRun(info RunInfo) string {
	buf := make([]byte, 24)
	_, _ = rand.Read(buf)
	token := hex.EncodeToString(buf)
	now := time.Now()

	s.mu.Lock()
	gone := s.dropExpiredLocked()
	s.sessions[token] = &Session{
		Token:       token,
		Username:    info.Username,
		Role:        info.Role,
		JobID:       info.JobID,
		VMName:      info.VMName,
		OutputOwner: info.OutputOwner,
		Status:      "idle",
		Events:      []Event{},
		CreatedAt:   now,
		UpdatedAt:   now,
		rev:         1,
	}
	s.mu.Unlock()
	for _, old := range gone {
		s.save(old)
	}
	s.save(token)
	return token
}

// AppendEvent records one provisioning step. VMReady latches true the first
// time a run reaches "done" or "error" and never reverts, mirroring the Node
// version — flauto keeps appending further events (waiting for clients,
// starting the FL session) onto this same token afterward, and Status alone
// would flip back to "running" for those, hiding the SSH-key download button
// again; VMReady is what the panel keys that button's visibility on instead.
// Returns false if the token is unknown (e.g. expired).
func (s *Store) AppendEvent(token, step, command, status, message string) bool {
	return s.putEvent(token, Event{Step: step, Command: command, Status: status, Message: message}, false)
}

// Fail records an error the run stays failed after: the VM clean-up that
// follows reports "done", which must not make a failed session look complete.
func (s *Store) Fail(token, step, message string) bool {
	s.mu.Lock()
	if session, ok := s.sessions[token]; ok {
		session.Failed = true
	}
	s.mu.Unlock()
	return s.putEvent(token, Event{Step: step, Status: "error", Message: message}, false)
}

// ReplaceEvent records ev in place of the run's latest event with the same
// step (appending if there is none) — for progress that would otherwise
// flood the log, like one "Training round" event per round.
func (s *Store) ReplaceEvent(token string, ev Event) bool {
	return s.putEvent(token, ev, true)
}

func (s *Store) putEvent(token string, ev Event, replace bool) bool {
	s.mu.Lock()
	session, ok := s.sessions[token]
	if !ok {
		s.mu.Unlock()
		return false
	}
	ev.At = nowStamp()
	replaced := false
	if replace {
		for i := len(session.Events) - 1; i >= 0; i-- {
			if session.Events[i].Step == ev.Step {
				session.Events[i] = ev
				replaced = true
				break
			}
		}
	}
	if !replaced {
		session.Events = append(session.Events, ev)
	}
	switch ev.Status {
	case "error":
		session.Status = "error"
	case "done":
		session.Status = "done"
	default:
		session.Status = "running"
	}
	if ev.Status == "done" || ev.Status == "error" {
		session.VMReady = true
	}
	if session.Failed {
		session.Status = "error"
	}
	session.UpdatedAt = time.Now()
	session.rev++
	s.mu.Unlock()
	s.save(token)
	return true
}

// Snapshot is a read-only copy of a session's current state, safe to hold
// after the lock is released.
type Snapshot struct {
	Status  string
	VMReady bool
	Events  []Event
	Rev     uint64 // changes whenever the run does
}

// Get returns a snapshot of one specific run's session, identified by token.
func (s *Store) Get(token string) (Snapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[token]
	if !ok {
		return Snapshot{}, false
	}
	events := make([]Event, len(session.Events))
	copy(events, session.Events)
	return Snapshot{Status: session.Status, VMReady: session.VMReady, Events: events, Rev: session.rev}, true
}

// RunSummary is one run in a ListRuns result.
type RunSummary struct {
	Token     string    `json:"token"`
	Role      string    `json:"role"`
	JobID     string    `json:"jobId"`
	VMName    string    `json:"vmName"`
	Status    string    `json:"status"`
	VMReady   bool      `json:"vmReady"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ListRuns returns the runs username may reopen, newest first: their own,
// plus server ("user") VM runs started for a job they own the output
// of. jobID, if set, narrows to that job.
func (s *Store) ListRuns(username, jobID string) []RunSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []RunSummary{}
	if username == "" {
		return out
	}
	for token, r := range s.sessions {
		if r.Username != username && !(r.Role == "user" && r.OutputOwner == username) {
			continue
		}
		if jobID != "" && r.JobID != jobID {
			continue
		}
		out = append(out, RunSummary{Token: token, Role: r.Role, JobID: r.JobID, VMName: r.VMName,
			Status: r.Status, VMReady: r.VMReady, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Token < out[j].Token
	})
	return out
}

// RunRef names one run of a job.
type RunRef struct {
	Token    string
	Role     string
	Username string
}

// JobRuns returns the job's latest run per (role, username) —
// e.g. its server VM run and each provider's client VM run — so later
// phases (the VM teardown) can report on the panels that show them. Works
// after a restart for a persistent store.
func (s *Store) JobRuns(jobID string) []RunRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	if jobID == "" {
		return nil
	}
	type key struct{ role, user string }
	latest := map[key]*Session{}
	for _, r := range s.sessions {
		if r.JobID != jobID {
			continue
		}
		k := key{r.Role, strings.ToLower(r.Username)}
		if cur, ok := latest[k]; !ok || r.CreatedAt.After(cur.CreatedAt) {
			latest[k] = r
		}
	}
	out := make([]RunRef, 0, len(latest))
	for _, r := range latest {
		out = append(out, RunRef{Token: r.Token, Role: r.Role, Username: r.Username})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Token < out[j].Token })
	return out
}
