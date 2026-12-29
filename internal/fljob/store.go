package fljob

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/persist"
)

// How a job ended. "" means it has not.
const (
	ResultCompleted = "completed"
	ResultFailed    = "failed"
	ResultCancelled = "cancelled"
	ResultDropped   = "dropped" // gov_layer does not know the job
)

// Person is a party of the contract.
type Person struct {
	UserID string `json:"userId"`
	Name   string `json:"name"`
}

// Provider is a data provider, who also provides the machine.
type Provider struct {
	UserID string `json:"userId"`
	Name   string `json:"name"`
	// CredentialHash is the SHA-256 of the secret on their client VM.
	CredentialHash string `json:"credentialHash,omitempty"`
}

// Output is what a completed job reports.
type Output struct {
	Model    string   `json:"model"`
	Rounds   int      `json:"rounds"`
	Accuracy *float64 `json:"accuracy"`
	Loss     *float64 `json:"loss"`
}

// Job is one saved job. It holds no secret.
type Job struct {
	JobID        string             `json:"jobId"`
	ContractID   string             `json:"contractId"`
	ContractHash string             `json:"contractHash"`
	Purpose      string             `json:"purpose"`
	ValidUntil   time.Time          `json:"validUntil"`
	Consumer     Person             `json:"consumer"`
	Providers    []Provider         `json:"providers"`
	Settings     flauto.FLRunConfig `json:"settings"`
	// Problem: why this contract cannot be run.
	Problem    string    `json:"problem,omitempty"`
	Seq        int       `json:"seq"` // order of arrival
	ReceivedAt time.Time `json:"receivedAt"`

	// Started: past waiting, so VMs may exist.
	Started bool `json:"started,omitempty"`
	// Stopping: the session is being ended; its VMs get no more tokens.
	Stopping bool    `json:"stopping,omitempty"`
	Result   string  `json:"result,omitempty"`
	Message  string  `json:"message,omitempty"`
	Output   *Output `json:"output,omitempty"`
	// ReportPending: gov_layer has not yet answered the final report.
	ReportPending bool `json:"reportPending,omitempty"`
	// CleanupPending: VMs are not all deleted yet.
	CleanupPending  bool `json:"cleanupPending,omitempty"`
	TeardownStarted bool `json:"teardownStarted,omitempty"`
	// InfraJobs are the VM creations asked for.
	InfraJobs []string `json:"infraJobs,omitempty"`
	// TriedTokens: per provider, the expiry of the last token a deletion was
	// retried with.
	TriedTokens map[string]time.Time `json:"triedTokens,omitempty"`
}

// Ended reports whether the job is over.
func (j Job) Ended() bool { return j.Result != "" }

// Provider returns the provider with that user id, or nil.
func (j Job) Provider(userID string) *Provider {
	for i := range j.Providers {
		if j.Providers[i].UserID == userID {
			return &j.Providers[i]
		}
	}
	return nil
}

func (j Job) clone() Job {
	j.Providers = slices.Clone(j.Providers)
	j.InfraJobs = slices.Clone(j.InfraJobs)
	j.TriedTokens = maps.Clone(j.TriedTokens)
	if j.Output != nil {
		o := *j.Output
		j.Output = &o
	}
	return j
}

// ErrUnknownJob: no job with that id is saved.
var ErrUnknownJob = errors.New("unknown job")

// Database is where the jobs are kept.
type Database interface {
	LoadJobs(ctx context.Context) ([]Job, error)
	// SaveJob adds the job or replaces it, and has committed when it returns nil.
	SaveJob(ctx context.Context, j Job) error
}

// Store keeps the jobs, in memory and in the database. It is safe for
// concurrent use. mu is never held while the database is written.
type Store struct {
	db    Database
	saver persist.Saver
	add   sync.Mutex // one Add at a time

	mu   sync.Mutex
	jobs map[string]*Job
	seq  int
}

// Open loads the saved jobs.
func Open(ctx context.Context, db Database) (*Store, error) {
	saved, err := db.LoadJobs(ctx)
	if err != nil {
		return nil, err // a job silently missing would leave its VMs behind
	}
	s := &Store{db: db, jobs: map[string]*Job{}}
	for _, j := range saved {
		s.jobs[j.JobID] = &j
		s.seq = max(s.seq, j.Seq)
	}
	return s, nil
}

// Add saves a new job. Nothing is kept when it cannot be saved.
func (s *Store) Add(j Job) error {
	s.add.Lock()
	defer s.add.Unlock()
	s.mu.Lock()
	_, known := s.jobs[j.JobID]
	j = j.clone()
	j.Seq = s.seq + 1
	// Used up even if the save fails: it may have committed all the same.
	if !known {
		s.seq = j.Seq
	}
	s.mu.Unlock()
	if known {
		return fmt.Errorf("job %s is already saved", j.JobID)
	}
	if err := s.db.SaveJob(context.Background(), j); err != nil {
		return fmt.Errorf("save job %s: %w", j.JobID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs[j.JobID] = &j
	return nil
}

// Get returns a copy of the job.
func (s *Store) Get(jobID string) (Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return Job{}, false
	}
	return j.clone(), true
}

// Update changes a job and saves it. The change holds in memory even when
// saving it fails; the error says so, and it is saved again until it works.
func (s *Store) Update(jobID string, change func(*Job)) (Job, error) {
	s.mu.Lock()
	j, ok := s.jobs[jobID]
	if !ok {
		s.mu.Unlock()
		return Job{}, ErrUnknownJob
	}
	change(j)
	out := j.clone()
	s.mu.Unlock()
	return out, s.Save(jobID)
}

// Save saves the job as it is now.
func (s *Store) Save(jobID string) error {
	return s.saver.Save("job "+jobID, func() error {
		j, ok := s.Get(jobID)
		if !ok {
			return ErrUnknownJob
		}
		return s.db.SaveJob(context.Background(), j)
	})
}

// Flush saves what could not be saved yet, until ctx ends.
func (s *Store) Flush(ctx context.Context) int { return s.saver.Flush(ctx) }

// All returns every job, in order of arrival.
func (s *Store) All() []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Job, 0, len(s.jobs))
	for _, j := range s.jobs {
		out = append(out, j.clone())
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Seq < out[b].Seq })
	return out
}

// Active returns the job of the contract that has not ended.
func (s *Store) Active(contractID string) (Job, bool) {
	for _, j := range s.All() {
		if j.ContractID == contractID && !j.Ended() {
			return j, true
		}
	}
	return Job{}, false
}

// --- What the rest of the service asks about a job's contract ---

var (
	// ErrNoContract: there is no job, so no contract, with that id.
	ErrNoContract = errors.New("there is no contract for this job")
	// ErrContractExpired: the contract has reached its valid_until.
	ErrContractExpired = errors.New("contract has expired")
)

// Parties are the contract's signing parties, as far as authorization needs
// them: UserName is the session's output owner (the consumer), DataProviders
// the data providers' usernames.
type Parties struct {
	UserName      string
	DataProviders []string
}

// IsOwner reports whether username is the contract's output owner.
func (p *Parties) IsOwner(username string) bool {
	return username != "" && strings.EqualFold(p.UserName, username)
}

// ContractParties is who the job's contract names (teardown.Jobs).
func (s *Store) ContractParties(_ context.Context, jobID string) (*Parties, error) {
	j, ok := s.Get(jobID)
	if !ok {
		return nil, ErrNoContract
	}
	p := &Parties{UserName: j.Consumer.Name}
	for _, pr := range j.Providers {
		p.DataProviders = append(p.DataProviders, pr.Name)
	}
	return p, nil
}

// JobContract is flauto.FLConfigSource: the contract and training settings of
// a job that has not ended.
func (s *Store) JobContract(_ context.Context, jobID string) (*flauto.Contract, error) {
	j, ok := s.Get(jobID)
	if !ok || j.Ended() {
		return nil, fmt.Errorf("no active job %s", jobID)
	}
	settings := j.Settings
	return &flauto.Contract{ContractID: j.ContractID, FLConfig: &settings}, nil
}

// GatewayAuthorization is postapply.ContractGate. gov_layer verified the
// signatures before it queued the job.
func (s *Store) GatewayAuthorization(_ context.Context, jobID string, now time.Time) (*gatewayca.Authorization, error) {
	j, ok := s.Get(jobID)
	switch {
	case !ok:
		return nil, ErrNoContract
	case j.Ended() || j.Stopping:
		return nil, fmt.Errorf("job %s is over", jobID)
	case !now.Before(j.ValidUntil):
		return nil, fmt.Errorf("%w (contract %s)", ErrContractExpired, j.ContractID)
	}
	a := &gatewayca.Authorization{ContractID: j.ContractID, JobID: j.JobID, ValidUntil: j.ValidUntil}
	for _, p := range j.Providers {
		a.Parties = append(a.Parties, gatewayca.Party{ID: p.UserID, Name: p.Name})
	}
	return a, nil
}
