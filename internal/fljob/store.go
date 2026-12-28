package fljob

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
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
	JobID        string                `json:"jobId"`
	ContractID   string                `json:"contractId"`
	ContractHash string                `json:"contractHash"`
	Purpose      string                `json:"purpose"`
	ValidUntil   time.Time             `json:"validUntil"`
	Consumer     Person                `json:"consumer"`
	Providers    []Provider            `json:"providers"`
	Settings     govclient.FLRunConfig `json:"settings"`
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

// Store keeps the jobs, one JSON file each. It is safe for concurrent use.
type Store struct {
	dir string

	mu   sync.Mutex
	jobs map[string]*Job
	seq  int
}

// Open loads the jobs saved under dir (created 0700 and kept out of git).
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ignore := filepath.Join(dir, ".gitignore")
	if _, err := os.Stat(ignore); errors.Is(err, fs.ErrNotExist) {
		_ = os.WriteFile(ignore, []byte("*\n"), 0o600)
	}
	files, err := filepath.Glob(filepath.Join(dir, "job-*.json"))
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, jobs: map[string]*Job{}}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err // a job silently missing would leave its VMs behind
		}
		var j Job
		if err := json.Unmarshal(b, &j); err != nil || j.JobID+".json" != filepath.Base(f) {
			log.Printf("[fl-jobs] skipping %s: not a saved job", f)
			continue
		}
		s.jobs[j.JobID] = &j
		s.seq = max(s.seq, j.Seq)
	}
	return s, nil
}

func (s *Store) write(j *Job) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "."+j.JobID+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync() // the message is acknowledged once this is on disk
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir, j.JobID+".json"))
}

// Add saves a new job. Nothing is kept when it cannot be written.
func (s *Store) Add(j Job) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.jobs[j.JobID]; ok {
		return fmt.Errorf("job %s is already saved", j.JobID)
	}
	j = j.clone()
	j.Seq = s.seq + 1
	if err := s.write(&j); err != nil {
		return fmt.Errorf("save job %s: %w", j.JobID, err)
	}
	s.seq = j.Seq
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
// writing it fails; the error says so.
func (s *Store) Update(jobID string, change func(*Job)) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[jobID]
	if !ok {
		return Job{}, ErrUnknownJob
	}
	change(j)
	err := s.write(j)
	if err != nil {
		log.Printf("[fl-jobs] %s: could not save: %v", jobID, err)
	}
	return j.clone(), err
}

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

// --- What gov_layer answers in the other mode, from the saved job. ---

// ContractParties is httpapi.ContractSource and teardown.Gov.
func (s *Store) ContractParties(_ context.Context, submissionID string) (*govclient.Parties, error) {
	j, ok := s.Get(submissionID)
	if !ok {
		return nil, govclient.ErrNoContract
	}
	p := &govclient.Parties{UserName: j.Consumer.Name}
	for _, pr := range j.Providers {
		p.DataProviders = append(p.DataProviders, pr.Name)
	}
	return p, nil
}

// ContractByProject is flauto.FLConfigSource: in queue mode a session's
// project is its contract, and the job is the contract's active one.
func (s *Store) ContractByProject(_ context.Context, projectID string) (*govclient.Contract, error) {
	j, ok := s.Active(projectID)
	if !ok {
		return nil, fmt.Errorf("no active job for contract %s", projectID)
	}
	settings := j.Settings
	return &govclient.Contract{ProjectID: j.ContractID, ContractID: j.ContractID, SessionID: j.JobID, FLConfig: &settings}, nil
}

// GatewayAuthorization is postapply.ContractGate. gov_layer verified the
// signatures before it queued the job.
func (s *Store) GatewayAuthorization(_ context.Context, submissionID string, now time.Time) (*gatewayca.Authorization, error) {
	j, ok := s.Get(submissionID)
	switch {
	case !ok:
		return nil, govclient.ErrNoContract
	case j.Ended() || j.Stopping:
		return nil, fmt.Errorf("job %s is over", submissionID)
	case !now.Before(j.ValidUntil):
		return nil, fmt.Errorf("%w (contract %s)", govclient.ErrContractExpired, j.ContractID)
	}
	a := &gatewayca.Authorization{
		ContractID: j.ContractID, ProjectID: j.ContractID, JobID: j.JobID,
		SubmissionID: j.JobID, ValidUntil: j.ValidUntil,
	}
	for _, p := range j.Providers {
		a.Parties = append(a.Parties, gatewayca.Party{ID: p.UserID, Name: p.Name})
	}
	return a, nil
}

// TeardownNotify is teardown.Gov: gov_layer has no such notice; the runs
// carry what a person must do (needs).
func (s *Store) TeardownNotify(_ context.Context, n govclient.TeardownNotice) error {
	log.Printf("[fl-jobs] %s: teardown %s %s", n.SubmissionID, n.Kind, n.ProviderUsername)
	return nil
}
