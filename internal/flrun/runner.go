// Package flrun runs the jobs taken from the queue, one at a time: wait for
// the providers' Azure access, create every VM, train, save the result, delete
// the VMs, and tell gov_layer how it went.
//
// Every job ends in one place (end), whatever went wrong.
package flrun

import (
	"context"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govjob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmcred"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// Provisioner creates one VM (*provisioning.Provisioner).
type Provisioner interface {
	RunAutoProvision(provisioning.RunAutoProvisionInput) error
}

// Infra is what the runner itself asks the infra manager (*infraclient.Client).
type Infra interface {
	Tokens(ctx context.Context, workload, group, owner string) ([]infraclient.Token, error)
	Wait(ctx context.Context, infraJobID string, onEvent func(infraclient.Event)) (*infraclient.Job, error)
}

// Waits are the runner's timings. New fills in the ones left zero.
type Waits struct {
	Token         time.Duration // how long to wait for Azure access (FL_TOKEN_WAIT, 2h)
	TokenPoll     time.Duration // 10s
	Report        time.Duration // heartbeat to gov_layer (FL_REPORT_INTERVAL, 2m)
	ReportRetry   time.Duration // 15s
	ReportTimeout time.Duration // 10s
	OutputRetry   time.Duration // between the three tries to save the result, 10s
	OutputStore   time.Duration // how long a result is kept trying while the database is away, 30m
	Cleanup       time.Duration // how often unfinished deletions are looked at, 10s
	Redelete      time.Duration // how long after a deletion that failed it is run again, 5m
	Creation      time.Duration // longest wait for a VM creation still running, 90m
	CreationRetry time.Duration // 5s
	Leftover      time.Duration // how often a running deletion is checked, 1s
	SaveRetry     time.Duration // between tries to save a job before its VMs are made, 2s
}

func (w *Waits) defaults() {
	for _, d := range []struct {
		wait *time.Duration
		def  time.Duration
	}{
		{&w.Token, 2 * time.Hour}, {&w.TokenPoll, 10 * time.Second}, {&w.Report, 2 * time.Minute},
		{&w.ReportRetry, 15 * time.Second}, {&w.ReportTimeout, 10 * time.Second}, {&w.OutputRetry, 10 * time.Second},
		{&w.Cleanup, 10 * time.Second}, {&w.Creation, 90 * time.Minute}, {&w.CreationRetry, 5 * time.Second},
		{&w.Leftover, time.Second}, {&w.Redelete, 5 * time.Minute}, {&w.SaveRetry, 2 * time.Second},
		{&w.OutputStore, 30 * time.Minute},
	} {
		if *d.wait <= 0 {
			*d.wait = d.def
		}
	}
}

// Options are what a Runner works with.
type Options struct {
	Jobs     *fljob.Store
	Runs     *vmsession.Store
	Flow     *flauto.Manager
	Prov     Provisioner
	Creds    *vmcred.Store
	Infra    Infra
	Teardown *teardown.Manager
	Gov      *govjob.Client
	Results  floutput.Database
}

// Runner runs the queued jobs. It is also flauto's Watcher.
type Runner struct {
	o     Options
	Waits Waits // set before Start

	root context.Context // cancelled by Close: the process is stopping
	stop context.CancelFunc
	wg   sync.WaitGroup

	accept sync.Mutex // one message at a time
	send   sync.Mutex // one final report at a time
	kick   chan struct{}

	mu       sync.Mutex
	queue    []*session // in order of arrival; the first has the turn
	sessions map[string]*session
	needs    map[string]map[string]string // job -> provider name -> what they must do
}

// session is one job that has not ended, and its goroutine.
type session struct {
	id          string
	interrupted bool // a restart caught it with VMs possibly there
	ctx         context.Context
	cancel      context.CancelCauseFunc // stops everything done for the job
	turn        chan struct{}           // closed when it is this job's turn
	ended       chan error              // from flauto
	creating    sync.WaitGroup          // VM creations
	reporter    *govjob.Reporter        // guarded by Runner.mu
}

// New returns a Runner. Set Waits, then call Start.
func New(o Options, waits Waits) *Runner {
	waits.defaults()
	ctx, cancel := context.WithCancel(context.Background())
	return &Runner{
		o: o, Waits: waits, root: ctx, stop: cancel, kick: make(chan struct{}, 1),
		sessions: map[string]*session{}, needs: map[string]map[string]string{},
	}
}

// Start takes up the saved jobs: a job still waiting carries on, one that had
// got further (or was being ended) fails and has its VMs deleted, and for ended
// ones only unsent reports and unfinished deletions are left.
func (r *Runner) Start() {
	var waiting []string
	for _, j := range r.o.Jobs.All() {
		if j.Ended() {
			continue
		}
		r.ensureRuns(j)
		// Stopping: it was being ended when the process stopped, and its VMs
		// get nothing more, so it cannot carry on.
		if !j.Started && !j.Stopping {
			waiting = append(waiting, j.JobID)
			continue
		}
		log.Printf("[fl-run] %s: interrupted by a restart", j.JobID)
		r.enqueue(j.JobID, true) // first: its VMs go before anything new starts
	}
	for _, id := range waiting {
		log.Printf("[fl-run] %s: still waiting, carrying on", id)
		r.enqueue(id, false)
	}
	r.wg.Add(2)
	go r.reportLoop()
	go r.cleanupLoop()
}

// Close stops the runner without ending any job, as a process stop does.
func (r *Runner) Close() {
	r.stop()
	r.wg.Wait()
}

// Accept saves the job in a queue message and starts on it. A nil return means
// the message can be acknowledged; an error wrapping fljob.ErrUnreadable that
// it can never be used.
func (r *Runner) Accept(body []byte, messageID string) error {
	job, err := fljob.Parse(body, messageID, time.Now())
	if err != nil {
		return err
	}
	r.accept.Lock()
	defer r.accept.Unlock()
	if _, ok := r.o.Jobs.Get(job.JobID); ok {
		log.Printf("[fl-run] %s: already taken, ignoring the message", job.JobID)
		return nil
	}
	if job.Problem != "" {
		job.Result, job.Message = fljob.ResultFailed, job.Problem
	} else if other, ok := r.o.Jobs.Active(job.ContractID); ok {
		log.Printf("[fl-run] %s: contract %s already has job %s", job.JobID, job.ContractID, other.JobID)
		job.Result, job.Message = fljob.ResultCancelled, "A session for this contract is already running."
	}
	job.ReportPending = job.Result != ""
	if err := r.o.Jobs.Add(*job); err != nil {
		return err
	}
	log.Printf("[fl-run] %s: accepted (contract %s, %d data providers)", job.JobID, job.ContractID, len(job.Providers))
	r.ensureRuns(*job)
	if job.Ended() {
		r.failAll(job.JobID, stepStarting, job.Message)
		r.wakeReports()
		return nil
	}
	r.enqueue(job.JobID, false)
	return nil
}

// Needs is what the provider username must still do for the job, "" for
// nothing.
func (r *Runner) Needs(jobID, username string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.needs[jobID][strings.ToLower(username)]
}

func (r *Runner) setNeeds(jobID string, providers []string, message string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(providers) == 0 {
		delete(r.needs, jobID)
		return
	}
	m := map[string]string{}
	for _, p := range providers {
		m[strings.ToLower(p)] = message
	}
	r.needs[jobID] = m
}

// --- the queue ---

func (r *Runner) enqueue(id string, interrupted bool) {
	ctx, cancel := context.WithCancelCause(r.root)
	s := &session{id: id, interrupted: interrupted, ctx: ctx, cancel: cancel,
		turn: make(chan struct{}), ended: make(chan error, 1)}
	r.mu.Lock()
	r.sessions[id] = s
	r.queue = append(r.queue, s)
	if len(r.queue) == 1 {
		close(s.turn)
	}
	r.mu.Unlock()
	r.wg.Add(1)
	go r.run(s)
}

// leave gives the turn to the next job.
func (r *Runner) leave(s *session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.Index(r.queue, s)
	r.queue = slices.Delete(r.queue, i, i+1)
	if i == 0 && len(r.queue) > 0 {
		close(r.queue[0].turn)
	}
	delete(r.sessions, s.id)
}

func (r *Runner) session(id string) *session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[id]
}

func (r *Runner) progress(id, message string) {
	r.mu.Lock()
	var rep *govjob.Reporter
	if s := r.sessions[id]; s != nil {
		rep = s.reporter
	}
	r.mu.Unlock()
	if rep != nil {
		rep.Progress(message)
	}
}

// --- the panels ---

// The panels' steps the UI already groups; see its fl-provisioning.
const (
	stepStarting = "Starting"
	stepAccess   = "Azure access"
	stepClients  = "Waiting for clients"
	stepTraining = "FL session"
	stepOutput   = "Collecting output"
	stepFailed   = "Provisioning failed" // the UI pins it on the step in progress
)

// ensureRuns creates the job's progress panels: the server run (the
// consumer's) and one per provider. Existing ones are kept.
func (r *Runner) ensureRuns(j fljob.Job) {
	have := map[string]bool{}
	for _, run := range r.o.Runs.JobRuns(j.JobID) {
		have[run.Role+"/"+strings.ToLower(run.Username)] = true
	}
	create := func(role, username, outputOwner string) {
		if username == "" || have[role+"/"+strings.ToLower(username)] {
			return
		}
		r.o.Runs.CreateRun(vmsession.RunInfo{
			Username: username, Role: role, JobID: j.JobID,
			VMName: provisioning.VMName(j.JobID), OutputOwner: outputOwner,
		})
	}
	create("user", j.Consumer.Name, j.Consumer.Name)
	for _, p := range j.Providers {
		create("data-provider", p.Name, "")
	}
}

// runToken is the panel of one of the job's runs.
func (r *Runner) runToken(jobID, role, username string) string {
	for _, run := range r.o.Runs.JobRuns(jobID) {
		if run.Role == role && strings.EqualFold(run.Username, username) {
			return run.Token
		}
	}
	return ""
}

func (r *Runner) emitAll(jobID, step, status, message string) {
	for _, run := range r.o.Runs.JobRuns(jobID) {
		r.o.Runs.AppendEvent(run.Token, step, "", status, message)
	}
}

// failAll tells every panel the session is over and did not succeed.
func (r *Runner) failAll(jobID, step, message string) {
	for _, run := range r.o.Runs.JobRuns(jobID) {
		r.o.Runs.Fail(run.Token, step, message)
	}
}

// --- flauto.Watcher ---

// Clients reports how many data providers have connected.
func (r *Runner) Clients(jobID string, connected, expected int) {
	r.progress(jobID, connecting(connected, expected))
}

// Round reports the training's progress.
func (r *Runner) Round(jobID string, round, maxRounds int) {
	r.progress(jobID, training(round, maxRounds))
}

// Ended reports that the training is over (err nil: it finished).
func (r *Runner) Ended(jobID string, err error) {
	if s := r.session(jobID); s != nil {
		select {
		case s.ended <- err:
		default:
		}
	}
}
