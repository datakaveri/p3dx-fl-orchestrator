package flrun

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govjob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gwtoken"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmcred"
)

// tokenMargin is how long every provider's Azure token must still last for the
// VMs to be created.
const tokenMargin = 15 * time.Minute

// What gov_layer is told the job is doing.
const (
	gettingReady   = "Getting ready"
	waitingTurn    = "Waiting for another session to finish"
	clearing       = "Cleaning up machines from an earlier session"
	settingUp      = "Setting up the machines"
	stoppingNow    = "Stopping the session"
	savingResult   = "Saving the result"
	startTraining  = "Starting the training"
	checkingAccess = "Checking Azure access"
)

func connecting(connected, expected int) string {
	return fmt.Sprintf("Connecting the data providers (%d of %d)", connected, expected)
}

func training(round, maxRounds int) string {
	if round <= 0 {
		return startTraining
	}
	return fmt.Sprintf("Training: round %d of %d", round, maxRounds)
}

// What ends a session besides a failure of its own.
var (
	errContractEnded = errors.New("the contract ended")
	errRestarted     = errors.New("the service restarted")
)

// failure is a job that went wrong: the panel step it happened in and what to
// tell people. The message never carries details; those go to the log.
type failure struct{ step, message string }

func (f *failure) Error() string { return f.message }

// run is one job's goroutine, from its acceptance to its end.
func (r *Runner) run(s *session) {
	defer r.wg.Done()
	defer r.leave(s)
	defer s.cancel(nil)
	if s.interrupted {
		select {
		case <-s.turn:
		case <-s.ctx.Done():
		}
		r.end(s, nil, errRestarted)
		return
	}
	job, _ := r.o.Jobs.Get(s.id)
	ctx, cancel := context.WithDeadlineCause(s.ctx, job.ValidUntil, errContractEnded)
	defer cancel()

	turn := false
	select {
	case <-s.turn:
		turn = true
	default:
	}
	message := gettingReady
	if !turn {
		message = waitingTurn
	}

	send, done := context.WithTimeout(s.ctx, r.Waits.ReportTimeout)
	stop, err := r.o.Gov.Send(send, s.id, govjob.Report{Status: govjob.Running, Message: message})
	done()
	switch {
	case errors.Is(err, govjob.ErrNotFound), errors.Is(err, govjob.ErrEnded):
		r.end(s, nil, err)
		return
	case stop:
		r.end(s, nil, govjob.ErrStop)
		return
	case err != nil:
		log.Printf("[fl-run] %s: could not report, carrying on: %v", s.id, err)
	}
	reporter := govjob.NewReporter(r.o.Gov, s.id, message, err == nil,
		r.Waits.Report, r.Waits.ReportRetry, r.Waits.ReportTimeout, func(e error) { s.cancel(e) })
	defer reporter.Close()
	r.mu.Lock()
	s.reporter = reporter
	r.mu.Unlock()

	if !turn {
		r.emitAll(s.id, stepStarting, "running", waitingTurn)
		select {
		case <-s.turn:
			reporter.Progress(gettingReady)
		case <-ctx.Done():
			r.end(s, nil, context.Cause(ctx))
			return
		}
	}
	out, err := r.work(ctx, s)
	r.end(s, out, err)
}

// work is the job while nothing has gone wrong.
func (r *Runner) work(ctx context.Context, s *session) (*fljob.Output, error) {
	for _, step := range []func(context.Context, *session) error{
		r.waitForAccess, r.clearLeftovers, r.createMachines, r.train,
	} {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		if err := step(ctx, s); err != nil {
			return nil, err
		}
	}
	// The training is done: the contract's end no longer matters, a
	// withdrawal still does.
	return r.saveResult(s.ctx, s)
}

// end settles a job: the one place every outcome goes through.
func (r *Runner) end(s *session, out *fljob.Output, err error) {
	if r.root.Err() != nil {
		// The process is stopping: the saved job says where it stood.
		r.o.Flow.Abort(s.id)
		return
	}
	job, _ := r.o.Jobs.Get(s.id)
	if err != nil && context.Cause(s.ctx) != nil {
		err = context.Cause(s.ctx) // a stop explains whatever else failed
	}

	result, step, message, report := fljob.ResultFailed, stepFailed, "", true
	var f *failure
	switch {
	case err == nil:
		result, message = fljob.ResultCompleted, "The session finished."
	case errors.Is(err, govjob.ErrStop):
		result, message = fljob.ResultCancelled, "The contract was withdrawn, so the session was stopped."
	case errors.Is(err, govjob.ErrEnded):
		result, message, report = fljob.ResultCancelled, "This session has already ended.", false
	case errors.Is(err, govjob.ErrNotFound):
		result, message, report = fljob.ResultDropped, "This session is no longer known. Please start it again.", false
	case errors.Is(err, errContractEnded) && job.Started:
		message = "The contract ended before training finished."
	case errors.Is(err, errContractEnded):
		message = "The contract ended before the session could start."
	case errors.Is(err, errRestarted):
		message = "The FL service restarted during the session. Please start it again."
	case errors.As(err, &f):
		step, message = f.step, f.message
	default:
		message = "Something went wrong during the session. Please start it again."
	}
	if err != nil {
		log.Printf("[fl-run] %s: %s: %v", s.id, result, err)
		r.abort(s, job, err, message)
		if r.root.Err() != nil {
			return
		}
		r.failAll(s.id, step, message)
	}
	r.setNeeds(s.id, nil, "")
	r.mu.Lock()
	reporter := s.reporter
	r.mu.Unlock()
	if reporter != nil {
		reporter.Close() // no progress report may follow the final one
	}
	job, _ = r.o.Jobs.Update(s.id, func(j *fljob.Job) {
		j.Result, j.Message, j.Output = result, message, out
		j.ReportPending = report
		j.CleanupPending = j.Started
	})
	r.o.Flow.Abort(s.id) // nothing of the session stays running
	log.Printf("[fl-run] %s: %s", s.id, result)
	r.sendFinal(s.id)
	r.o.Flow.DropOwnerAccess(s.id)
	if job.Started {
		r.startTeardown(s.id)
	}
}

// abort stops everything running for a job and waits until no VM is still
// being created, so that all of them can be deleted.
func (r *Runner) abort(s *session, job fljob.Job, cause error, message string) {
	_, _ = r.o.Jobs.Update(s.id, func(j *fljob.Job) { j.Stopping = true }) // no more tokens for its VMs
	s.cancel(cause)
	// Client runs waiting for the server VM, polling and execute_command.
	r.o.Flow.Abort(s.id)
	if job.Started {
		r.progress(s.id, stoppingNow+": "+message) // the wait below can take minutes
	}
	s.creating.Wait()
	r.waitCreations(s.id)
}

// waitCreations waits for the infra manager jobs of the job's VMs, also those
// a restart or a lost connection left behind.
func (r *Runner) waitCreations(id string) {
	job, _ := r.o.Jobs.Get(id)
	ctx, cancel := context.WithTimeout(r.root, r.Waits.Creation)
	defer cancel()
	for _, infraJob := range job.InfraJobs {
		for {
			done, err := r.o.Infra.Wait(ctx, infraJob, nil)
			if done != nil || errors.Is(err, infraclient.ErrJobNotFound) {
				break
			}
			select {
			case <-ctx.Done():
				log.Printf("[fl-run] %s: gave up waiting for VM creation %s: %v", id, infraJob, err)
				return
			case <-time.After(r.Waits.CreationRetry):
			}
		}
	}
}

// --- the steps ---

// waitForAccess waits until every provider's Azure token lasts long enough.
func (r *Runner) waitForAccess(ctx context.Context, s *session) error {
	job, _ := r.o.Jobs.Get(s.id)
	deadline := time.Now().Add(r.Waits.Token)
	said := ""
	defer r.setNeeds(s.id, nil, "")
	for {
		missing, err := r.missingAccess(ctx, job)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		message := checkingAccess
		switch {
		case err != nil:
			log.Printf("[fl-run] %s: check Azure access: %v", s.id, err)
		case len(missing) == 0:
			if said != "" {
				r.emitAll(s.id, stepAccess, "ok", "Azure access is ready")
			}
			return nil
		default:
			message = "Waiting for " + names(missing) + " to renew their Azure access"
			r.setNeeds(s.id, missing, "The session is waiting for your Azure access. Please renew it so the session can start.")
		}
		if message != said {
			said = message
			r.emitAll(s.id, stepAccess, "running", message)
			r.progress(s.id, message)
		}
		if !time.Now().Before(deadline) {
			if err != nil {
				return &failure{stepAccess, "Azure access could not be checked, so the session was not started. Please try again later."}
			}
			return &failure{stepAccess, "Azure access from " + names(missing) +
				" did not arrive in time, so the session was not started. Ask them to renew it, then start the session again."}
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(r.Waits.TokenPoll):
		}
	}
}

func (r *Runner) missingAccess(ctx context.Context, job fljob.Job) ([]string, error) {
	tokens, err := r.o.Infra.Tokens(ctx, provisioning.Workload, job.ContractID, "")
	if err != nil {
		return nil, err
	}
	enough := time.Now().Add(tokenMargin)
	var missing []string
	for _, p := range job.Providers {
		if !slices.ContainsFunc(tokens, func(t infraclient.Token) bool {
			return t.Group == job.ContractID && strings.EqualFold(t.Owner, p.Name) && t.ExpiresAt.After(enough)
		}) {
			missing = append(missing, p.Name)
		}
	}
	return missing, nil
}

// clearLeftovers deletes VMs of earlier sessions that are in the way: the
// server VM's and these providers'.
func (r *Runner) clearLeftovers(ctx context.Context, s *session) error {
	job, _ := r.o.Jobs.Get(s.id)
	inTheWay := func(rec *teardown.Record) (parts []*teardown.Part) {
		for _, p := range rec.Parts {
			if p.Status == teardown.StatusDeleted || p.Status == teardown.StatusSkipped {
				continue
			}
			if p.Role == "user" || slices.ContainsFunc(job.Providers, func(pr fljob.Provider) bool {
				return strings.EqualFold(pr.Name, p.Username)
			}) {
				parts = append(parts, p)
			}
		}
		return parts
	}
	earlier := map[string]bool{}
	unfinished, err := r.o.Teardown.Unfinished(ctx)
	if err != nil {
		return context.Cause(ctx)
	}
	for _, rec := range unfinished {
		if len(inTheWay(rec)) > 0 {
			earlier[rec.JobID] = true
		}
	}
	for _, j := range r.o.Jobs.All() {
		if j.Ended() && j.CleanupPending {
			earlier[j.JobID] = true // its deletion may not be on record yet
		}
	}
	delete(earlier, s.id)
	if len(earlier) == 0 {
		return nil
	}

	unchecked := &failure{stepStarting, "The platform could not check for machines left from an earlier session. Please try again later."}
	said := false
	say := func() {
		if !said {
			said = true
			r.emitAll(s.id, stepStarting, "running", "Deleting machines left from an earlier session")
			r.progress(s.id, clearing)
		}
	}
	wait := func() error {
		for id := range earlier {
			for r.o.Teardown.Running(id) {
				say()
				select {
				case <-ctx.Done():
					return context.Cause(ctx)
				case <-time.After(r.Waits.Leftover):
				}
			}
		}
		return nil
	}
	// Let deletions already under way finish, then try once more what is left.
	if err := wait(); err != nil {
		return err
	}
	for id := range earlier {
		rec, err := r.o.Teardown.Get(id)
		if err == nil && len(inTheWay(rec)) == 0 {
			continue
		}
		say()
		if _, err := r.o.Teardown.Start(id); err != nil {
			log.Printf("[fl-run] %s: delete the VMs of %s: %v", s.id, id, err)
			return unchecked
		}
	}
	if err := wait(); err != nil {
		return err
	}

	var who, renew []string
	add := func(list []string, name string) []string {
		if slices.Contains(list, name) {
			return list
		}
		return append(list, name)
	}
	for id := range earlier {
		rec, err := r.o.Teardown.Get(id)
		if errors.Is(err, teardown.ErrNotFound) {
			continue
		}
		if err != nil {
			log.Printf("[fl-run] %s: teardown record of %s: %v", s.id, id, err)
			return unchecked
		}
		for _, p := range inTheWay(rec) {
			switch {
			case p.Role == "user":
				who = add(who, "the server machine")
			case p.Status == teardown.StatusNeedsToken:
				renew = add(renew, p.Username)
				who = add(who, p.Username)
			default:
				who = add(who, p.Username)
			}
		}
	}
	sort.Strings(who)
	sort.Strings(renew)
	switch {
	case len(renew) > 0:
		return &failure{stepStarting, "A machine from an earlier session is still there for " + names(renew) +
			". They need to renew their Azure access, then start the session again."}
	case len(who) > 0:
		return &failure{stepStarting, "A machine from an earlier session could not be deleted (" + names(who) +
			"). Please try again later."}
	}
	return nil
}

// createMachines creates the server VM and every client VM at the same time.
func (r *Runner) createMachines(ctx context.Context, s *session) error {
	// Saved before anything exists, so that a restart deletes it.
	job, err := r.o.Jobs.Update(s.id, func(j *fljob.Job) { j.Started, j.CleanupPending = true, true })
	if err := r.saved(ctx, s.id, err); err != nil {
		return err
	}
	r.progress(s.id, settingUp)
	r.o.Flow.PrepareOwnerRun(s.id)
	for _, run := range r.o.Runs.JobRuns(s.id) {
		r.o.Flow.RegisterProviderToken(s.id, run.Token)
	}

	machines := []provisioning.RunAutoProvisionInput{{
		Username: job.Consumer.Name, Role: "user", RunKey: s.id + "/server",
		Token: r.runToken(s.id, "user", job.Consumer.Name),
	}}
	for _, p := range job.Providers {
		secret, hash := gwtoken.NewVMSecret()
		_, err := r.o.Jobs.Update(s.id, func(j *fljob.Job) { j.Provider(p.UserID).CredentialHash = hash })
		if err := r.saved(ctx, s.id, err); err != nil {
			return err
		}
		credential := s.id + "." + p.UserID
		err = r.o.Creds.Put(vmcred.Credential{ID: credential, JobID: s.id, ContractID: job.ContractID,
			Username: p.Name, UserID: p.UserID, ExpiresAt: job.ValidUntil.UTC().Format(time.RFC3339)}, []byte(secret))
		if err == nil {
			_, err = r.o.Creds.Claim(credential, p.Name, s.id)
		}
		if err != nil {
			log.Printf("[fl-run] %s: VM credential: %v", s.id, err)
			return &failure{stepStarting, "The session could not be prepared. Please start it again."}
		}
		machines = append(machines, provisioning.RunAutoProvisionInput{
			Username: p.Name, Role: "data-provider", RunKey: s.id + "/" + p.UserID,
			Token: r.runToken(s.id, "data-provider", p.Name), CredentialID: credential,
		})
	}

	type made struct {
		in  provisioning.RunAutoProvisionInput
		err error
	}
	results := make(chan made, len(machines))
	for _, in := range machines {
		in.JobID, in.Group, in.Ctx = s.id, job.ContractID, r.root
		in.OnJob = func(infraJob string) {
			_, _ = r.o.Jobs.Update(s.id, func(j *fljob.Job) { j.InfraJobs = append(j.InfraJobs, infraJob) })
		}
		s.creating.Add(1)
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer s.creating.Done()
			err := r.o.Prov.RunAutoProvision(in)
			if err == nil && ctx.Err() == nil {
				// The run is "done" after its own VM; the session is not.
				r.o.Runs.AppendEvent(in.Token, stepClients, "", "running", "Waiting for the other machines")
			}
			results <- made{in, err}
		}()
	}
	for range machines {
		select {
		case m := <-results:
			if m.err != nil {
				log.Printf("[fl-run] %s: VM for %s: %v", s.id, m.in.Username, m.err)
				return creationFailure(m.in, m.err)
			}
			if m.in.Role == "user" && r.o.Flow.OwnerIP(s.id) == "" {
				return &failure{stepFailed, "The server machine has no network address. Please start the session again."}
			}
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	return nil
}

// saved returns once the job is saved: err is how the first try went. It only
// gives up when the session is stopped.
func (r *Runner) saved(ctx context.Context, id string, err error) error {
	for err != nil {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(r.Waits.SaveRetry):
		}
		err = r.o.Jobs.Save(id)
	}
	return nil
}

func creationFailure(in provisioning.RunAutoProvisionInput, err error) error {
	if in.Role == "user" {
		return &failure{stepFailed, "The server machine could not be set up. Please start the session again."}
	}
	var ie *infraclient.Error
	if errors.As(err, &ie) {
		switch ie.Code {
		case "AZURE_TOKEN_EXPIRED", "AZURE_ACCESS_MISSING", infraclient.CodeTokenNeeded:
			return &failure{stepFailed, "The Azure access of " + in.Username +
				" did not work. Ask them to renew it, then start the session again."}
		case "AZURE_TARGET_NOT_FOUND", "AZURE_TARGET_AMBIGUOUS":
			return &failure{stepFailed, "The Azure access of " + in.Username +
				" does not lead to one place to put their machine. Ask them to check it, then start the session again."}
		}
	}
	return &failure{stepFailed, "The machine for " + in.Username + " could not be set up. Please start the session again."}
}

// train waits for every client to connect and for flauto to run the training.
func (r *Runner) train(ctx context.Context, s *session) error {
	job, _ := r.o.Jobs.Get(s.id)
	r.progress(s.id, connecting(0, len(job.Providers)))
	// Only now, with every VM up: flauto's wait for the clients starts here.
	r.o.Flow.RegisterExpectedProviders(s.id, len(job.Providers))
	select {
	case err := <-s.ended:
		if err != nil && ctx.Err() != nil {
			return context.Cause(ctx) // the contract ending is what broke it
		}
		switch {
		case err == nil:
			return nil
		case errors.Is(err, flauto.ErrNotJoined):
			return &failure{stepClients, "Not every data provider's machine connected in time. Please start the session again."}
		}
		if errors.Is(err, flauto.ErrClientLost) {
			return &failure{stepTraining, "The machine of a data provider stopped responding during training. Please start the session again."}
		}
		log.Printf("[fl-run] %s: training: %v", s.id, err)
		return &failure{stepTraining, "The training stopped with an error. Please start the session again."}
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// saveResult brings the model and metrics off the server VM, trying three
// times. For the first OutputStore, a try that only the database refused is not
// counted: once the session ends its VMs are deleted, and the model with them.
func (r *Runner) saveResult(ctx context.Context, s *session) (*fljob.Output, error) {
	r.progress(s.id, savingResult)
	r.emitAll(s.id, stepOutput, "running", savingResult)
	var view *floutput.View
	var err error
	storeUntil := time.Now().Add(r.Waits.OutputStore)
	for tries, first := 0, true; tries < 3 && view == nil; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			case <-time.After(r.Waits.OutputRetry):
			}
		}
		view, err = r.saveOnce(ctx, s.id)
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		if err != nil {
			if !errors.Is(err, floutput.ErrNotStored) || time.Now().After(storeUntil) {
				tries++
			}
			log.Printf("[fl-run] %s: save the result (%d of 3 tries used): %v", s.id, tries, err)
		}
	}
	if view == nil {
		return nil, &failure{stepOutput, "Training finished, but the result could not be saved."}
	}
	r.emitAll(s.id, stepOutput, "ok", "The result is saved.")
	return &fljob.Output{Model: flauto.ModelID(), Rounds: view.Rounds.Done,
		Accuracy: view.Final.Accuracy, Loss: view.Final.Loss}, nil
}

func (r *Runner) saveOnce(ctx context.Context, id string) (*floutput.View, error) {
	source, err := r.o.Flow.FetchOutput(ctx, id)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	view, summaryErr, err := floutput.Save(ctx, r.o.Results, id, source)
	if err != nil {
		return nil, err
	}
	if summaryErr != nil {
		log.Printf("[fl-run] %s: no model summary: %v", id, summaryErr)
	}
	return view, nil
}
