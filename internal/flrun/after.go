package flrun

// What goes on after a job has ended: the final report until gov_layer has
// answered it, and the deletion of its VMs until they are all gone.

import (
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govjob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
)

// destroyMargin: the infra manager refuses to delete with a token that expires
// within 5 minutes.
const destroyMargin = 5 * time.Minute

// sendFinal tries once to get the job's final report through.
func (r *Runner) sendFinal(id string) {
	r.send.Lock()
	defer r.send.Unlock()
	job, ok := r.o.Jobs.Get(id)
	if !ok || !job.ReportPending {
		return
	}
	report := govjob.Report{Status: job.Result, Message: job.Message}
	if job.Result == fljob.ResultCancelled {
		report.Status = govjob.Failed // gov_layer has no cancelled jobs; the message says why
	}
	if job.Output != nil {
		report.Output = job.Output
	}
	ctx, cancel := context.WithTimeout(r.root, r.Waits.ReportTimeout)
	defer cancel()
	_, err := r.o.Gov.Send(ctx, id, report)
	if !govjob.Answered(err) {
		log.Printf("[fl-run] %s: final report not sent, will try again: %v", id, err)
		return
	}
	if err != nil {
		log.Printf("[fl-run] %s: final report not wanted: %v", id, err)
	}
	_, _ = r.o.Jobs.Update(id, func(j *fljob.Job) { j.ReportPending = false })
}

func (r *Runner) wakeReports() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *Runner) reportLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.Waits.ReportRetry)
	defer ticker.Stop()
	for {
		for _, j := range r.o.Jobs.All() {
			if j.ReportPending && r.root.Err() == nil {
				r.sendFinal(j.JobID)
			}
		}
		select {
		case <-r.root.Done():
			return
		case <-ticker.C:
		case <-r.kick:
		}
	}
}

func (r *Runner) startTeardown(id string) {
	if _, err := r.o.Teardown.Start(id); err != nil {
		log.Printf("[fl-run] %s: delete VMs, will try again: %v", id, err)
		return
	}
	_, _ = r.o.Jobs.Update(id, func(j *fljob.Job) { j.TeardownStarted = true })
}

func (r *Runner) cleanupLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.Waits.Cleanup)
	defer ticker.Stop()
	for {
		for _, j := range r.o.Jobs.All() {
			// A job still in end() starts its own deletion.
			if j.Ended() && j.CleanupPending && r.root.Err() == nil && r.session(j.JobID) == nil {
				r.cleanup(j)
			}
		}
		select {
		case <-r.root.Done():
			return
		case <-ticker.C:
		}
	}
}

// cleanup follows one ended job's VM deletion: it starts one that never
// started, runs again one that did not finish, says who has to renew their
// Azure access, and retries by itself once they have.
func (r *Runner) cleanup(j fljob.Job) {
	if !j.TeardownStarted {
		r.startTeardown(j.JobID)
		return
	}
	running := r.o.Teardown.Running(j.JobID) // before Get: a finished run has saved its result
	rec, err := r.o.Teardown.Get(j.JobID)
	if errors.Is(err, teardown.ErrNotFound) {
		if !running {
			r.startTeardown(j.JobID)
		}
		return
	}
	if err != nil {
		log.Printf("[fl-run] %s: teardown record: %v", j.JobID, err)
		return
	}
	if !running && (rec.Status == teardown.RecordDone || rec.Status == teardown.RecordSkipped) {
		r.setNeeds(j.JobID, nil, "")
		_, _ = r.o.Jobs.Update(j.JobID, func(j *fljob.Job) { j.CleanupPending = false })
		return
	}
	var waiting []string
	for _, p := range rec.Parts {
		if p.Role == "data-provider" && p.Status == teardown.StatusNeedsToken && p.Username != "" {
			waiting = append(waiting, p.Username)
		}
	}
	r.setNeeds(j.JobID, waiting, "Your machine for this session is still running because your Azure access ran out. Please renew it so the machine can be deleted.")
	if running {
		return
	}
	updated, _ := time.Parse(time.RFC3339, rec.UpdatedAt) // unreadable: long ago
	if stalled(rec) && time.Since(updated) >= r.Waits.Redelete {
		r.startTeardown(j.JobID)
		return
	}
	for _, username := range waiting {
		r.retryWithNewToken(j, username)
	}
}

// stalled reports whether a deletion that nothing is running has work only
// running it again can finish: a failed VM, or a run that died half way. A VM
// that needs a token is not that; it waits for its provider.
func stalled(rec *teardown.Record) bool {
	return rec.Status == teardown.RecordRunning || slices.ContainsFunc(rec.Parts, func(p *teardown.Part) bool {
		return p.Status == teardown.StatusFailed || p.Status == teardown.StatusPending || p.Status == teardown.StatusDeleting
	})
}

// retryWithNewToken retries a provider's deletion once per new token, so a
// token Azure refuses is not tried over and over.
func (r *Runner) retryWithNewToken(j fljob.Job, username string) {
	ctx, cancel := context.WithTimeout(r.root, 30*time.Second)
	defer cancel()
	tokens, err := r.o.Infra.Tokens(ctx, provisioning.Workload, j.ContractID, username)
	if err != nil {
		log.Printf("[fl-run] %s: check Azure access: %v", j.JobID, err)
		return
	}
	// The infra manager deletes with this contract's token only.
	var next time.Time
	for _, t := range tokens {
		if t.Group == j.ContractID && strings.EqualFold(t.Owner, username) {
			next = t.ExpiresAt
		}
	}
	key := strings.ToLower(username)
	if !next.After(time.Now().Add(destroyMargin)) || next.Equal(j.TriedTokens[key]) {
		return
	}
	// A token counts as tried only once the deletion really started with it.
	if _, err := r.o.Teardown.Retry(j.JobID, username); err != nil && !errors.Is(err, teardown.ErrNoPending) {
		log.Printf("[fl-run] %s: retry deleting %s's VM, will try again: %v", j.JobID, username, err)
		return
	}
	_, _ = r.o.Jobs.Update(j.JobID, func(j *fljob.Job) {
		if j.TriedTokens == nil {
			j.TriedTokens = map[string]time.Time{}
		}
		j.TriedTokens[key] = next
	})
}

// names lists people in a sentence: "a", "a and b", "a, b and c".
func names(list []string) string {
	if len(list) < 2 {
		return strings.Join(list, "")
	}
	return strings.Join(list[:len(list)-1], ", ") + " and " + list[len(list)-1]
}
