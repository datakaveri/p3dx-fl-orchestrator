package httpapi

import (
	"errors"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
)

// teardownAllowed checks the caller is the session's output owner or the
// FL operator, writing the error response itself otherwise.
func (s *Server) teardownAllowed(w http.ResponseWriter, r *http.Request, submissionID string) bool {
	if submissionID == "" || len(submissionID) > 200 {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "MISSING_SUBMISSION_ID"})
		return false
	}
	if isOperator(r) {
		return true
	}
	parties := s.sessionParties(w, r, submissionID)
	if parties == nil {
		return false
	}
	if !parties.IsOwner(usernameFromCtx(r)) {
		writeJSON(w, http.StatusForbidden, j{"status": "FAILED", "error": "NOT_SESSION_OWNER"})
		return false
	}
	return true
}

// sessionRunning reports whether id leads to the VMs of a queued session that
// has not ended. It compares VM names, not ids: a teardown finds its VMs by
// name, and a made-up id can shorten to the name of a running session.
func (s *Server) sessionRunning(id string) bool {
	if s.jobs == nil {
		return false
	}
	name := provisioning.VMName(id, "", "")
	return slices.ContainsFunc(s.jobs.All(), func(job fljob.Job) bool {
		return !job.Ended() && provisioning.VMName(job.JobID, "", "") == name
	})
}

// POST /p3dx/vm-provisioning/teardown {submissionId} — (re)start deleting a
// session's VMs; parts that need a token or failed are retried. 202 with
// the teardown record.
func (s *Server) postTeardown(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SubmissionID string `json:"submissionId"`
	}
	if !readBody(w, r, &in) {
		return
	}
	id := strings.TrimSpace(in.SubmissionID)
	if !s.teardownAllowed(w, r, id) {
		return
	}
	// A queued session deletes its own VMs when it ends; nobody pulls them
	// away from under it.
	if s.sessionRunning(id) {
		writeJSON(w, http.StatusConflict, j{"status": "FAILED", "error": "SESSION_RUNNING",
			"message": "This session is still running. Its machines are deleted by themselves when it ends."})
		return
	}
	rec, err := s.teardown.Start(id)
	if err != nil {
		log.Printf("[fl-orchestrator] submission %s: teardown: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, j{"status": "FAILED", "error": "TEARDOWN_FAILED"})
		return
	}
	writeJSON(w, http.StatusAccepted, j{"status": "SUCCESS", "teardown": rec})
}

// GET /p3dx/vm-provisioning/teardown?submissionId= — the teardown record.
func (s *Server) getTeardown(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("submissionId"))
	if !s.teardownAllowed(w, r, id) {
		return
	}
	rec, err := s.teardown.Get(id)
	if errors.Is(err, teardown.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NO_TEARDOWN"})
		return
	}
	if err != nil {
		log.Printf("[fl-orchestrator] submission %s: teardown record: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, j{"status": "FAILED", "error": "TEARDOWN_FAILED"})
		return
	}
	writeJSON(w, http.StatusOK, j{"status": "SUCCESS", "teardown": rec})
}

// POST /p3dx/internal/fl/teardown-retry {submission_id, provider_username}
// (X-Internal-Key) — gov_layer, once a provider pasted a fresh ARM token:
// retry deleting their client VM (with the newly stored token) if it is
// waiting for one or failed. 404 NO_PENDING_TEARDOWN otherwise.
func (s *Server) postTeardownRetry(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SubmissionID     string `json:"submission_id"`
		ProviderUsername string `json:"provider_username"`
	}
	if !readBody(w, r, &in) {
		return
	}
	if in.SubmissionID == "" || in.ProviderUsername == "" {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "MISSING_FIELDS"})
		return
	}
	rec, err := s.teardown.Retry(in.SubmissionID, in.ProviderUsername)
	if errors.Is(err, teardown.ErrNoPending) {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NO_PENDING_TEARDOWN"})
		return
	}
	if err != nil {
		log.Printf("[fl-orchestrator] submission %s: teardown retry: %v", in.SubmissionID, err)
		writeJSON(w, http.StatusInternalServerError, j{"status": "FAILED", "error": "TEARDOWN_FAILED"})
		return
	}
	writeJSON(w, http.StatusAccepted, j{"status": "SUCCESS", "teardown": rec})
}
