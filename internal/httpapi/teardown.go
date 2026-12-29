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

// teardownAllowed checks the caller is the session's output owner (its
// consumer), writing the error response itself otherwise.
func (s *Server) teardownAllowed(w http.ResponseWriter, r *http.Request, jobID string) bool {
	if jobID == "" || len(jobID) > 200 {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "MISSING_JOB_ID"})
		return false
	}
	parties, err := s.jobs.ContractParties(r.Context(), jobID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NO_CONTRACT"})
		return false
	}
	if !parties.IsOwner(usernameFromCtx(r)) {
		writeJSON(w, http.StatusForbidden, j{"status": "FAILED", "error": "NOT_SESSION_OWNER"})
		return false
	}
	return true
}

// sessionRunning reports whether id leads to the VMs of a session that has not
// ended. It compares VM names, not ids: a teardown finds its VMs by name, and
// two ids can shorten to the same one.
func (s *Server) sessionRunning(id string) bool {
	name := provisioning.VMName(id)
	return slices.ContainsFunc(s.jobs.All(), func(job fljob.Job) bool {
		return !job.Ended() && provisioning.VMName(job.JobID) == name
	})
}

// POST /p3dx/vm-provisioning/teardown {jobId} — (re)start deleting a
// session's VMs; parts that need a token or failed are retried. 202 with
// the teardown record.
func (s *Server) postTeardown(w http.ResponseWriter, r *http.Request) {
	var in struct {
		JobID string `json:"jobId"`
	}
	if !readBody(w, r, &in) {
		return
	}
	id := strings.TrimSpace(in.JobID)
	if !s.teardownAllowed(w, r, id) {
		return
	}
	// A session deletes its own VMs when it ends; nobody pulls them
	// away from under it.
	if s.sessionRunning(id) {
		writeJSON(w, http.StatusConflict, j{"status": "FAILED", "error": "SESSION_RUNNING",
			"message": "This session is still running. Its machines are deleted by themselves when it ends."})
		return
	}
	rec, err := s.teardown.Start(id)
	if err != nil {
		log.Printf("[fl-orchestrator] job %s: teardown: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, j{"status": "FAILED", "error": "TEARDOWN_FAILED"})
		return
	}
	writeJSON(w, http.StatusAccepted, j{"status": "SUCCESS", "teardown": rec})
}

// GET /p3dx/vm-provisioning/teardown?jobId= — the teardown record.
func (s *Server) getTeardown(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("jobId"))
	if !s.teardownAllowed(w, r, id) {
		return
	}
	rec, err := s.teardown.Get(id)
	if errors.Is(err, teardown.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NO_TEARDOWN"})
		return
	}
	if err != nil {
		log.Printf("[fl-orchestrator] job %s: teardown record: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, j{"status": "FAILED", "error": "TEARDOWN_FAILED"})
		return
	}
	writeJSON(w, http.StatusOK, j{"status": "SUCCESS", "teardown": rec})
}
