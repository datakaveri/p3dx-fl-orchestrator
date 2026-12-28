package httpapi

// Queue mode (FL_RMQ_URL): jobs come from gov_layer's queue and run by
// themselves (internal/flrun). The routes here only watch them, hand out the
// result, and give client VMs their gateway tokens: nobody starts or changes a
// session by hand.

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flqueue"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gwtoken"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// loadQueueState loads the saved jobs and the gateway signing key.
func loadQueueState(cfg *config.Config) (*fljob.Store, *gwtoken.Signer) {
	jobs, err := fljob.Open(cfg.JobsDir)
	if err != nil {
		log.Fatalf("[fl-orchestrator] saved jobs: %v", err)
	}
	keys, err := gwtoken.LoadOrCreate(filepath.Join(cfg.JobsDir, "gateway-signing.key"), cfg.AAAPublicURL)
	if err != nil {
		log.Fatalf("[fl-orchestrator] gateway signing key: %v", err)
	}
	if err := os.MkdirAll(cfg.OutputDir, 0o700); err != nil {
		log.Fatalf("[fl-orchestrator] result directory: %v", err)
	}
	keepOutOfGit(cfg.OutputDir)
	return jobs, keys
}

// cleanupPanels replaces a clean-up step's line on the panels instead of adding
// one: a deletion is retried until it works, which would fill them otherwise.
type cleanupPanels struct{ *vmsession.Store }

func (p cleanupPanels) AppendEvent(token, step, command, status, message string) bool {
	return p.ReplaceEvent(token, vmsession.Event{Step: step, Command: command, Status: status, Message: message})
}

// carriesOn: a restart keeps the panels of a job that has not ended.
func carriesOn(jobs *fljob.Store, id string) bool {
	if jobs == nil {
		return false
	}
	job, ok := jobs.Get(id)
	return ok && !job.Ended()
}

// Start takes up the saved jobs and consumes the queue until ctx is cancelled.
// Without FL_RMQ_URL it does nothing.
func (s *Server) Start(ctx context.Context) {
	if s.runner == nil {
		return
	}
	s.resume()
	consumer := &flqueue.Consumer{URL: s.cfg.RMQURL, Queue: s.cfg.RMQQueue, Accept: s.runner.Accept}
	go consumer.Run(ctx)
}

// resume takes up what the last process left: interrupted teardowns and the
// saved jobs.
func (s *Server) resume() {
	go s.teardown.Resume()
	s.runner.Start()
}

func (s *Server) registerQueueRoutes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(s.requireJWT)
		r.Get("/vm-provisioning/private-key", s.getPrivateKey)
		r.Get("/vm-provisioning/runs", s.getRuns)
		r.Post("/vm-provisioning/teardown", s.postTeardown)
		r.Get("/vm-provisioning/teardown", s.getTeardown)
		r.Get("/fl-output/{jobId}", s.getFLOutput)
		r.Get("/fl-output/{jobId}/download", s.getFLOutputDownload)
	})
	r.Get("/vm-provisioning/stream", s.getStream)
	r.Get("/gateway-ca-cert", s.getGatewayCACert)
	// The public key the session gateways verify tokens with.
	r.Get("/fl/gateway-keys", s.getGatewayKeys)
	// Called by the sidecar on each client VM, with that VM's own secret.
	r.Post("/fl/vm-token", s.postVMToken)
}

// queueRun is a run with what the queued job adds to it.
type queueRun struct {
	vmsession.RunSummary
	ContractID string `json:"contractId,omitempty"`
	// Needs says what the run's user must do now, NeedsMessage in words.
	Needs        string `json:"needs,omitempty"`
	NeedsMessage string `json:"needsMessage,omitempty"`
}

func (s *Server) queueRuns(runs []vmsession.RunSummary, username string) []queueRun {
	out := make([]queueRun, len(runs))
	for i, run := range runs {
		out[i] = queueRun{RunSummary: run}
		job, ok := s.jobs.Get(run.SubmissionID)
		if !ok {
			continue
		}
		out[i].ContractID = job.ContractID
		if run.Role == "data-provider" {
			if message := s.runner.Needs(job.JobID, username); message != "" {
				out[i].Needs, out[i].NeedsMessage = "azure_token", message
			}
		}
	}
	return out
}

// outputJob returns the job whose result the caller asks for: the consumer's
// only. It writes the error response itself otherwise.
func (s *Server) outputJob(w http.ResponseWriter, r *http.Request) (fljob.Job, bool) {
	job, ok := s.jobs.Get(strings.TrimSpace(chi.URLParam(r, "jobId")))
	if !ok {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "CONTRACT_NOT_FOUND",
			"message": "There is no such session."})
		return job, false
	}
	subject, _ := r.Context().Value(subjectCtxKey{}).(string)
	owner := subject != "" && subject == job.Consumer.UserID
	if subject == "" { // a token without "sub"
		owner = strings.EqualFold(usernameFromCtx(r), job.Consumer.Name) && job.Consumer.Name != ""
	}
	if !owner {
		writeJSON(w, http.StatusForbidden, j{"status": "FAILED", "error": "NOT_OUTPUT_OWNER",
			"message": "Only the person who asked for this session can see its result."})
		return job, false
	}
	return job, true
}

func (s *Server) outputFailed(w http.ResponseWriter, jobID string, err error) {
	log.Printf("[fl-orchestrator] %s: read the result: %v", jobID, err)
	writeJSON(w, http.StatusInternalServerError, j{"status": "FAILED", "error": "INTERNAL_ERROR",
		"message": "The result could not be read. Please try again."})
}

// GET /fl-output/{jobId} — the session's result, as gov_layer used to serve it.
func (s *Server) getFLOutput(w http.ResponseWriter, r *http.Request) {
	job, ok := s.outputJob(w, r)
	if !ok {
		return
	}
	view, err := floutput.Load(filepath.Join(s.cfg.OutputDir, job.JobID), job.JobID)
	if err != nil {
		s.outputFailed(w, job.JobID, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// GET /fl-output/{jobId}/download — the final model file.
func (s *Server) getFLOutputDownload(w http.ResponseWriter, r *http.Request) {
	job, ok := s.outputJob(w, r)
	if !ok {
		return
	}
	dir := filepath.Join(s.cfg.OutputDir, job.JobID)
	model, _, err := floutput.Model(dir, job.JobID)
	if err != nil {
		s.outputFailed(w, job.JobID, err)
		return
	}
	if model == nil {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NO_MODEL",
			"message": "There is no model for this session yet."})
		return
	}
	f, err := os.Open(filepath.Join(dir, model.File))
	if err != nil {
		s.outputFailed(w, job.JobID, err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		s.outputFailed(w, job.JobID, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+model.File+`"`)
	http.ServeContent(w, r, model.File, info.ModTime(), f)
}

// GET /fl/gateway-keys — the public JWKS of the orchestrator's gateway tokens.
func (s *Server) getGatewayKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.keys.JWKS())
}

// POST /fl/vm-token {credential_id, offline_token} — a client VM's sidecar
// trades its secret for a short-lived gateway token. The sidecar deletes its
// secret for good on UNKNOWN_CREDENTIAL and CREDENTIAL_EXPIRED, so those are
// only for what can never work again; anything temporary is a 503.
func (s *Server) postVMToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CredentialID string `json:"credential_id"`
		OfflineToken string `json:"offline_token"`
	}
	if !readBody(w, r, &in) {
		return
	}
	if in.CredentialID == "" || in.OfflineToken == "" {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "MISSING_FIELDS"})
		return
	}
	jobID, userID, _ := strings.Cut(in.CredentialID, ".")
	job, known := s.jobs.Get(jobID)
	provider := job.Provider(userID)
	if !known || provider == nil || !gwtoken.SecretMatches(provider.CredentialHash, in.OfflineToken) {
		writeJSON(w, http.StatusUnauthorized, j{"status": "FAILED", "error": "UNKNOWN_CREDENTIAL"})
		return
	}
	if job.Ended() || job.Stopping || !time.Now().Before(job.ValidUntil) {
		writeJSON(w, http.StatusUnauthorized, j{"status": "FAILED", "error": "CREDENTIAL_EXPIRED"})
		return
	}
	token, err := s.keys.ProviderToken(provider.UserID, provider.Name)
	if err != nil {
		log.Printf("[fl-orchestrator] %s: sign a VM token: %v", jobID, err)
		writeJSON(w, http.StatusServiceUnavailable, j{"status": "FAILED", "error": "REFRESH_FAILED"})
		return
	}
	writeJSON(w, http.StatusOK, j{"status": "SUCCESS", "access_token": token,
		"expires_in": int(gwtoken.TTL.Seconds()), "contract_valid_until": job.ValidUntil.UTC().Format(time.RFC3339)})
}
