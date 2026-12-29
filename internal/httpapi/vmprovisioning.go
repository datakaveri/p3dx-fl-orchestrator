package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// GET /p3dx/vm-provisioning/private-key — one-time download of the SSH
// private key generated for one specific auto-created VM run.
func (s *Server) getPrivateKey(w http.ResponseWriter, r *http.Request) {
	runToken := strings.TrimSpace(r.URL.Query().Get("token"))
	// The run token is a capability, but also require it to be the caller's
	// own run (or a server-VM run they own the output of).
	if runToken == "" || !s.store.CanAccess(runToken, usernameFromCtx(r)) {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NOT_FOUND_OR_ALREADY_DOWNLOADED"})
		return
	}
	key, ok := s.prov.TakePrivateKey(runToken)
	if !ok {
		writeJSON(w, http.StatusNotFound, j{"status": "FAILED", "error": "NOT_FOUND_OR_ALREADY_DOWNLOADED"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="p3dx_flo_vm_key.pem"`)
	_, _ = w.Write([]byte(key))
}

// GET /p3dx/vm-provisioning/runs?jobId= — the caller's runs, newest
// first, so a panel can be reopened later (their own runs, plus server VM
// runs whose output owner they are). Optionally narrowed to one job.
func (s *Server) getRuns(w http.ResponseWriter, r *http.Request) {
	username := usernameFromCtx(r)
	if username == "" {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "MISSING_USERNAME"})
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("jobId"))
	runs := s.store.ListRuns(username, jobID)
	writeJSON(w, http.StatusOK, j{"runs": s.queueRuns(runs, username)})
}

// GET /p3dx/vm-provisioning/stream?token= — SSE push of one run's VM
// provisioning events. EventSource can't set an Authorization header, so the
// run token (an unguessable capability, listed only to its owner by
// /vm-provisioning/runs) identifies the run instead of a JWT. The old
// ?username=&role= lookup is gone: it let anyone watch anyone's latest run.
// Sends the full event log each time the run changes — traffic is tiny, so
// no need to diff.
func (s *Server) getStream(w http.ResponseWriter, r *http.Request) {
	runToken := strings.TrimSpace(r.URL.Query().Get("token"))
	if runToken == "" {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "MISSING_TOKEN"})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "\n")
	flusher.Flush()

	// Rev, not len(Events): a "Training round" event is replaced in place.
	sent, lastRev := false, uint64(0)
	poll := func() {
		snap, ok := s.store.Get(runToken)
		status := snap.Status
		if !ok || status == "" {
			status = "idle"
		}
		if !sent || snap.Rev != lastRev {
			payload := j{"status": status, "vmReady": snap.VMReady, "events": snap.Events}
			data, _ := json.Marshal(payload)
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
			sent, lastRev = true, snap.Rev
		}
	}

	poll()
	pollTicker := time.NewTicker(2 * time.Second)
	heartbeat := time.NewTicker(15 * time.Second)
	defer pollTicker.Stop()
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-pollTicker.C:
			poll()
		case <-heartbeat.C:
			fmt.Fprint(w, ": heartbeat\n\n")
			flusher.Flush()
		}
	}
}
