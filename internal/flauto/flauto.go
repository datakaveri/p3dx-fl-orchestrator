// Package flauto automatically starts the actual FL training session once
// the output-owner's server VM is up AND every provider selected for that
// submission has connected their client — this is "the post flow" that runs
// after the fl-orchestrator operator clicks "Sign in with Azure & Start
// Session": nothing else in this platform ever calls flo_server.py's
// POST /execute_command otherwise.
//
// Ported from p3dx-aaa/src/services/flSessionAuto.service.js. Readiness is
// judged by *count* (connected clients >= selected providers), not identity —
// flo_server's /client_status keys clients by whatever CLIENT_NAME each
// provider's VM was given, which is an arbitrary name they typed, not their
// platform username.
//
// Progress is surfaced by piggybacking on the existing VM-provisioning SSE
// plumbing (vmsession.Store.AppendEvent) rather than a new stream: every
// provisioning token associated with this submission (the owner's VM run,
// plus each provider's VM run) gets the same "Waiting for clients"/"Starting
// FL session" events appended.
package flauto

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postapply"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// TokenFunc returns the orchestrator's service-account access token; the
// session gateway's REST API accepts only that token, over TLS.
type TokenFunc func() (string, error)

// FLConfigSource reads the signed contract a session is pinned to
// (govclient.Client; stubbed in tests).
type FLConfigSource interface {
	ContractByProject(ctx context.Context, projectID string) (*govclient.Contract, error)
}

// ContractPin names the one contract a session runs under: the contract
// the orchestrator's gateway CA issued the session gateway's certificate for
// (postapply.SecureGateway).
type ContractPin struct {
	ProjectID  string
	ContractID string
}

const (
	pollInterval    = 5 * time.Second
	maxWait         = 2 * time.Hour // give up after 2h of not everyone connecting
	flConfigTimeout = 15 * time.Second
)

var nonAlnum = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

type submissionState struct {
	mu                    sync.Mutex
	expectedProviderCount int
	ownerIP               string
	tokens                map[string]struct{}
	gatewayCA             *x509.CertPool // the session gateway's CA (the orchestrator's gateway CA)
	gatewayCAPEM          string
	contract              ContractPin   // set with the gateway CA; the contract startSession reads
	ownerReady            chan struct{} // closed once ownerIP is set
	lastConnectedCount    int
	started               bool
	polling               bool
	pollStartedAt         time.Time
	// finished: this session is over (training ended or failed, or the wait
	// for clients gave up). "Start Again" reuses the submission id, so the
	// next run for it starts from a fresh state (see getOrCreate).
	finished bool
	// ctx is cancelled by Abort: every wait and request of the session ends
	// and nothing more is reported.
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup // polling and execute_command
}

// Manager tracks FL auto-start state per submission.
type Manager struct {
	store    *vmsession.Store
	token    TokenFunc
	restPort int
	flConfig FLConfigSource // required: startSession refuses to run without one

	mu          sync.Mutex
	submissions map[string]*submissionState

	// output collection (output.go)
	out               OutputConfig
	collectMu         sync.Mutex
	collecting        map[string]bool
	newSSH            func(postapply.SSHTarget) sshRunner // tests: stub SSH
	uploadClient      *http.Client                        // tests: nil = default client
	queryPastAttempts int
	queryPastWait     time.Duration

	roundPollInterval time.Duration // 0 = defaultRoundPollInterval
	pollInterval      time.Duration // 0 = pollInterval
	joinWait          time.Duration // 0 = maxWait
	lostWait          time.Duration // how long a training may stay out of reach

	// watcher, if set (queue mode), is told how each session goes and takes
	// care of its end; flauto then neither collects the output nor calls
	// onSessionEnd.
	watcher Watcher

	// onSessionEnd, if set, runs (in its own goroutine) once a session is
	// over: after output collection when it finished, right away when it
	// failed. Wired to the VM teardown (AUTO_TEARDOWN).
	onSessionEnd func(submissionID string)
}

func NewManager(store *vmsession.Store, token TokenFunc, restPort int) *Manager {
	return &Manager{
		store:       store,
		token:       token,
		restPort:    restPort,
		submissions: make(map[string]*submissionState),
		lostWait:    10 * time.Minute,
	}
}

// SetFLConfigSource sets where startSession reads each session's contract
// fl_config from.
func (m *Manager) SetFLConfigSource(src FLConfigSource) { m.flConfig = src }

// Watcher follows sessions for a caller that handles their end itself. The
// calls must not block.
type Watcher interface {
	Clients(submissionID string, connected, expected int)
	Round(submissionID string, round, maxRounds int) // round 0: training started
	Ended(submissionID string, err error)            // nil: training finished
}

var (
	// ErrNotJoined: not every expected client connected within the join wait.
	ErrNotJoined = errors.New("not every data provider connected in time")
	// ErrClientLost: a client's machine went away and the training came to a standstill.
	ErrClientLost = errors.New("a data provider's machine stopped responding")
	// ErrAborted: the session was stopped with Abort.
	ErrAborted = errors.New("the session was stopped")
)

// SetWatcher sets the Watcher; set before sessions start.
func (m *Manager) SetWatcher(w Watcher) { m.watcher = w }

// SetWaits overrides how long to wait for all clients, and how often to poll
// the gateway for clients and for rounds. Zero keeps the default. Set before
// sessions start.
func (m *Manager) SetWaits(join, clients, rounds time.Duration) {
	m.joinWait, m.pollInterval, m.roundPollInterval = join, clients, rounds
}

// Abort ends the submission's session: waits for its server VM return,
// polling and execute_command are cancelled, and no more events are written.
// It returns once the session's goroutines are gone.
func (m *Manager) Abort(submissionID string) {
	m.mu.Lock()
	s, ok := m.submissions[submissionID]
	if !ok {
		s = newSubmissionState()
		m.submissions[submissionID] = s
	}
	m.mu.Unlock()
	s.mu.Lock()
	s.finished = true
	s.cancel()
	s.mu.Unlock()
	s.wg.Wait()
}

// Context is cancelled when the submission's session is aborted.
func (m *Manager) Context(submissionID string) context.Context {
	return m.getOrCreate(submissionID).ctx
}

// Aborted reports whether the submission's session was aborted.
func (m *Manager) Aborted(submissionID string) bool {
	s := m.lookup(submissionID)
	return s != nil && s.ctx.Err() != nil
}

// OwnerIP is the submission's server VM address, "" until it is registered.
func (m *Manager) OwnerIP(submissionID string) string {
	s := m.lookup(submissionID)
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ownerIP
}

// client returns an HTTPS client that trusts only this session gateway's CA.
// The gateway certificate names the server VM's IP, so the URL uses the IP.
func (m *Manager) client(s *submissionState, timeout time.Duration) *http.Client {
	s.mu.Lock()
	pool := s.gatewayCA
	s.mu.Unlock()
	return httpsClient(pool, timeout)
}

func httpsClient(pool *x509.CertPool, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}
}

// gatewayRequest builds an authenticated request to the session gateway.
func (m *Manager) gatewayRequest(method, url string, body []byte) (*http.Request, error) {
	tok, err := m.token()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// SetGatewayCA records, from the issued gateway certificate, the CA the
// session gateway's certificate chains to and the contract it was issued
// for; flauto will not talk to the gateway before it is set, and starts the
// session only under that pinned contract.
func (m *Manager) SetGatewayCA(submissionID, caPEM string, pin ContractPin) error {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return fmt.Errorf("invalid gateway CA PEM")
	}
	s := m.getOrCreate(submissionID)
	s.mu.Lock()
	s.gatewayCA, s.gatewayCAPEM, s.contract = pool, caPEM, pin
	s.mu.Unlock()
	return nil
}

// WaitOwnerIP blocks until this submission's server VM is up (its gateway
// secured) and returns its IP — so each client VM is pointed at its OWN
// session's gateway, not "the latest output-owner VM" overall.
func (m *Manager) WaitOwnerIP(submissionID string, timeout time.Duration) (string, string, error) {
	s := m.getOrCreate(submissionID)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.ownerReady:
	case <-s.ctx.Done():
	case <-timer.C:
		return "", "", fmt.Errorf("server VM for submission %s not ready after %s", submissionID, timeout)
	}
	if s.ctx.Err() != nil {
		return "", "", ErrAborted
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ownerIP, s.gatewayCAPEM, nil
}

func newSubmissionState() *submissionState {
	ctx, cancel := context.WithCancel(context.Background())
	return &submissionState{
		ctx:                ctx,
		cancel:             cancel,
		tokens:             make(map[string]struct{}),
		ownerReady:         make(chan struct{}),
		lastConnectedCount: -1,
	}
}

// getOrCreate returns the submission's live state. A finished session's state
// is replaced by a fresh one on the next run for that submission (a restart
// reuses the submission id): otherwise its "training already started" flag
// would stop the new session from auto-starting, client VMs would be pointed
// at the old server VM's gateway, and the old, finished panels would get the
// new run's events. Only the expected-provider count carries over (the
// restart re-registers it anyway). Output collection reads the old state via
// lookup, and falls back to the saved owner info once it is replaced.
func (m *Manager) getOrCreate(submissionID string) *submissionState {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.submissions[submissionID]
	expected := 0
	if ok {
		s.mu.Lock()
		var finished bool
		finished, expected = s.finished, s.expectedProviderCount
		s.mu.Unlock()
		// An aborted session is never replaced: a client run that asks late
		// must not wait for a new server VM.
		if !finished || s.ctx.Err() != nil {
			return s
		}
		log.Printf("[flauto] submission %s: previous session is over, starting fresh for the new run", submissionID)
	}
	s = newSubmissionState()
	s.expectedProviderCount = expected
	m.submissions[submissionID] = s
	return s
}

// finish marks the session over; see submissionState.finished.
func (m *Manager) finish(s *submissionState) {
	s.mu.Lock()
	s.finished = true
	s.mu.Unlock()
}

// PrepareOwnerRun is called when a new server-VM run starts for a
// submission, so a finished earlier session's state is dropped right away
// (before this run's VM is up) rather than on its first registration.
func (m *Manager) PrepareOwnerRun(submissionID string) {
	if submissionID != "" {
		m.getOrCreate(submissionID)
	}
}

func (m *Manager) emit(s *submissionState, step, status, message string) {
	if s.ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	tokens := make([]string, 0, len(s.tokens))
	for t := range s.tokens {
		tokens = append(tokens, t)
	}
	s.mu.Unlock()
	for _, token := range tokens {
		m.store.AppendEvent(token, step, "", status, message)
	}
}

// RegisterExpectedProviders is called once POST /internal/register-expected-providers
// (from p3dx-aaa's /gov/start-fl-session, which already knows the full
// participating_providers list) arrives for this submission.
func (m *Manager) RegisterExpectedProviders(submissionID string, count int) {
	if submissionID == "" || count == 0 {
		return
	}
	s := m.getOrCreate(submissionID)
	s.mu.Lock()
	s.expectedProviderCount = count
	s.mu.Unlock()
	m.maybeStartPolling(submissionID, s)
}

// RegisterProviderToken is called once a provider's own VM auto-create run
// has a token, so they get the fan-out events on their panel too.
func (m *Manager) RegisterProviderToken(submissionID, token string) {
	if submissionID == "" || token == "" {
		return
	}
	s := m.getOrCreate(submissionID)
	s.mu.Lock()
	s.tokens[token] = struct{}{}
	s.mu.Unlock()
}

// RegisterOwnerVM is called once the owner's ("user" role) VM run succeeds
// and its public IP is known — that VM is the one running flo_server.py.
func (m *Manager) RegisterOwnerVM(submissionID, ip, token string) {
	if submissionID == "" || ip == "" {
		return
	}
	s := m.getOrCreate(submissionID)
	s.mu.Lock()
	first := s.ownerIP == ""
	s.ownerIP = ip
	if token != "" {
		s.tokens[token] = struct{}{}
	}
	s.mu.Unlock()
	if first {
		close(s.ownerReady)
	}
	m.maybeStartPolling(submissionID, s)
}

func (m *Manager) maybeStartPolling(submissionID string, s *submissionState) {
	s.mu.Lock()
	if s.polling || s.started || s.ownerIP == "" || s.expectedProviderCount == 0 || s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.polling = true
	s.pollStartedAt = time.Now()
	expected := s.expectedProviderCount
	s.wg.Add(1)
	s.mu.Unlock()

	m.emit(s, "Waiting for clients", "running", fmt.Sprintf("0/%d providers connected", expected))

	go func() {
		defer s.wg.Done()
		m.pollLoop(submissionID, s)
	}()
}

func (m *Manager) pollLoop(submissionID string, s *submissionState) {
	interval := m.pollInterval
	if interval <= 0 {
		interval = pollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for !m.pollOnce(submissionID, s) {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pollOnce returns true once polling should stop (started or gave up).
func (m *Manager) pollOnce(submissionID string, s *submissionState) bool {
	s.mu.Lock()
	if s.started || s.ctx.Err() != nil {
		s.mu.Unlock()
		return true
	}
	wait := m.joinWait
	if wait <= 0 {
		wait = maxWait
	}
	if time.Since(s.pollStartedAt) > wait {
		expected := s.expectedProviderCount
		s.mu.Unlock()
		if m.watcher != nil {
			m.finish(s)
			m.watcher.Ended(submissionID, ErrNotJoined)
			return true
		}
		m.emit(s, "Waiting for clients", "error",
			fmt.Sprintf("Gave up after 2h — not all %d provider(s) connected. The session has ended.", expected))
		m.finish(s)
		m.sessionEnded(submissionID) // or its VMs would run for ever
		return true
	}
	ownerIP := s.ownerIP
	expected := s.expectedProviderCount
	lastCount := s.lastConnectedCount
	s.mu.Unlock()

	count, err := m.clientCount(s, ownerIP)
	if err != nil {
		// server VM likely still booting/pulling images - not worth surfacing every 5s
		return false
	}

	if count != lastCount {
		s.mu.Lock()
		s.lastConnectedCount = count
		s.mu.Unlock()
		m.emit(s, "Waiting for clients", "running", fmt.Sprintf("%d/%d providers connected", count, expected))
		if m.watcher != nil && s.ctx.Err() == nil {
			m.watcher.Clients(submissionID, count, expected)
		}
	}

	if count >= expected {
		s.mu.Lock()
		s.started = true
		s.mu.Unlock()
		m.startSession(submissionID, s)
		return true
	}
	return false
}

func (m *Manager) clientCount(s *submissionState, ownerIP string) (int, error) {
	req, err := m.gatewayRequest(http.MethodGet, fmt.Sprintf("https://%s:%d/client_status", ownerIP, m.restPort), nil)
	if err != nil {
		return 0, err
	}
	resp, err := m.client(s, 10*time.Second).Do(req.WithContext(s.ctx))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return 0, fmt.Errorf("gateway returned %d", resp.StatusCode)
	}
	defer resp.Body.Close()
	var body struct {
		Clients map[string]any `json:"clients"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return 0, err
	}
	return len(body.Clients), nil
}

func (m *Manager) startSession(submissionID string, s *submissionState) {
	if s.ctx.Err() != nil {
		return
	}
	m.emit(s, "Starting FL session", "running", "All expected providers connected — starting training")

	// A config flo_server cannot run would be retried forever, so a contract
	// we cannot read or whose fl_config is out of range stops here.
	fl, flCfg, err := m.sessionFLConfig(submissionID, s)
	if err != nil {
		if m.watcher == nil {
			m.emit(s, "FL session", "error", "Cannot start the FL session: "+err.Error())
		}
		m.finish(s)
		log.Printf("[flauto] submission %s: FL session not started: %v", submissionID, err)
		if m.watcher != nil {
			m.watcher.Ended(submissionID, err)
			return
		}
		m.sessionEnded(submissionID)
		return
	}

	sessionID := nonAlnum.ReplaceAllString(submissionID, "_")
	body := map[string]any{
		"federated_learning_config": flCfg,
		"session_id":                sessionID,
		"file":                      false,
		"restore":                   false,
		"revive":                    false,
	}
	payload, _ := json.Marshal(body)

	s.mu.Lock()
	ownerIP := s.ownerIP
	s.mu.Unlock()

	maxRounds := fl.NumRounds
	if maxRounds <= 0 {
		maxRounds = quicksetupMaxRounds()
	}

	// POST /execute_command blocks server-side until the whole training run
	// finishes (could be a long time) - fire it and move on instead of
	// blocking this goroutine on it; its eventual resolution/rejection
	// becomes one more event for whoever's still watching this submission's
	// panels.
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	if m.watcher != nil {
		m.watcher.Round(submissionID, 0, maxRounds)
	}

	go func() {
		defer s.wg.Done()
		// Whatever the outcome, this session is over once the request settles.
		defer m.finish(s)
		failed := func(msg string) {
			if s.ctx.Err() != nil {
				return // aborted: whoever did that reports it
			}
			if m.watcher != nil {
				log.Printf("[flauto] submission %s: FL session failed: %s", submissionID, msg)
				m.watcher.Ended(submissionID, errors.New(msg))
				return
			}
			m.emit(s, "FL session", "error", msg)
			m.sessionEnded(submissionID)
		}
		req, err := m.gatewayRequest(http.MethodPost, fmt.Sprintf("https://%s:%d/execute_command", ownerIP, m.restPort), payload)
		if err != nil {
			failed(err.Error())
			return
		}
		// Round progress while execute_command blocks; stopped before the
		// session's final event so no round event can follow it.
		stopRounds := m.startRoundPoller(submissionID, s, ownerIP, sessionID, maxRounds)
		// no timeout — mirrors the Node version's timeout: 0; Abort cancels it
		resp, err := m.client(s, 0).Do(req.WithContext(s.ctx))
		if err != nil && m.watcher != nil {
			if err = m.followLost(submissionID, s, ownerIP, sessionID, err); err == nil {
				stopRounds()
				m.emit(s, "FL session", "done", fmt.Sprintf("Session %s finished", sessionID))
				if s.ctx.Err() == nil {
					m.watcher.Ended(submissionID, nil)
				}
				return
			}
		}
		stopRounds()
		if err != nil {
			failed(err.Error())
			return
		}
		defer resp.Body.Close()
		var out struct {
			Message string `json:"message"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if resp.StatusCode >= 300 {
			msg := out.Message
			if msg == "" {
				msg = fmt.Sprintf("flo_server returned status %d", resp.StatusCode)
			}
			failed(msg)
			return
		}
		msg := out.Message
		if msg == "" {
			msg = fmt.Sprintf("Session %s finished", sessionID)
		}
		m.emit(s, "FL session", "done", msg)
		if m.watcher != nil {
			if s.ctx.Err() == nil {
				m.watcher.Ended(submissionID, nil)
			}
			return
		}
		// Pull the final model + metrics into gov_layer straight away; the
		// output owner can re-trigger it (POST /p3dx/fl-output/{id}/collect).
		// The VMs are torn down only after that, success or not: the output
		// lives on the server VM.
		go func() {
			if err := m.collectOutput(submissionID); err != nil {
				log.Printf("[flauto] submission %s: output collection: %v", submissionID, err)
			}
			m.sessionEnded(submissionID)
		}()
	}()

	m.emit(s, "Starting FL session", "ok", fmt.Sprintf(
		"Session %s started — training is now running on the server VM — %d rounds, %d local epochs, lr %g, batch %d",
		sessionID, fl.NumRounds, fl.LocalEpochs, fl.LearningRate, fl.BatchSize))
	log.Printf("[flauto] submission %s: FL session %s started on %s", submissionID, sessionID, ownerIP)
}

// followLost waits for a training whose execute_command connection broke: the
// training itself goes on on the VMs. It returns nil once no session runs there
// any more (fetching the result tells whether it is complete), or an error when
// the training never began or the gateway stays out of reach.
func (m *Manager) followLost(submissionID string, s *submissionState, ownerIP, sessionID string, cause error) error {
	var op *net.OpError
	if s.ctx.Err() != nil || errors.As(cause, &op) && op.Op == "dial" {
		return cause // aborted, or the command never got there
	}
	log.Printf("[flauto] submission %s: lost the connection to the training, following it: %v", submissionID, cause)
	interval := m.roundPollInterval
	if interval <= 0 {
		interval = defaultRoundPollInterval
	}
	client := m.client(s, 10*time.Second)
	for seen := time.Now(); ; {
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-time.After(interval):
		}
		running, err := m.sessionRunning(s, client, ownerIP, sessionID)
		switch {
		case err == nil && !running:
			return nil
		case err == nil:
			seen = time.Now()
		case time.Since(seen) > m.lostWait:
			return fmt.Errorf("the session gateway stayed out of reach: %w", err)
		}
	}
}

func (m *Manager) sessionRunning(s *submissionState, client *http.Client, ownerIP, sessionID string) (bool, error) {
	req, err := m.gatewayRequest(http.MethodGet, fmt.Sprintf("https://%s:%d/get_status?session_id=%s", ownerIP, m.restPort, url.QueryEscape(sessionID)), nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req.WithContext(s.ctx))
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var out struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusOK || out.Status == "" {
		return false, fmt.Errorf("gateway returned %d", resp.StatusCode)
	}
	return out.Status == "running", nil
}

// sessionFLConfig fetches the fl_config of the contract the session is
// pinned to (s.contract) and builds the federated_learning_config from it.
// It checks gov_layer returned that very contract, for this submission.
func (m *Manager) sessionFLConfig(submissionID string, s *submissionState) (*govclient.FLRunConfig, map[string]any, error) {
	if m.flConfig == nil {
		return nil, nil, fmt.Errorf("no gov_layer configured to read the contract's FL settings from")
	}
	s.mu.Lock()
	pin := s.contract
	s.mu.Unlock()
	if pin.ProjectID == "" {
		return nil, nil, fmt.Errorf("no contract pinned for this session (the gateway certificate names it)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), flConfigTimeout)
	defer cancel()
	c, err := m.flConfig.ContractByProject(ctx, pin.ProjectID)
	if err != nil {
		return nil, nil, fmt.Errorf("read the contract's FL settings: %w", err)
	}
	switch {
	case c.ProjectID != pin.ProjectID:
		return nil, nil, fmt.Errorf("gov_layer returned project %s, not the pinned %s", c.ProjectID, pin.ProjectID)
	case pin.ContractID != "" && c.ContractID != pin.ContractID:
		return nil, nil, fmt.Errorf("project %s holds contract %s, not the gateway certificate's %s", pin.ProjectID, c.ContractID, pin.ContractID)
	case c.SessionID != submissionID:
		return nil, nil, fmt.Errorf("contract %s belongs to submission %s, not %s", c.ContractID, c.SessionID, submissionID)
	}
	fl := c.FLConfig
	cfg, err := sessionConfigFor(fl)
	if err != nil {
		return nil, nil, err
	}
	return fl, cfg, nil
}
