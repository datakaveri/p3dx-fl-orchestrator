package flauto

// FL session output: once a session finishes, the final global model and the
// per-round metrics are read off the server VM for the caller to store
// (internal/floutput).
//
//   - metrics: GET /query_past on the session gateway (service token, TLS
//     pinned to the orchestrator's gateway CA);
//   - model:   the highest-round model_<sid>_round_<N>.<ext> in the VM's
//     deployment/checkpoints, read over SSH.
//
// To reach the server VM after a restart, SaveOwnerAccess keeps that VM's SSH
// key, known_hosts and IP in OutputConfig.Access (only for the output-owner
// VM). ssh reads key files, so fetching puts short-lived copies in
// OutputConfig.TempDir.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postapply"
)

// AccessStore is where the server VMs' SSH access is kept.
type AccessStore interface {
	SaveServerAccess(ctx context.Context, jobID, ip string, key, knownHosts []byte) error
	// ServerAccess returns a nil key when the job has none saved.
	ServerAccess(ctx context.Context, jobID string) (ip string, key, knownHosts []byte, err error)
	DeleteServerAccess(ctx context.Context, jobID string) error
}

// OutputConfig is what fetching the output needs beyond the Manager's own
// gateway settings. A nil Access disables keeping the owner VM's SSH key.
type OutputConfig struct {
	VMFlotillaDir string // VM_FLOTILLA_DIR (relative to the VM user's home, or absolute)
	SSHUser       string
	SSHPort       string
	Access        AccessStore
	TempDir       string // for the key files ssh reads
	// GatewayCAPEM is the orchestrator's gateway CA certificate (gatewayca),
	// which signs every session gateway's certificate: the fallback trust
	// root when a session's CA is not in memory (e.g. after a restart).
	GatewayCAPEM []byte
}

// ownerAccess is how one session's server VM is reached.
type ownerAccess struct {
	ip              string
	key, knownHosts []byte
}

// sshRunner is the part of postapply.SSHTarget fetching uses (stubbed in tests).
type sshRunner interface {
	Run(remote string, stdin []byte) (string, error)
	Stream(remote string, w io.Writer) error
}

const (
	ownerKeyFile        = "id_ed25519"
	ownerKnownHostsFile = "known_hosts"
)

// ConfigureOutput sets what fetching the output needs; call once at startup.
func (m *Manager) ConfigureOutput(cfg OutputConfig) { m.out = cfg }

func fileSID(jobID string) string { return nonAlnum.ReplaceAllString(jobID, "_") }

// SaveOwnerAccess keeps a copy of the output-owner VM's SSH private key,
// its known_hosts and its IP, so output can still be fetched after the
// provisioning run's temp dir is gone or the orchestrator restarts.
func (m *Manager) SaveOwnerAccess(jobID, ip, keyPath, knownHostsPath string) error {
	if m.out.Access == nil || jobID == "" {
		return nil
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read SSH key: %w", err)
	}
	kh, _ := os.ReadFile(knownHostsPath)
	m.mu.Lock()
	m.access[jobID] = ownerAccess{ip: ip, key: key, knownHosts: kh}
	m.mu.Unlock()
	m.saveAccess(jobID)
	return nil
}

// saveAccess keeps what memory holds of the job's access, or deletes it when
// memory holds none. A save that fails is tried again until it works.
func (m *Manager) saveAccess(jobID string) {
	_ = m.saver.Save("server access "+jobID, func() error {
		m.mu.Lock()
		a, ok := m.access[jobID]
		m.mu.Unlock()
		if !ok {
			return m.out.Access.DeleteServerAccess(context.Background(), jobID)
		}
		return m.out.Access.SaveServerAccess(context.Background(), jobID, a.ip, a.key, a.knownHosts)
	})
}

// Flush saves what could not be saved yet, until ctx ends.
func (m *Manager) Flush(ctx context.Context) int { return m.saver.Flush(ctx) }

// savedAccess is the job's saved access, nil key when there is none.
func (m *Manager) savedAccess(ctx context.Context, jobID string) (ownerAccess, error) {
	m.mu.Lock()
	a, ok := m.access[jobID]
	m.mu.Unlock()
	if ok || m.out.Access == nil {
		return a, nil
	}
	var err error
	a.ip, a.key, a.knownHosts, err = m.out.Access.ServerAccess(ctx, jobID)
	if err != nil {
		return ownerAccess{}, fmt.Errorf("read the server VM's saved access: %w", err)
	}
	return a, nil
}

func (m *Manager) lookup(jobID string) *sessionState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[jobID]
}

// resolveOwner returns the server VM's IP and the gateway CA pool, from
// memory or — after a restart — from the saved owner info.
func (m *Manager) resolveOwner(jobID string, s *sessionState, saved ownerAccess) (string, *x509.CertPool, error) {
	var ip string
	var pool *x509.CertPool
	if s != nil {
		s.mu.Lock()
		ip, pool = s.ownerIP, s.gatewayCA
		s.mu.Unlock()
	}
	if ip == "" {
		ip = saved.ip
	}
	if ip == "" {
		return "", nil, fmt.Errorf("server VM address unknown")
	}
	if pool == nil {
		var err error
		if pool, err = m.gatewayCA(); err != nil {
			return "", nil, fmt.Errorf("gateway CA unknown: %w", err)
		}
	}
	return ip, pool, nil
}

// gatewayCA is the orchestrator's own gateway CA, which signs every session
// gateway's certificate.
func (m *Manager) gatewayCA() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(m.out.GatewayCAPEM) {
		return nil, fmt.Errorf("no gateway CA certificate configured")
	}
	return pool, nil
}

// ownerSSHTarget writes the saved key where ssh can read it; remove deletes
// that copy.
func (m *Manager) ownerSSHTarget(ctx context.Context, ip string, saved ownerAccess) (t sshRunner, remove func(), err error) {
	if len(saved.key) == 0 {
		return nil, nil, fmt.Errorf("no saved SSH key for this session's server VM")
	}
	if err := os.MkdirAll(m.out.TempDir, 0o700); err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp(m.out.TempDir, "fetch-")
	if err != nil {
		return nil, nil, err
	}
	remove = func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("[flauto] remove a copy of a server VM's SSH key: %v", err)
		}
	}
	key, kh := filepath.Join(dir, ownerKeyFile), filepath.Join(dir, ownerKnownHostsFile)
	err = os.WriteFile(key, saved.key, 0o600)
	if err == nil && len(saved.knownHosts) > 0 {
		err = os.WriteFile(kh, saved.knownHosts, 0o600)
	}
	if err != nil {
		remove()
		return nil, nil, err
	}
	target := postapply.SSHTarget{Host: ip, User: m.out.SSHUser, Port: m.out.SSHPort,
		KeyPath: key, KnownHosts: kh, Ctx: ctx}
	if m.newSSH != nil {
		return m.newSSH(target), remove, nil
	}
	return target, remove, nil
}

// pastSession is flo_server's /query_past response (the parts forwarded).
type pastSession struct {
	Status                  string          `json:"status"`
	StartTimestamp          json.RawMessage `json:"start_timestamp"`
	EndTimestamp            json.RawMessage `json:"end_timestamp"`
	LastCheckpointRound     json.RawMessage `json:"last_checkpoint_round"`
	GlobalValidationMetrics json.RawMessage `json:"global_validation_metrics"`
	SessionConfig           json.RawMessage `json:"session_config"`
}

// queryPast reads the finished session's state from flo_server, retrying a
// few times: right after /execute_command returns, Redis may not be final
// yet (/query_past answers 400 "running" or 404 "not_found").
func (m *Manager) queryPast(ctx context.Context, ip string, pool *x509.CertPool, sid string) (*pastSession, error) {
	attempts, wait := m.queryPastAttempts, m.queryPastWait
	if attempts <= 0 {
		attempts = 5
	}
	if wait <= 0 {
		wait = 5 * time.Second
	}
	u := fmt.Sprintf("https://%s:%d/query_past?session_id=%s", ip, m.restPort, url.QueryEscape(sid))
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		req, err := m.gatewayRequest(http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		resp, err := httpsClient(pool, 30*time.Second).Do(req.WithContext(ctx))
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("query_past returned %d: %s", resp.StatusCode, truncate(string(body), 200))
			continue
		}
		var ps pastSession
		if err := json.Unmarshal(body, &ps); err != nil {
			return nil, fmt.Errorf("query_past: %w", err)
		}
		if ps.Status != "completed" {
			lastErr = fmt.Errorf("query_past status %q", ps.Status)
			continue
		}
		return &ps, nil
	}
	return nil, fmt.Errorf("session metrics: %w", lastErr)
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (m *Manager) checkpointDir() string {
	dir := m.out.VMFlotillaDir
	if dir == "" {
		dir = "flotilla"
	}
	p := path.Join(dir, "deployment", "checkpoints")
	if strings.HasPrefix(dir, "/") {
		return shellQuote(p)
	}
	return "~/" + shellQuote(p) // ~ must stay unquoted to expand
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// latestModel finds the highest-round model file for sid on the VM and its size.
func (m *Manager) latestModel(t sshRunner, sid string) (string, int, int64, error) {
	dir := m.checkpointDir()
	out, err := t.Run("sudo ls -1 "+dir, nil)
	if err != nil {
		return "", 0, 0, fmt.Errorf("list checkpoints: %w", err)
	}
	file, round, ok := pickLatestModel(strings.Split(out, "\n"), sid)
	if !ok {
		return "", 0, 0, fmt.Errorf("no model_%s_round_<N> checkpoint on the server VM", sid)
	}
	st, err := t.Run("sudo stat -c %s "+dir+"/"+shellQuote(file), nil)
	if err != nil {
		return "", 0, 0, fmt.Errorf("stat %s: %w", file, err)
	}
	size, err := strconv.ParseInt(strings.TrimSpace(st), 10, 64)
	if err != nil {
		return "", 0, 0, fmt.Errorf("stat %s: unexpected output %q", file, truncate(st, 80))
	}
	return file, round, size, nil
}

// FetchOutput reads a finished session's metrics and locates its final model
// on the server VM, for the caller to store. The caller closes the Source.
func (m *Manager) FetchOutput(ctx context.Context, jobID string) (out *floutput.Source, err error) {
	sid := fileSID(jobID)
	saved, err := m.savedAccess(ctx, jobID)
	if err != nil {
		return nil, err
	}
	ip, pool, err := m.resolveOwner(jobID, m.lookup(jobID), saved)
	if err != nil {
		return nil, err
	}
	target, remove, err := m.ownerSSHTarget(ctx, ip, saved)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			remove()
		}
	}()
	ps, err := m.queryPast(ctx, ip, pool, sid)
	if err != nil {
		return nil, err
	}
	file, round, size, err := m.latestModel(target, sid)
	if err != nil {
		return nil, err
	}
	metrics, err := buildMetrics(ps)
	if err != nil {
		return nil, err
	}
	remote := m.checkpointDir() + "/" + shellQuote(file)
	return &floutput.Source{
		Metrics: metrics, Round: round, File: file, Size: size,
		Stream: func(w io.Writer) error { return target.Stream("sudo cat "+remote, w) },
		Inspect: func(script []byte) ([]byte, error) {
			out, err := target.Run("sudo python3 - "+remote, script)
			return []byte(out), err
		},
		Cleanup: remove,
	}, nil
}

// DropOwnerAccess deletes the saved SSH key of a session's server VM.
func (m *Manager) DropOwnerAccess(jobID string) {
	if m.out.Access == nil || jobID == "" {
		return
	}
	m.mu.Lock()
	delete(m.access, jobID)
	m.mu.Unlock()
	m.saveAccess(jobID)
}

// pickLatestModel returns the model_<sid>_round_<N>.<ext> entry with the
// largest N (numerically: round_10 beats round_9).
func pickLatestModel(names []string, sid string) (string, int, bool) {
	re := regexp.MustCompile(`^model_` + regexp.QuoteMeta(sid) + `_round_(\d+)\.[A-Za-z0-9]+$`)
	best, bestRound := "", -1
	for _, n := range names {
		n = strings.TrimSpace(n)
		mm := re.FindStringSubmatch(n)
		if mm == nil {
			continue
		}
		r, err := strconv.Atoi(mm[1])
		if err != nil {
			continue
		}
		if r > bestRound {
			best, bestRound = n, r
		}
	}
	return best, bestRound, bestRound >= 0
}

// metricsDoc is the metrics document kept with the model (floutput reads it).
type metricsDoc struct {
	GlobalValidationMetrics json.RawMessage `json:"global_validation_metrics"`
	SessionConfig           json.RawMessage `json:"session_config"`
	StartTimestamp          json.RawMessage `json:"start_timestamp"`
	EndTimestamp            json.RawMessage `json:"end_timestamp"`
	LastCheckpointRound     json.RawMessage `json:"last_checkpoint_round"`
	RoundsTotal             *int            `json:"rounds_total"`
}

func orNull(r json.RawMessage) json.RawMessage {
	if len(r) == 0 {
		return json.RawMessage("null")
	}
	return r
}

func buildMetrics(ps *pastSession) ([]byte, error) {
	return json.Marshal(metricsDoc{
		GlobalValidationMetrics: orNull(ps.GlobalValidationMetrics),
		SessionConfig:           orNull(ps.SessionConfig),
		StartTimestamp:          orNull(ps.StartTimestamp),
		EndTimestamp:            orNull(ps.EndTimestamp),
		LastCheckpointRound:     orNull(ps.LastCheckpointRound),
		RoundsTotal:             roundsTotal(ps.SessionConfig),
	})
}

var roundsKeys = []string{"max_rounds", "num_rounds", "total_rounds", "rounds"}

// roundsTotal looks for a rounds count in session_config (e.g.
// termination_condition_args.max_rounds), searching a few levels deep.
func roundsTotal(raw json.RawMessage) *int {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return findRounds(v, 0)
}

func findRounds(v any, depth int) *int {
	obj, ok := v.(map[string]any)
	if !ok || depth > 3 {
		return nil
	}
	for _, k := range roundsKeys {
		if n, ok := obj[k].(float64); ok && n > 0 && n == float64(int(n)) {
			i := int(n)
			return &i
		}
	}
	for _, child := range obj {
		if r := findRounds(child, depth+1); r != nil {
			return r
		}
	}
	return nil
}
