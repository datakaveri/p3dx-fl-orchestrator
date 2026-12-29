package flauto

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postapply"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

func TestPickLatestModel(t *testing.T) {
	names := []string{
		"model_job_1_round_9.pt",
		"model_job_1_round_10.pt", // numerically highest, lexically lower than round_9
		"model_job_1_round_2.weights",
		"model_job_10_round_99.pt", // different session
		"model_job_1_round_x.pt",
		"notes.txt", "",
	}
	file, round, ok := pickLatestModel(names, "job_1")
	if !ok || file != "model_job_1_round_10.pt" || round != 10 {
		t.Fatalf("pickLatestModel = %q %d %v", file, round, ok)
	}
	if _, _, ok := pickLatestModel([]string{"model_other_round_3.pt"}, "job_1"); ok {
		t.Fatal("matched another session's checkpoint")
	}
}

func TestRoundsTotal(t *testing.T) {
	got := roundsTotal(json.RawMessage(`{"session_id":"x","termination_condition_args":{"max_rounds":100}}`))
	if got == nil || *got != 100 {
		t.Fatalf("nested max_rounds: %v", got)
	}
	if got := roundsTotal(json.RawMessage(`{"aggregator":"fedavg"}`)); got != nil {
		t.Fatalf("no rounds key: %v", *got)
	}
	if got := roundsTotal(nil); got != nil {
		t.Fatal("nil config")
	}
}

// fakeSSH emulates the server VM's checkpoint dir.
type fakeSSH struct {
	mu      sync.Mutex
	host    string
	files   map[string][]byte
	short   bool // Stream sends one byte less than stat reports
	remotes []string
}

func (f *fakeSSH) Run(remote string, _ []byte) (string, error) {
	f.mu.Lock()
	f.remotes = append(f.remotes, remote)
	f.mu.Unlock()
	switch {
	case strings.HasPrefix(remote, "sudo ls -1 "):
		var b strings.Builder
		for n := range f.files {
			b.WriteString(n + "\n")
		}
		return b.String(), nil
	case strings.HasPrefix(remote, "sudo stat -c %s "):
		for n, c := range f.files {
			if strings.HasSuffix(remote, "/'"+n+"'") {
				return fmt.Sprintf("%d\n", len(c)), nil
			}
		}
	}
	return "", fmt.Errorf("unexpected remote %q", remote)
}

func (f *fakeSSH) Stream(remote string, w io.Writer) error {
	f.mu.Lock()
	f.remotes = append(f.remotes, remote)
	f.mu.Unlock()
	for n, c := range f.files {
		if strings.HasPrefix(remote, "sudo cat ") && strings.HasSuffix(remote, "/'"+n+"'") {
			if f.short {
				c = c[:len(c)-1]
			}
			// write in chunks, like ssh stdout
			for len(c) > 0 {
				k := min(len(c), 1000)
				if _, err := w.Write(c[:k]); err != nil {
					return err
				}
				c = c[k:]
			}
			return nil
		}
	}
	return fmt.Errorf("unexpected remote %q", remote)
}

// queryPastGateway serves /query_past, failing the first `fails` calls with
// 404 (Redis not final yet).
func queryPastGateway(t *testing.T, fails int) (*gateway, *[]string) {
	g := newGateway(t)
	var mu sync.Mutex
	var seen []string
	calls := 0
	g.srv.Config.Handler.(*http.ServeMux).HandleFunc("/query_past", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		seen = append(seen, r.Header.Get("Authorization")+" "+r.URL.Query().Get("session_id"))
		mu.Unlock()
		if n <= fails {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":"not_found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"session_id":"job_1","status":"completed","start_timestamp":1700000000.5,
			"end_timestamp":1700000900.25,"last_checkpoint_round":10,
			"global_validation_metrics":{"accuracy":[0.1,0.5,0.8],"loss":[2.0,1.0,0.5]},
			"session_config":{"session_id":"job_1","termination_condition_args":{"max_rounds":100}}}`))
	})
	return g, &seen
}

func modelBytes() []byte {
	b := make([]byte, 50_000)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

func setupOutputManager(t *testing.T, gw *gateway, ssh *fakeSSH) (*Manager, string) {
	t.Helper()
	m := NewManager(vmsession.NewStore(), staticToken("svc-token"), gw.port)
	m.ConfigureOutput(OutputConfig{
		VMFlotillaDir: "flotilla",
		SSHUser:       "azureuser", SSHPort: "22", Access: memAccess{}, TempDir: t.TempDir(),
		GatewayCAPEM: []byte(gw.caPEM()),
	})
	m.queryPastAttempts, m.queryPastWait = 3, time.Millisecond
	m.newSSH = func(tg postapply.SSHTarget) sshRunner {
		ssh.mu.Lock()
		ssh.host = tg.Host
		ssh.mu.Unlock()
		return ssh
	}
	// The provisioning run's key + known_hosts, saved for the owner VM.
	runDir := t.TempDir()
	key, kh := filepath.Join(runDir, "id_ed25519"), filepath.Join(runDir, "known_hosts")
	_ = os.WriteFile(key, []byte("PRIVATE KEY"), 0o600)
	_ = os.WriteFile(kh, []byte("host-key"), 0o600)
	if err := m.SaveOwnerAccess("job/1", "127.0.0.1", key, kh); err != nil {
		t.Fatal(err)
	}
	return m, runDir
}

func TestFetchOutputLatestModelAndMetrics(t *testing.T) {
	gw, seen := queryPastGateway(t, 1)
	model := modelBytes()
	ssh := &fakeSSH{files: map[string][]byte{
		"model_job_1_round_9.pt":  []byte("old"),
		"model_job_1_round_10.pt": model,
		"model_job_2_round_50.pt": []byte("other"),
	}}
	m, _ := setupOutputManager(t, gw, ssh)

	// Live state: owner VM registered, CA known.
	if err := m.SetGatewayCA("job/1", gw.caPEM(), testPin); err != nil {
		t.Fatal(err)
	}
	m.RegisterOwnerVM("job/1", "127.0.0.1", "")

	src, err := m.FetchOutput(context.Background(), "job/1")
	if err != nil {
		t.Fatalf("FetchOutput: %v", err)
	}
	if len(*seen) != 2 || (*seen)[1] != "Bearer svc-token job_1" {
		t.Fatalf("query_past calls = %v (want a retry after 404)", *seen)
	}
	var got bytes.Buffer
	if err := src.Stream(&got); err != nil {
		t.Fatal(err)
	}
	if src.Round != 10 || src.File != "model_job_1_round_10.pt" || src.Size != int64(len(model)) || !bytes.Equal(got.Bytes(), model) {
		t.Fatalf("round=%d file=%q size=%d model bytes equal=%v", src.Round, src.File, src.Size, bytes.Equal(got.Bytes(), model))
	}
	var md map[string]any
	if err := json.Unmarshal(src.Metrics, &md); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"global_validation_metrics", "session_config", "start_timestamp", "end_timestamp", "last_checkpoint_round", "rounds_total"} {
		if _, ok := md[k]; !ok {
			t.Errorf("metrics missing %q", k)
		}
	}
	if md["rounds_total"] != float64(100) || md["last_checkpoint_round"] != float64(10) {
		t.Fatalf("metrics = %v", md)
	}
	if acc := md["global_validation_metrics"].(map[string]any)["accuracy"].([]any); len(acc) != 3 {
		t.Fatalf("accuracy = %v", acc)
	}
	for _, r := range ssh.remotes {
		if !strings.Contains(r, "~/'flotilla/deployment/checkpoints'") {
			t.Errorf("remote outside checkpoint dir: %q", r)
		}
	}
}

func TestFetchOutputAfterRestartUsesSavedAccessAndLocalCA(t *testing.T) {
	gw, _ := queryPastGateway(t, 0)
	ssh := &fakeSSH{files: map[string][]byte{"model_job_1_round_3.pt": []byte("weights")}}
	m, _ := setupOutputManager(t, gw, ssh)

	// A fresh process on the same database: IP and key from the saved access,
	// CA from the orchestrator's own gateway CA (OutputConfig).
	restarted := func() *Manager {
		again := NewManager(vmsession.NewStore(), staticToken("svc-token"), gw.port)
		again.ConfigureOutput(m.out)
		again.queryPastAttempts, again.queryPastWait, again.newSSH = m.queryPastAttempts, m.queryPastWait, m.newSSH
		return again
	}
	src, err := restarted().FetchOutput(context.Background(), "job/1")
	if err != nil {
		t.Fatalf("FetchOutput: %v", err)
	}
	src.Close()
	if ssh.host != "127.0.0.1" || src.Round != 3 {
		t.Fatalf("host=%q round=%d", ssh.host, src.Round)
	}

	// Saved address gone: there is nowhere else to ask.
	access := m.out.Access.(memAccess)
	a := access["job/1"]
	a.ip = ""
	access["job/1"] = a
	if _, err := restarted().FetchOutput(context.Background(), "job/1"); err == nil || !strings.Contains(err.Error(), "server VM address unknown") {
		t.Fatalf("want an unknown-address error, got %v", err)
	}
	if left, _ := os.ReadDir(m.out.TempDir); len(left) != 0 {
		t.Fatalf("key copies left: %v", left)
	}
}

// ssh reads private files, which live as long as the Source does.
func TestFetchOutputKeyCopy(t *testing.T) {
	gw, _ := queryPastGateway(t, 0)
	ssh := &fakeSSH{files: map[string][]byte{"model_job_1_round_3.pt": []byte("weights")}}
	m, _ := setupOutputManager(t, gw, ssh)
	var target postapply.SSHTarget
	m.newSSH = func(tg postapply.SSHTarget) sshRunner { target = tg; return ssh }
	src, err := m.FetchOutput(context.Background(), "job/1")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{target.KeyPath: "PRIVATE KEY", target.KnownHosts: "host-key"} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0o600 || !strings.HasPrefix(path, m.out.TempDir) {
			t.Fatalf("%s: %v %v", path, st, err)
		}
		if b, _ := os.ReadFile(path); string(b) != want {
			t.Fatalf("%s = %q", path, b)
		}
	}
	if st, err := os.Stat(filepath.Dir(target.KeyPath)); err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("key folder: %v %v", st, err)
	}
	src.Close()
	if left, _ := os.ReadDir(m.out.TempDir); len(left) != 0 {
		t.Fatalf("key copies left: %v", left)
	}
	// A fetch that fails leaves none either.
	ssh.files = nil
	if _, err := m.FetchOutput(context.Background(), "job/1"); err == nil {
		t.Fatal("fetched without a model")
	}
	if left, _ := os.ReadDir(m.out.TempDir); len(left) != 0 {
		t.Fatalf("key copies left: %v", left)
	}
}

// memAccess is the database of server VM accesses.
type memAccess map[string]ownerAccess

func (a memAccess) SaveServerAccess(_ context.Context, jobID, ip string, key, knownHosts []byte) error {
	a[jobID] = ownerAccess{ip: ip, key: key, knownHosts: knownHosts}
	return nil
}

func (a memAccess) ServerAccess(_ context.Context, jobID string) (string, []byte, []byte, error) {
	v := a[jobID]
	return v.ip, v.key, v.knownHosts, nil
}

func (a memAccess) DeleteServerAccess(_ context.Context, jobID string) error {
	delete(a, jobID)
	return nil
}

func TestFetchOutputNoSavedKey(t *testing.T) {
	gw, _ := queryPastGateway(t, 0)
	m := NewManager(vmsession.NewStore(), staticToken("svc-token"), gw.port)
	m.ConfigureOutput(OutputConfig{Access: memAccess{}, TempDir: t.TempDir()})
	_ = m.SetGatewayCA("job-1", gw.caPEM(), testPin)
	m.RegisterOwnerVM("job-1", "127.0.0.1", "")
	if _, err := m.FetchOutput(context.Background(), "job-1"); err == nil || !strings.Contains(err.Error(), "no saved SSH key") {
		t.Fatalf("want missing-key error, got %v", err)
	}
}
