package httpapi

// The in-process world of the queue-mode tests: the real Server, with stubs
// for Keycloak, gov_layer, the infra manager, ssh and the session gateway.
// Nothing here talks to Azure, RabbitMQ or a VM.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flqueue"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gwtoken"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// Secrets that must never show up anywhere.
const (
	keycloakSecret = "KC-CLIENT-SECRET-must-not-leak"
	serviceToken   = "SERVICE-TOKEN-must-not-leak"
	infraKey       = "INFRA-KEY-must-not-leak"
	rmqPassword    = "RMQ-PASSWORD-must-not-leak"
)

// fakeSSH stands in for ssh: the "user" of user@host is the world's VM
// directory, and each host gets a folder there for what is installed on it.
const fakeSSH = `#!/bin/bash
remote="${@: -1}"
target="${@: -2:1}"
dir="${target%@*}"
vm="$dir/${target##*@}"
mkdir -p "$vm"
printf '%s %s\n' "${target##*@}" "$remote" >> "$dir/ssh.log"
file="${remote##*/}"; file="${file//\'/}"
case "$remote" in
  "sudo cat "*tls.csr*) cat "$dir/tls.csr" ;;
  "sudo install "*) dst="${remote##* }"; dst="${dst//\'/}"; cat > "$vm/$(basename "$dst")" ;;
  *"sudo tee docker-compose.override.yaml"*) cat > "$vm/override.yaml" ;;
  *"docker compose up -d --force-recreate gateway"*) ;;
  *"docker inspect"*) echo healthy ;;
  *"docker compose -f client-compose.yaml up -d"*) touch "$vm/started" ;;
  "sudo ls -1 "*) echo ls >> "$dir/output-tries"; [ -e "$dir/output-fails" ] && exit 1; ls -1 "$dir/checkpoints" ;;
  "sudo stat -c %s "*) stat -c %s "$dir/checkpoints/$file" ;;
  "sudo cat "*checkpoints*) cat "$dir/checkpoints/$file" ;;
  "sudo python3 - "*) cat > "$vm/inspector.py"; echo '{"format":"pytorch_state_dict","num_tensors":1,"total_params":4,"layers":[{"name":"w","params":4}]}' ;;
  *) echo "unexpected remote command: $remote" >&2; exit 3 ;;
esac
`

var sharedDir string // the gateway CA and signing key, generated once

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "p3dx-queue-test-")
	if err != nil {
		panic(err)
	}
	sharedDir = dir
	bin := filepath.Join(dir, "bin")
	must(os.MkdirAll(bin, 0o755))
	must(os.WriteFile(filepath.Join(bin, "ssh"), []byte(fakeSSH), 0o755))
	must(os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH")))
	_, err = gatewayca.LoadOrCreate(filepath.Join(dir, "ca.key"), filepath.Join(dir, "ca.pem"), filepath.Join(dir, "certs"))
	must(err)
	_, err = gwtoken.LoadOrCreate(filepath.Join(dir, "gateway-signing.key"), "unused")
	must(err)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// --- gov_layer ---

type govReport struct {
	Job, Status, Message string
	Output               map[string]any
	Accepted             bool
}

type fakeGov struct {
	mu      sync.Mutex
	reports []govReport
	down    bool
	stop    map[string]bool
	ended   map[string]bool
	unknown map[string]bool
}

func (g *fakeGov) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, ok := strings.CutPrefix(r.URL.Path, "/api/v1/jobs/")
	id, ok2 := strings.CutSuffix(id, "/status")
	if !ok || !ok2 || r.Method != http.MethodPut {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+serviceToken {
		http.Error(w, `{"error":"MISSING_AUTH_TOKEN"}`, http.StatusUnauthorized)
		return
	}
	var in govReport
	_ = json.NewDecoder(r.Body).Decode(&in)
	in.Job = id
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.down:
		http.Error(w, "down", http.StatusServiceUnavailable)
	case g.unknown[id]:
		writeJSON(w, 404, j{"status": "FAILED", "error": "JOB_NOT_FOUND"})
	case g.ended[id]:
		g.reports = append(g.reports, in)
		writeJSON(w, 409, j{"status": "FAILED", "error": "JOB_ENDED"})
	default:
		final := in.Status != "running"
		g.ended[id] = final
		in.Accepted = true
		g.reports = append(g.reports, in)
		writeJSON(w, 200, j{"status": "SUCCESS", "job": j{}, "stop": g.stop[id] && !final})
	}
}

func (g *fakeGov) set(f func(g *fakeGov)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f(g)
}

func (g *fakeGov) of(id string) []govReport {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []govReport
	for _, r := range g.reports {
		if r.Job == id {
			out = append(out, r)
		}
	}
	return out
}

// finals are the reports that end the job.
func (g *fakeGov) finals(id string) []govReport {
	var out []govReport
	for _, r := range g.of(id) {
		if r.Status != "running" {
			out = append(out, r)
		}
	}
	return out
}

func (g *fakeGov) said(id, message string) bool {
	return slices.ContainsFunc(g.of(id), func(r govReport) bool { return strings.Contains(r.Message, message) })
}

// --- the infra manager ---

type infraJob struct {
	ID, Kind, State string
	Error           *struct{ Code, Message string }
	Outputs         map[string]string
	key             string
}

type fakeInfra struct {
	mu          sync.Mutex
	jobs        map[string]*infraJob
	deployments map[string]map[string]map[string]string // name -> stateKey -> fields
	tokens      map[[2]string]time.Time                 // group, owner
	hold        map[string]chan struct{}                // owner -> their VM creation waits
	failCreate  map[string]string                       // owner -> error code
	destroyFail map[string]string                       // owner -> error code
	busy        map[string]int                          // owner -> destroys still refused as DEPLOYMENT_BUSY
	loseReply   string                                  // owner whose VM creation starts but is not answered
	listDown    bool                                    // the VMs cannot be listed
	log         []string                                // "created:owner", "destroy:owner", ...
	nextIP      int
	onDestroy   func(owner string)
}

func newFakeInfra() *fakeInfra {
	return &fakeInfra{jobs: map[string]*infraJob{}, deployments: map[string]map[string]map[string]string{},
		tokens: map[[2]string]time.Time{}, hold: map[string]chan struct{}{}, failCreate: map[string]string{},
		destroyFail: map[string]string{}, busy: map[string]int{}}
}

func (f *fakeInfra) set(change func(f *fakeInfra)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *fakeInfra) events() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

func (f *fakeInfra) count(prefix string) int {
	n := 0
	for _, e := range f.events() {
		if strings.HasPrefix(e, prefix) {
			n++
		}
	}
	return n
}

// vms lists the owners whose VM exists.
func (f *fakeInfra) vms() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, byKey := range f.deployments {
		for _, d := range byKey {
			out = append(out, d["owner"])
		}
	}
	sort.Strings(out)
	return out
}

func (f *fakeInfra) newJob(kind, key string) *infraJob {
	job := &infraJob{ID: "infra-" + strconv.Itoa(len(f.jobs)+1), Kind: kind, State: "running", key: key}
	f.jobs[job.ID] = job
	return job
}

func (j *infraJob) fail(code string) {
	j.State = "failed"
	j.Error = &struct{ Code, Message string }{code, code + ": secret-free detail from the infra manager"}
}

func (f *fakeInfra) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Internal-Key") != infraKey {
		writeJSON(w, 401, j{"status": "FAILED", "error": "UNAUTHORIZED"})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/infra/v1")
	var in map[string]any
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	str := func(k string) string { s, _ := in[k].(string); return s }
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case path == "/health":
		writeJSON(w, 200, j{"status": "SUCCESS", "ok": true})
	case path == "/tokens":
		group, owner := r.URL.Query().Get("group"), r.URL.Query().Get("owner")
		list := []j{}
		for k, exp := range f.tokens {
			if (group == "" || k[0] == group) && (owner == "" || k[1] == owner) {
				list = append(list, j{"group": k[0], "owner": k[1], "expiresAt": exp.UTC().Format(time.RFC3339)})
			}
		}
		writeJSON(w, 200, j{"status": "SUCCESS", "tokens": list})
	case path == "/deployments" && r.Method == http.MethodGet:
		if f.listDown {
			writeJSON(w, 503, j{"status": "FAILED", "error": "UNAVAILABLE"})
			return
		}
		list := []map[string]string{}
		for _, d := range f.deployments[r.URL.Query().Get("name")] {
			list = append(list, d)
		}
		for _, job := range f.jobs { // as the real one: also VMs only just being created
			name, stateKey, _ := strings.Cut(job.key, "/")
			if job.Kind == "apply" && job.State == "running" && name == r.URL.Query().Get("name") {
				role := "user"
				if strings.HasPrefix(stateKey, "data-provider") {
					role = "data-provider"
				}
				list = append(list, map[string]string{"stateKey": stateKey, "role": role})
			}
		}
		writeJSON(w, 200, j{"status": "SUCCESS", "deployments": list})
	case path == "/deployments":
		role, owner, name := str("role"), str("owner"), str("name")
		stateKey := role
		if k := str("instanceKey"); k != "" {
			stateKey += "-" + k
		}
		job := f.newJob("apply", name+"/"+stateKey)
		f.log = append(f.log, "create:"+owner+":"+role+":"+str("group")+":"+name)
		f.nextIP++
		ip := "10.0.0." + strconv.Itoa(f.nextIP)
		if role == "user" {
			ip = "127.0.0.1"
		}
		hold, code := f.hold[owner], f.failCreate[owner]
		finish := func() {
			if code != "" {
				job.fail(code)
			} else {
				if f.deployments[name] == nil {
					f.deployments[name] = map[string]map[string]string{}
				}
				f.deployments[name][stateKey] = map[string]string{"stateKey": stateKey, "role": role, "owner": owner,
					"group": str("group"), "vmName": "FL-VM", "resourceGroup": "rg-" + owner}
				job.State, job.Outputs = "succeeded", map[string]string{"publicIp": ip, "vmName": "FL-VM"}
			}
			f.log = append(f.log, "created:"+owner)
		}
		if hold == nil {
			finish()
		} else {
			go func() {
				<-hold
				f.mu.Lock()
				defer f.mu.Unlock()
				finish()
			}()
		}
		if f.loseReply == owner {
			panic(http.ErrAbortHandler)
		}
		writeJSON(w, 202, j{"status": "SUCCESS", "jobId": job.ID, "alreadyRunning": false})
	case strings.HasPrefix(path, "/jobs/"):
		job := f.jobs[strings.TrimPrefix(path, "/jobs/")]
		if job == nil {
			writeJSON(w, 404, j{"status": "FAILED", "error": "JOB_NOT_FOUND"})
			return
		}
		view := j{"id": job.ID, "kind": job.Kind, "state": job.State, "events": []any{}, "outputs": job.Outputs}
		if job.Error != nil {
			view["error"] = j{"code": job.Error.Code, "message": job.Error.Message}
			// The real one also reports a refused Azure access as an event.
			if strings.HasPrefix(job.Error.Code, "AZURE_") {
				view["events"] = []any{j{"seq": 1, "step": "Azure access", "status": "error", "message": job.Error.Message}}
			}
		}
		writeJSON(w, 200, j{"status": "SUCCESS", "job": view})
	case path == "/deployments/destroy":
		name, stateKey := str("name"), str("stateKey")
		d := f.deployments[name][stateKey]
		if d == nil {
			for _, job := range f.jobs {
				if job.Kind == "apply" && job.State == "running" && job.key == name+"/"+stateKey {
					f.log = append(f.log, "destroy-busy:"+strings.TrimPrefix(stateKey, "data-provider-"))
					writeJSON(w, 409, j{"status": "FAILED", "error": "DEPLOYMENT_BUSY"})
					return
				}
			}
			writeJSON(w, 404, j{"status": "FAILED", "error": "DEPLOYMENT_NOT_FOUND"})
			return
		}
		owner := d["owner"]
		if f.busy[owner] > 0 {
			f.busy[owner]--
			f.log = append(f.log, "destroy-busy:"+owner)
			writeJSON(w, 409, j{"status": "FAILED", "error": "DEPLOYMENT_BUSY",
				"message": "another operation is already running for this deployment"})
			return
		}
		if f.onDestroy != nil {
			f.onDestroy(owner)
		}
		job := f.newJob("destroy", name+"/"+stateKey)
		if code := f.destroyFail[owner]; code != "" {
			job.fail(code)
			f.log = append(f.log, "destroy-failed:"+owner)
		} else {
			job.State = "succeeded"
			delete(f.deployments[name], stateKey)
			f.log = append(f.log, "destroy:"+owner)
		}
		writeJSON(w, 202, j{"status": "SUCCESS", "jobId": job.ID})
	default:
		http.NotFound(w, r)
	}
}

// --- the session gateway ---

type fakeGateway struct {
	vms     string
	keyPEM  []byte
	port    int
	mu      sync.Mutex
	joined  map[string]bool // credential_id
	noJoin  bool
	hold    chan struct{} // a running training waits for it
	fail    bool          // execute_command fails
	execs   int
	stopped int      // execute_command cancelled by the orchestrator
	denied  []string // calls refused for a bad token
	keys    map[string]*rsa.PublicKey
	secrets []string // VM secrets and tokens seen, for the leak test
}

func (g *fakeGateway) set(change func(g *fakeGateway)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	change(g)
}

func (g *fakeGateway) get() fakeGatewayState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return fakeGatewayState{g.execs, g.stopped, len(g.joined), slices.Clone(g.denied), slices.Clone(g.secrets)}
}

type fakeGatewayState struct {
	execs, stopped, joined int
	denied, secrets        []string
}

// settings reads the compose override the orchestrator wrote for the gateway.
func (g *fakeGateway) settings() (issuer, jwksURL string) {
	b, _ := os.ReadFile(filepath.Join(g.vms, "127.0.0.1", "override.yaml"))
	value := func(key string) string {
		if m := regexp.MustCompile(key + `: "([^"]*)"`).FindSubmatch(b); m != nil {
			return string(m[1])
		}
		return ""
	}
	return value("KEYCLOAK_ISSUER"), value("KEYCLOAK_JWKS_URL")
}

// verify checks a token the way the real gateway does: RS256 by a key of the
// configured JWKS, the issuer, the client and the role.
func (g *fakeGateway) verify(token, azp, role string) (jwt.MapClaims, error) {
	issuer, jwksURL := g.settings()
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		g.mu.Lock()
		defer g.mu.Unlock()
		if k := g.keys[kid]; k != nil {
			return k, nil
		}
		resp, err := http.Get(jwksURL)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var set struct {
			Keys []struct{ Kty, Kid, Use, Alg, N, E string }
		}
		if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
			return nil, err
		}
		for _, k := range set.Keys {
			n, _ := base64.RawURLEncoding.DecodeString(k.N)
			e, _ := base64.RawURLEncoding.DecodeString(k.E)
			if k.Kid == kid && k.Kty == "RSA" && k.Use == "sig" && k.Alg == "RS256" {
				g.keys[kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
				return g.keys[kid], nil
			}
		}
		return nil, errors.New("unknown kid")
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(issuer), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil {
		return nil, err
	}
	if claims["azp"] != azp || !slices.Contains(realmRoles(claims), role) || claims["iat"] == nil || claims["jti"] == nil {
		return nil, fmt.Errorf("wrong client, role or claims: %v", claims)
	}
	return claims, nil
}

// join is what a client VM's sidecar does: trade the VM secret for a token,
// which the gateway checks against parties.json.
func (g *fakeGateway) join(vm string) {
	raw, err := os.ReadFile(filepath.Join(vm, "credential"))
	if err != nil {
		return
	}
	var cred struct {
		ID     string `json:"credential_id"`
		Secret string `json:"offline_token"`
		URL    string `json:"aaa_url"`
	}
	if json.Unmarshal(raw, &cred) != nil {
		return
	}
	g.mu.Lock()
	done := g.joined[cred.ID]
	g.mu.Unlock()
	if done {
		return
	}
	var parties struct {
		JobID   string `json:"job_id"`
		Parties []struct{ ID, Name string }
	}
	b, _ := os.ReadFile(filepath.Join(g.vms, "127.0.0.1", "parties.json"))
	if json.Unmarshal(b, &parties) != nil || !strings.HasPrefix(cred.ID, parties.JobID+".") {
		return
	}
	body, _ := json.Marshal(map[string]string{"credential_id": cred.ID, "offline_token": cred.Secret})
	resp, err := http.Post(cred.URL+"/p3dx/fl/vm-token", "application/json", strings.NewReader(string(body)))
	if err != nil {
		return
	}
	defer resp.Body.Close()
	var out struct {
		Token   string `json:"access_token"`
		Expires int    `json:"expires_in"`
		Until   string `json:"contract_valid_until"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&out) != nil {
		return
	}
	claims, err := g.verify(out.Token, "flotilla-vm", "provider")
	ok := err == nil && out.Expires == 300 && out.Until != ""
	ok = ok && slices.ContainsFunc(parties.Parties, func(p struct{ ID, Name string }) bool {
		return p.ID == claims["sub"] && p.Name == claims["preferred_username"]
	})
	g.mu.Lock()
	defer g.mu.Unlock()
	g.secrets = append(g.secrets, cred.Secret, out.Token)
	if !ok {
		g.denied = append(g.denied, fmt.Sprintf("client %s: %v %v", cred.ID, err, claims))
		return
	}
	g.joined[cred.ID] = true
}

func (g *fakeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if _, err := g.verify(token, "p3dx-fl-orchestrator", "fl-orchestrator"); err != nil {
		g.mu.Lock()
		g.denied = append(g.denied, r.URL.Path+": "+err.Error())
		g.mu.Unlock()
		writeJSON(w, 401, j{"status": "FAILED", "error": "INVALID_TOKEN"})
		return
	}
	g.mu.Lock()
	g.secrets = append(g.secrets, token)
	g.mu.Unlock()
	switch r.URL.Path {
	case "/client_status":
		vms, _ := filepath.Glob(filepath.Join(g.vms, "10.*"))
		g.mu.Lock()
		silent := g.noJoin
		g.mu.Unlock()
		for _, vm := range vms {
			if _, err := os.Stat(filepath.Join(vm, "started")); err == nil && !silent {
				g.join(vm)
			}
		}
		issued, _ := os.ReadFile(filepath.Join(g.vms, "127.0.0.1", "parties.json"))
		var parties struct {
			JobID string `json:"job_id"`
		}
		_ = json.Unmarshal(issued, &parties)
		clients := j{}
		g.mu.Lock()
		for id := range g.joined {
			if strings.HasPrefix(id, parties.JobID+".") {
				clients[id] = j{}
			}
		}
		g.mu.Unlock()
		writeJSON(w, 200, j{"clients": clients})
	case "/execute_command":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.mu.Lock()
		g.execs++
		hold, fail := g.hold, g.fail
		g.mu.Unlock()
		if hold == nil {
			done := make(chan struct{})
			time.AfterFunc(200*time.Millisecond, func() { close(done) })
			hold = done
		}
		select {
		case <-hold:
		case <-r.Context().Done():
			g.mu.Lock()
			g.stopped++
			g.mu.Unlock()
			return
		}
		if fail {
			writeJSON(w, 500, j{"message": "Traceback: KeyError in flo_server"})
			return
		}
		writeJSON(w, 200, j{"message": "Training finished"})
	case "/get_latest_gm":
		w.Header().Set("Content-Disposition", `attachment; filename="global_model_round_2.pt"`)
	case "/query_past":
		writeJSON(w, 200, j{"status": "completed", "last_checkpoint_round": 3,
			"global_validation_metrics": j{"accuracy": []float64{0.1, 0.5, 0.8}, "loss": []float64{2, 1, 0.5}},
			"session_config":            j{"termination_condition_args": j{"max_rounds": 3}}})
	default:
		http.NotFound(w, r)
	}
}

// --- the world ---

type world struct {
	t     *testing.T
	root  string
	vms   string
	gov   *fakeGov
	infra *fakeInfra
	gw    *fakeGateway
	cfg   *config.Config

	front   *httptest.Server // the orchestrator's address, also across restarts
	handler atomic.Pointer[http.Handler]
	srv     *Server
	tune    func(*Server) // applied on every boot, before Start

	mu        sync.Mutex
	responses []string // every HTTP answer of the orchestrator but the key download
}

func newWorld(t *testing.T) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{t: t, root: root, vms: filepath.Join(root, "vms"), infra: newFakeInfra(),
		gov: &fakeGov{stop: map[string]bool{}, ended: map[string]bool{}, unknown: map[string]bool{}}}
	must(os.MkdirAll(filepath.Join(w.vms, "checkpoints"), 0o755))

	jwks := jwksServer(t)
	kc := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			writeJSON(rw, 200, j{"access_token": serviceToken, "expires_in": 300})
			return
		}
		jwks.Config.Handler.ServeHTTP(rw, r)
	}))
	gov := httptest.NewServer(w.gov)
	infra := httptest.NewServer(w.infra)
	t.Cleanup(kc.Close)
	t.Cleanup(gov.Close)
	t.Cleanup(infra.Close)
	w.startGateway()

	w.front = httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(w.front.Close)

	signing, err := os.ReadFile(filepath.Join(sharedDir, "gateway-signing.key"))
	must(err)
	must(os.MkdirAll(filepath.Join(root, "fl-jobs"), 0o700))
	must(os.WriteFile(filepath.Join(root, "fl-jobs", "gateway-signing.key"), signing, 0o600))

	w.cfg = &config.Config{
		KeycloakBaseURL: kc.URL, KeycloakRealm: realm,
		KeycloakClientID: "p3dx-fl-orchestrator", KeycloakClientSecret: keycloakSecret, FlotillaVMClientID: "flotilla-vm",
		InfraManagerURL: infra.URL, InfraManagerKey: infraKey,
		ServiceRoot: root, FLOutputStateDir: filepath.Join(root, "fl-owner"), TeardownStateDir: filepath.Join(root, "teardown"),
		GatewayCAKeyPath: filepath.Join(sharedDir, "ca.key"), GatewayCACertPath: filepath.Join(sharedDir, "ca.pem"),
		GatewayCertRecordsDir: filepath.Join(root, "certs"),
		GovLayerURL:           gov.URL + "/api/v1", AAAURL: gov.URL, AAAPublicURL: w.front.URL,
		GatewayDir: "/etc/flotilla-gateway", SidecarDir: "/etc/flotilla-sidecar", VMFlotillaDir: "flotilla",
		GatewayRESTPort: w.gw.port, SSHUser: w.vms, SSHPort: "22",
		VMCredentialClaimTTL: time.Hour, OwnerWaitTimeout: time.Minute, GatewayReadyTimeout: 5 * time.Second,
		AutoTeardown: true, RunRetention: time.Hour,
		RMQURL: "amqp://orch:" + rmqPassword + "@127.0.0.1:1/", RMQQueue: "fl-request",
		JobsDir: filepath.Join(root, "fl-jobs"), OutputDir: filepath.Join(root, "fl-output"),
		TokenWait: 20 * time.Second, JoinWait: 20 * time.Second, ReportInterval: 100 * time.Millisecond,
	}
	return w
}

// startGateway serves the session gateway with whatever certificate the
// orchestrator installed on the server VM, for the key whose CSR that VM gave.
func (w *world) startGateway() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "gw"}}, key)
	must(err)
	must(os.WriteFile(filepath.Join(w.vms, "tls.csr"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), 0o644))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	w.gw = &fakeGateway{vms: w.vms, joined: map[string]bool{}, keys: map[string]*rsa.PublicKey{},
		keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	w.gw.port = listener.Addr().(*net.TCPAddr).Port
	server := &http.Server{Handler: w.gw, ErrorLog: quietLog()}
	go func() {
		_ = server.Serve(tls.NewListener(listener, &tls.Config{
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				crt, err := os.ReadFile(filepath.Join(w.vms, "127.0.0.1", "tls.crt"))
				if err != nil {
					return nil, err
				}
				cert, err := tls.X509KeyPair(crt, w.gw.keyPEM)
				return &cert, err
			},
		}))
	}()
	w.t.Cleanup(func() { _ = server.Close() })
}

func (w *world) serve(rw http.ResponseWriter, r *http.Request) {
	h := w.handler.Load()
	if h == nil {
		http.Error(rw, "not started", http.StatusServiceUnavailable)
		return
	}
	// The stream never ends and the key download hands out a key on purpose.
	if strings.HasSuffix(r.URL.Path, "/stream") || strings.HasSuffix(r.URL.Path, "/private-key") {
		(*h).ServeHTTP(rw, r)
		return
	}
	rec := httptest.NewRecorder()
	(*h).ServeHTTP(rec, r)
	w.mu.Lock()
	if !strings.HasSuffix(r.URL.Path, "/fl/vm-token") || rec.Code != http.StatusOK { // that one hands out a token on purpose
		w.responses = append(w.responses, r.URL.Path+" "+rec.Body.String())
	}
	w.mu.Unlock()
	for k, v := range rec.Header() {
		rw.Header()[k] = v
	}
	rw.WriteHeader(rec.Code)
	_, _ = rw.Write(rec.Body.Bytes())
}

// boot starts the orchestrator (again) on the world's directories.
func (w *world) boot() *world {
	w.t.Helper()
	srv := New(w.cfg)
	srv.infra.PollInterval = 20 * time.Millisecond
	srv.flow.SetWaits(w.cfg.JoinWait, 30*time.Millisecond, 30*time.Millisecond)
	waits := &srv.runner.Waits
	waits.TokenPoll, waits.ReportRetry, waits.ReportTimeout = 30*time.Millisecond, 50*time.Millisecond, 3*time.Second
	waits.OutputRetry, waits.Cleanup, waits.CreationRetry = 20*time.Millisecond, 30*time.Millisecond, 30*time.Millisecond
	waits.Leftover = 20 * time.Millisecond
	if w.tune != nil {
		w.tune(srv)
	}
	w.srv = srv
	h := srv.Handler()
	w.handler.Store(&h)
	srv.resume()
	w.t.Cleanup(func() {
		srv.runner.Close()
		// Deletions run on their own goroutines; let them finish writing.
		for _, job := range srv.jobs.All() {
			deadline := time.Now().Add(10 * time.Second)
			for srv.teardown.Running(job.JobID) && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
		}
	})
	return w
}

// crash stops the orchestrator the way a process stop does.
func (w *world) crash() {
	w.handler.Store(nil)
	w.srv.runner.Close()
}

// --- messages ---

type contractSpec struct {
	job, contract string
	providers     []string
	consumer      string
	validFor      time.Duration
	change        func(contract map[string]any)
}

func userID(name string) string { return "uid-" + name }

// message is gov_layer's queue message (see fljob/testdata), with a fresh
// Azure token stored for every provider unless the test says otherwise.
func (w *world) message(c contractSpec) []byte {
	w.t.Helper()
	if c.consumer == "" {
		c.consumer = "carol"
	}
	if c.providers == nil {
		c.providers = []string{"alice", "bob"}
	}
	if c.validFor == 0 {
		c.validFor = time.Hour
	}
	signature := j{"value": "c2ln", "algorithm": "RSA-SHA256"}
	var providers, machines []any
	for _, p := range c.providers {
		providers = append(providers, j{"userId": userID(p), "name": p, "signature": signature,
			"config": j{"catId": "d-" + p, "datasetName": "d", "datasetVisibility": "PRIVATE"}})
		machines = append(machines, j{"userId": userID(p), "name": p, "signature": signature,
			"config": j{"forProvider": userID(p), "instance_size": "Standard_B2s_v2"}})
	}
	contract := map[string]any{
		"contractId": c.contract, "technique": "FL", "purpose": "test", "contractHash": "sha256:ab",
		"validity": j{"createdAt": time.Now().UTC().Format(time.RFC3339),
			"validUntil": time.Now().Add(c.validFor).UTC().Format(time.RFC3339Nano)},
		"parties": map[string]any{
			"consumer": j{"userId": userID(c.consumer), "name": c.consumer, "signature": signature,
				"config": j{"resultUrl": "u", "numRounds": 3, "localEpochs": 1, "learningRate": 0.01, "batchSize": 16}},
			"provider": providers, "infra_provider": machines,
		},
	}
	if c.change != nil {
		c.change(contract)
	}
	must(os.WriteFile(filepath.Join(w.vms, "checkpoints", "model_"+c.job+"_round_3.pt"), []byte("MODEL-"+c.job), 0o644))
	b, err := json.Marshal(j{"jobId": c.job, "contract": contract})
	must(err)
	return b
}

// tokens stores a token for each owner under the contract, valid for ttl.
func (w *world) tokens(contract string, ttl time.Duration, owners ...string) {
	w.infra.set(func(f *fakeInfra) {
		for _, o := range owners {
			f.tokens[[2]string{contract, o}] = time.Now().Add(ttl)
		}
	})
}

// acks records how a delivery was settled.
type acks struct {
	mu  sync.Mutex
	got []string
}

func (a *acks) add(s string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.got = append(a.got, s)
	return nil
}
func (a *acks) Ack(uint64, bool) error { return a.add("ack") }
func (a *acks) Nack(_ uint64, _ bool, requeue bool) error {
	return a.add(fmt.Sprintf("nack requeue=%t", requeue))
}
func (a *acks) Reject(_ uint64, requeue bool) error {
	return a.add(fmt.Sprintf("reject requeue=%t", requeue))
}

// deliver puts a message through the queue consumer and returns how it was
// settled.
func (w *world) deliver(id string, body []byte) string {
	a := &acks{}
	consumer := &flqueue.Consumer{Accept: w.srv.runner.Accept, RetryPause: time.Millisecond}
	consumer.Handle(context.Background(), amqp.Delivery{Acknowledger: a, MessageId: id, Body: body})
	return strings.Join(a.got, ",")
}

// send delivers a job with fresh tokens for its providers.
func (w *world) send(c contractSpec) {
	w.t.Helper()
	body := w.message(c)
	if c.providers == nil {
		c.providers = []string{"alice", "bob"}
	}
	w.tokens(c.contract, time.Hour, c.providers...)
	if got := w.deliver(c.job, body); got != "ack" {
		w.t.Fatalf("message settled %q, want ack", got)
	}
}

// --- looking ---

const patience = 40 * time.Second

func (w *world) wait(what string, ok func() bool) {
	w.t.Helper()
	deadline := time.Now().Add(patience)
	for !ok() {
		if time.Now().After(deadline) {
			w.t.Fatalf("timed out waiting for %s\n%s", what, w.describe())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (w *world) describe() string {
	var b strings.Builder
	for _, job := range w.srv.jobs.All() {
		fmt.Fprintf(&b, "job %s result=%q message=%q started=%t\n", job.JobID, job.Result, job.Message, job.Started)
		for _, run := range w.srv.store.SubmissionRuns(job.JobID) {
			snap, _ := w.srv.store.Get(run.Token)
			for _, e := range snap.Events {
				fmt.Fprintf(&b, "  %s: %s %s %s\n", run.Username, e.Step, e.Status, e.Message)
			}
		}
	}
	fmt.Fprintf(&b, "infra: %v\n", w.infra.events())
	fmt.Fprintf(&b, "gateway refused: %v\n", w.gw.get().denied)
	for _, r := range w.gov.reports {
		fmt.Fprintf(&b, "report %s %s %s\n", r.Job, r.Status, r.Message)
	}
	return b.String()
}

func (w *world) job(id string) fljob.Job {
	job, _ := w.srv.jobs.Get(id)
	return job
}

// finished waits for the job to end, gov_layer to have the final report and
// every deletion to be done, and returns that report.
func (w *world) finished(id string) govReport {
	w.t.Helper()
	w.wait("the end of "+id, func() bool {
		job := w.job(id)
		return job.Ended() && !job.ReportPending && !job.CleanupPending && len(w.gov.finals(id)) > 0
	})
	finals := w.gov.finals(id)
	if len(finals) != 1 {
		w.t.Fatalf("job %s was reported as ended %d times: %+v", id, len(finals), finals)
	}
	return finals[0]
}

// event reports whether username's run of the job has a matching event.
func (w *world) event(id, username, role, step, status, message string) bool {
	for _, run := range w.srv.store.SubmissionRuns(id) {
		if run.Username == username && run.Role == role {
			snap, _ := w.srv.store.Get(run.Token)
			return slices.ContainsFunc(snap.Events, func(e vmsession.Event) bool {
				return e.Step == step && e.Status == status && strings.Contains(e.Message, message)
			})
		}
	}
	return false
}

// panelsSay reports whether any panel of the job holds the text.
func (w *world) panelsSay(id, text string) bool {
	for _, run := range w.srv.store.SubmissionRuns(id) {
		snap, _ := w.srv.store.Get(run.Token)
		if slices.ContainsFunc(snap.Events, func(e vmsession.Event) bool { return strings.Contains(e.Message, text) }) {
			return true
		}
	}
	return false
}

// rewrite changes a saved JSON file, as a kill at the wrong moment leaves it.
func (w *world) rewrite(path string, change func(map[string]any)) {
	w.t.Helper()
	b, err := os.ReadFile(path)
	must(err)
	var saved map[string]any
	must(json.Unmarshal(b, &saved))
	change(saved)
	b, err = json.Marshal(saved)
	must(err)
	must(os.WriteFile(path, b, 0o600))
}

func userToken(t *testing.T, name string) string {
	return mint(t, jwt.MapClaims{"preferred_username": name, "sub": userID(name)})
}

// request is one call of name's to the orchestrator over HTTP.
func (w *world) request(name, method, path string, body any) (int, map[string]any, []byte) {
	w.t.Helper()
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, w.front.URL+path, reader)
	must(err)
	if name != "" {
		req.Header.Set("Authorization", "Bearer "+userToken(w.t, name))
	}
	resp, err := http.DefaultClient.Do(req)
	must(err)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, raw
}

// runs is GET vm-provisioning/runs as name sees it.
func (w *world) runs(name, id string) []map[string]any {
	w.t.Helper()
	code, out, raw := w.request(name, "GET", "/p3dx/vm-provisioning/runs?submissionId="+id, nil)
	if code != 200 {
		w.t.Fatalf("runs: %d %s", code, raw)
	}
	var runs []map[string]any
	for _, r := range out["runs"].([]any) {
		runs = append(runs, r.(map[string]any))
	}
	return runs
}

// needs is the needs of name's provider run.
func (w *world) needs(name, id string) string {
	for _, r := range w.runs(name, id) {
		if r["role"] == "data-provider" {
			s, _ := r["needs"].(string)
			return s
		}
	}
	return ""
}
