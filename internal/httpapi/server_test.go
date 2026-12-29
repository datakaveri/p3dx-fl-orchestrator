package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

const realm = "p3dx"

var signingKey *rsa.PrivateKey

func init() {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	signingKey = k
}

// jwksServer serves the realm's JWKS with signingKey under kid "k1".
func jwksServer(t *testing.T) *httptest.Server {
	pub := signingKey.PublicKey
	jwks := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/"+realm+"/protocol/openid-connect/certs" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(jwks)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mint(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	if _, ok := claims["exp"]; !ok {
		claims["exp"] = time.Now().Add(time.Hour).Unix()
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// newTestServer is a server with two ended jobs, not started: alice asked for
// job-1 (her own and bob's data), carol for job-2.
func newTestServer(t *testing.T) *Server {
	kc := jwksServer(t)
	cfg := &config.Config{
		KeycloakBaseURL: kc.URL, KeycloakRealm: realm,
		KeycloakClientID: "p3dx-fl-orchestrator", GatewayRESTPort: 12345,
		CORSRaw: "http://ui", AAAPublicURL: "http://orch",
		VMCredentialClaimTTL: time.Hour, OwnerWaitTimeout: time.Second, GatewayReadyTimeout: time.Second,
	}
	srv := New(cfg, newDB())
	for _, job := range []fljob.Job{
		{JobID: "job-1", ContractID: "c-1", Result: fljob.ResultCompleted, Consumer: fljob.Person{UserID: "uid-alice", Name: "alice"},
			Providers: []fljob.Provider{{UserID: "uid-alice", Name: "alice"}, {UserID: "uid-bob", Name: "bob"}}},
		{JobID: "job-2", ContractID: "c-2", Result: fljob.ResultCompleted, Consumer: fljob.Person{UserID: "uid-carol", Name: "carol"},
			Providers: []fljob.Provider{{UserID: "uid-dave", Name: "dave"}}},
	} {
		must(srv.jobs.Add(job))
	}
	return srv
}

func do(t *testing.T, h http.Handler, method, path string, hdr map[string]string, body any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

// Only Keycloak's tokens pass as a user: the client VMs' gateway tokens are
// signed by this service and never do.
func TestRequireJWT(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	const runs = "/p3dx/vm-provisioning/runs"

	rec, out := do(t, h, http.MethodGet, runs, nil, nil)
	if rec.Code != http.StatusUnauthorized || out["error"] != "MISSING_AUTH_TOKEN" {
		t.Errorf("no token: %d %v", rec.Code, out)
	}
	rec, out = do(t, h, http.MethodGet, runs, map[string]string{"Authorization": "Bearer garbage"}, nil)
	if rec.Code != http.StatusUnauthorized || out["error"] != "INVALID_OR_EXPIRED_TOKEN" {
		t.Errorf("bad token: %d %v", rec.Code, out)
	}
	expired := mint(t, jwt.MapClaims{"preferred_username": "alice", "exp": time.Now().Add(-time.Hour).Unix()})
	rec, _ = do(t, h, http.MethodGet, runs, map[string]string{"Authorization": "Bearer " + expired}, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expired token: %d", rec.Code)
	}

	vm, err := s.keys.ProviderToken("uid-alice", "alice")
	must(err)
	for _, call := range [][2]string{
		{http.MethodGet, runs},
		{http.MethodGet, "/p3dx/vm-provisioning/private-key?token=x"},
		{http.MethodGet, "/p3dx/vm-provisioning/teardown?jobId=job-1"},
		{http.MethodPost, "/p3dx/vm-provisioning/teardown"},
		{http.MethodGet, "/p3dx/fl-output/job-1"},
		{http.MethodGet, "/p3dx/fl-output/job-1/download"},
	} {
		rec, out = do(t, h, call[0], call[1], map[string]string{"Authorization": "Bearer " + vm}, nil)
		if rec.Code != http.StatusUnauthorized || out["error"] != "INVALID_OR_EXPIRED_TOKEN" {
			t.Errorf("%s with a VM token: %d %v", call[1], rec.Code, out)
		}
		fromKeycloak := mint(t, jwt.MapClaims{"preferred_username": "alice", "azp": "flotilla-vm"})
		rec, out = do(t, h, call[0], call[1], map[string]string{"Authorization": "Bearer " + fromKeycloak}, nil)
		if rec.Code != http.StatusForbidden || out["error"] != "VM_TOKEN_NOT_ALLOWED" {
			t.Errorf("%s with Keycloak's VM token: %d %v", call[1], rec.Code, out)
		}
	}

	rec, _ = do(t, h, http.MethodGet, runs, userAuth(t, "alice"), nil)
	if rec.Code != http.StatusOK {
		t.Errorf("user token: %d", rec.Code)
	}
}

func TestRunsRoute(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	if rec, _ := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/runs", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no JWT: %d", rec.Code)
	}
	mine := s.store.CreateRun(vmsession.RunInfo{Username: "alice", Role: "data-provider", JobID: "job-7", VMName: "p3dx-fl-1"})
	time.Sleep(2 * time.Millisecond)
	owned := s.store.CreateRun(vmsession.RunInfo{Username: "carol", Role: "user", JobID: "job-7", VMName: "p3dx-fl-1", OutputOwner: "alice"})
	s.store.CreateRun(vmsession.RunInfo{Username: "bob", Role: "data-provider", JobID: "job-7"})
	s.store.CreateRun(vmsession.RunInfo{Username: "alice", Role: "user", JobID: "job-8"})

	auth := map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": "alice", "azp": "p3dx-auth-ui"})}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/p3dx/vm-provisioning/runs?jobId=job-7", nil)
	req.Header.Set("Authorization", auth["Authorization"])
	h.ServeHTTP(rec, req)
	var out struct {
		Runs []map[string]any `json:"runs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("runs: %d %s", rec.Code, rec.Body.String())
	}
	if len(out.Runs) != 2 || out.Runs[0]["token"] != owned || out.Runs[1]["token"] != mine {
		t.Fatalf("runs = %v", out.Runs)
	}
	for _, k := range []string{"token", "role", "jobId", "vmName", "status", "vmReady", "createdAt", "updatedAt"} {
		if _, ok := out.Runs[0][k]; !ok {
			t.Errorf("run lacks %q: %v", k, out.Runs[0])
		}
	}
	if len(out.Runs[0]) != 8 {
		t.Errorf("run has extra fields: %v", out.Runs[0])
	}
}

func TestStreamNeedsToken(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	for _, q := range []string{"", "?username=alice&role=user"} {
		rec, out := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/stream"+q, nil, nil)
		if rec.Code != http.StatusBadRequest || out["error"] != "MISSING_TOKEN" {
			t.Errorf("stream%s: %d %v", q, rec.Code, out)
		}
	}
}

// Only the websites in CORS_ORIGINS may call the service from a browser.
func TestCORSOrigins(t *testing.T) {
	for _, c := range []struct{ list, origin, want string }{
		{"http://ui", "http://ui", "http://ui"},
		{" https://P3DX.example/ , http://ui", "https://p3dx.example", "https://p3dx.example"},
		{"http://ui", "https://evil.example", ""},
		{"https://p3dx.example", "https://p3dx.example.evil.example", ""},
		{"https://p3dx.example", "https://p3dx.exampl", ""},
		{"https://p3dx.example", "http://p3dx.example", ""},
		{"http://ui", "null", ""},
		{"http://ui,", "", ""},
		{"", "http://ui", ""},
		{"*", "http://ui", ""},
	} {
		s := newTestServer(t)
		s.cfg.CORSRaw = c.list
		h := s.Handler()
		for _, method := range []string{http.MethodOptions, http.MethodGet} {
			hdr := map[string]string{}
			if c.origin != "" {
				hdr["Origin"] = c.origin
			}
			rec, _ := do(t, h, method, "/p3dx/gateway-ca-cert", hdr, nil)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != c.want {
				t.Errorf("list %q, %s from %q: allowed %q, want %q", c.list, method, c.origin, got, c.want)
			}
			if got := rec.Header().Get("Access-Control-Allow-Headers"); (got != "") != (c.want != "") {
				t.Errorf("list %q, %s from %q: allowed headers %q", c.list, method, c.origin, got)
			}
		}
	}
}

func userAuth(t *testing.T, name string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + mint(t, jwt.MapClaims{"preferred_username": name, "azp": "p3dx-auth-ui"})}
}

func TestPrivateKeyOnlyForRunUser(t *testing.T) {
	s := newTestServer(t)
	h := s.Handler()
	tok := s.store.CreateRun(vmsession.RunInfo{Username: "alice", Role: "user", JobID: "sub-1"})
	rec, out := do(t, h, http.MethodGet, "/p3dx/vm-provisioning/private-key?token="+tok, userAuth(t, "bob"), nil)
	if rec.Code != http.StatusNotFound || out["error"] != "NOT_FOUND_OR_ALREADY_DOWNLOADED" {
		t.Fatalf("other user: %d %v", rec.Code, out)
	}
}

func TestGatewayCACertPublic(t *testing.T) {
	srv := newTestServer(t)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p3dx/gateway-ca-cert", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-pem-file" ||
		!bytes.Equal(rec.Body.Bytes(), srv.ca.CAPEM()) {
		t.Fatalf("got %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if block, _ := pem.Decode(rec.Body.Bytes()); block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("body is not a PEM certificate")
	}
}
