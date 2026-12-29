// Package httpapi is the fl-orchestrator REST API: it shows the sessions of
// the queued jobs (progress, runs, result, VM clean-up) and gives client VMs
// their gateway tokens. Mounted under /p3dx.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flrun"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govjob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gwtoken"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/keycloak"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postapply"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmcred"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

const maxBodyBytes = 5 * 1024 * 1024

// Server bundles the dependencies shared by every handler.
type Server struct {
	cfg   *config.Config
	store *vmsession.Store
	flow  *flauto.Manager
	prov  *provisioning.Provisioner
	creds *vmcred.Store
	ca    *gatewayca.CA
	// teardown deletes a session's VMs once it is over (and on request).
	teardown *teardown.Manager
	runner   *flrun.Runner
	jobs     *fljob.Store
	keys     *gwtoken.Signer
	infra    *infraclient.Client
	results  floutput.Database
}

// Database is everything the orchestrator keeps (*postgres.DB).
type Database interface {
	fljob.Database
	vmsession.Database
	teardown.Database
	flauto.AccessStore
	gatewayca.Database
	gwtoken.Database
	floutput.Database
}

func New(cfg *config.Config, db Database) *Server {
	ctx := context.Background()
	// The keys first: a wrong encryption key stops here, before anything changes.
	keys, err := gwtoken.LoadOrCreate(ctx, db, cfg.AAAPublicURL)
	if err != nil {
		log.Fatalf("[fl-orchestrator] gateway signing key: %v", err)
	}
	// The orchestrator is the CA for session gateways.
	ca, err := LoadGatewayCA(ctx, db)
	if err != nil {
		log.Fatalf("[fl-orchestrator] gateway CA: %v", err)
	}
	jobs, err := fljob.Open(ctx, db)
	if err != nil {
		log.Fatalf("[fl-orchestrator] saved jobs: %v", err)
	}
	// Runs are saved so their panels can be reopened after a restart.
	store, err := vmsession.NewPersistentStore(ctx, db, cfg.RunRetention,
		func(jobID string) bool { return carriesOn(jobs, jobID) })
	if err != nil {
		log.Fatalf("[fl-orchestrator] provisioning run store: %v", err)
	}
	tokens := keycloak.NewTokenSource(cfg.KeycloakBaseURL, cfg.KeycloakRealm, cfg.KeycloakClientID, cfg.KeycloakClientSecret)
	flow := flauto.NewManager(store, keys.OrchestratorToken, cfg.GatewayRESTPort)
	flow.ConfigureOutput(flauto.OutputConfig{
		VMFlotillaDir: cfg.VMFlotillaDir, SSHUser: cfg.SSHUser, SSHPort: cfg.SSHPort,
		Access: db, TempDir: cfg.TempDir(), GatewayCAPEM: ca.CAPEM(),
	})
	// Sessions run with their job's training settings.
	flow.SetFLConfigSource(jobs)
	creds := vmcred.NewStore(cfg.VMCredentialClaimTTL)
	infra := infraclient.New(cfg.InfraManagerURL, cfg.InfraManagerKey)
	post := postapply.New(cfg, ca, jobs, cfg.AAAPublicURL, cfg.AAAPublicURL+"/p3dx/fl/gateway-keys")
	prov := provisioning.New(cfg, store, flow, creds, post, infra)
	td := teardown.New(teardown.Options{Database: db, Infra: infra, Jobs: jobs, Panels: cleanupPanels{store}})
	s := &Server{cfg: cfg, store: store, flow: flow, prov: prov, creds: creds, ca: ca, teardown: td,
		jobs: jobs, keys: keys, infra: infra, results: db}
	s.runner = flrun.New(flrun.Options{
		Jobs: jobs, Runs: store, Flow: flow, Prov: prov, Creds: creds, Infra: infra, Teardown: td,
		Gov: govjob.New(cfg.GovLayerURL, tokens.Token), Results: db,
	}, flrun.Waits{Token: cfg.TokenWait, Report: cfg.ReportInterval})
	flow.SetWatcher(s.runner)
	flow.SetWaits(cfg.JoinWait, 0, 0)
	return s
}

// LoadGatewayCA loads (or, on first start, creates) the orchestrator's
// gateway CA.
func LoadGatewayCA(ctx context.Context, db gatewayca.Database) (*gatewayca.CA, error) {
	ca, err := gatewayca.LoadOrCreate(ctx, db)
	if err != nil {
		return nil, err
	}
	log.Printf("[fl-orchestrator] gateway CA certificate expires %s", ca.Certificate().NotAfter.UTC().Format("2006-01-02"))
	return ca, nil
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	root := chi.NewRouter()
	root.Use(s.corsMiddleware)
	root.Route("/p3dx", s.registerRoutes)
	return root
}

// corsMiddleware lets only the pages of the websites in CORS_ORIGINS call this
// service from a browser. Calls without an Origin (the VMs, other services) are
// not affected.
func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	var allowed []string
	for _, o := range strings.Split(s.cfg.CORSRaw, ",") {
		// A browser sends lower case and no slash at the end.
		if o = strings.ToLower(strings.TrimRight(strings.TrimSpace(o), "/")); o != "" {
			allowed = append(allowed, o)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if origin := r.Header.Get("Origin"); slices.Contains(allowed, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type,Authorization,X-Internal-Key")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type usernameCtxKey struct{}

// requireJWT verifies the caller's Keycloak access token and stashes their
// preferred_username and subject on the request context, mirroring p3dx-aaa's
// verifyJWT middleware (auth.middleware.js) minus the immudb audit-log call.
// The VMs' gateway tokens are signed by this service, not Keycloak, so they
// never pass here.
func (s *Server) requireJWT(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, j{"status": "FAILED", "error": "MISSING_AUTH_TOKEN"})
			return
		}
		tokenStr := strings.TrimPrefix(auth, "Bearer ")
		tok, err := keycloak.ValidateAccessToken(s.cfg.KeycloakBaseURL, s.cfg.KeycloakRealm, tokenStr)
		if err != nil || !tok.Valid {
			log.Println("[fl-orchestrator] JWT verify error:", err)
			writeJSON(w, http.StatusUnauthorized, j{"status": "FAILED", "error": "INVALID_OR_EXPIRED_TOKEN"})
			return
		}
		// Nor does a token Keycloak itself issued for VMs pass as a user.
		if claims, ok := tok.Claims.(jwt.MapClaims); ok && keycloak.Azp(claims) == gwtoken.VMClient {
			writeJSON(w, http.StatusForbidden, j{"status": "FAILED", "error": "VM_TOKEN_NOT_ALLOWED"})
			return
		}
		username := keycloak.PreferredUsername(tok)
		ctx := context.WithValue(r.Context(), usernameCtxKey{}, username)
		if claims, ok := tok.Claims.(jwt.MapClaims); ok {
			subject, _ := claims["sub"].(string)
			ctx = context.WithValue(ctx, subjectCtxKey{}, subject)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type subjectCtxKey struct{}

func usernameFromCtx(r *http.Request) string {
	username, _ := r.Context().Value(usernameCtxKey{}).(string)
	return username
}

type j = map[string]any

// GET /gateway-ca-cert — the orchestrator's gateway CA certificate, PEM.
func (s *Server) getGatewayCACert(w http.ResponseWriter, r *http.Request) {
	if s.ca == nil {
		writeJSON(w, http.StatusServiceUnavailable, j{"status": "FAILED", "error": "CA_NOT_LOADED"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.ca.CAPEM())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readBody decodes a JSON request body into dst. An empty body is treated as
// an empty object.
func readBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, j{"status": "FAILED", "error": "INVALID_JSON", "message": "Invalid JSON in request body"})
		return false
	}
	return true
}
