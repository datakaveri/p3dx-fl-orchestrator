package postapply

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"path"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/config"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
)

// Emit reports one provisioning step (the same events the SSE stream shows).
type Emit func(step, status, message string)

// ContractGate is gov_layer's say on whether a job's contract may get a
// gateway certificate (*fljob.Store); a stub in tests.
type ContractGate interface {
	GatewayAuthorization(ctx context.Context, jobID string, now time.Time) (*gatewayca.Authorization, error)
}

// Runner holds what the post-apply steps need.
type Runner struct {
	cfg  *config.Config
	ca   *gatewayca.CA
	gate ContractGate

	// override is the compose override that makes a session gateway trust the
	// orchestrator's own tokens.
	override []byte
}

// New builds a Runner. ca signs gateway certificates, for contracts gate
// confirms. The orchestrator signs the gateway's tokens itself: issuer, with
// the keys at jwksURL.
func New(cfg *config.Config, ca *gatewayca.CA, gate ContractGate, issuer, jwksURL string) *Runner {
	quote := func(v string) string { // a YAML string; compose expands "$"
		b, _ := json.Marshal(strings.ReplaceAll(v, "$", "$$"))
		return string(b)
	}
	override := []byte("services:\n  gateway:\n    environment:\n" +
		"      KEYCLOAK_ISSUER: " + quote(issuer) + "\n" +
		"      KEYCLOAK_JWKS_URL: " + quote(jwksURL) + "\n")
	return &Runner{cfg: cfg, ca: ca, gate: gate, override: override}
}

// GatewayCert is a gateway certificate issued by the orchestrator's CA, with
// the contract it was issued for.
type GatewayCert struct {
	Serial      string
	CertPEM     string
	CAPEM       string
	Fingerprint string
	NotAfter    string // RFC 3339
	ContractID  string
	JobID       string
	ValidUntil  string // RFC 3339
	Parties     []gatewayca.Party
}

func (r *Runner) home(rel string) string {
	if strings.HasPrefix(r.cfg.VMFlotillaDir, "/") {
		return path.Join(r.cfg.VMFlotillaDir, rel)
	}
	return "~/" + path.Join(r.cfg.VMFlotillaDir, rel)
}

// install writes content to dst on the VM as the gateway uid, via stdin.
func (r *Runner) install(t SSHTarget, dst, mode string, content []byte) error {
	uid := r.cfg.GatewayUID
	_, err := t.Run(fmt.Sprintf("sudo install -m %s -o %s -g %s /dev/stdin %s", mode, uid, uid, shellQuote(dst)), content)
	return err
}

// recordRetry is how long to wait before a certificate the database did not
// take is issued again.
const recordRetry = time.Second

// SecureGateway runs "Securing gateway" on a new server VM and returns the
// issued certificate (whose CA and fingerprint flauto needs).
func (r *Runner) SecureGateway(t SSHTarget, serverIP, jobID string, emit Emit) (*GatewayCert, error) {
	emit("Securing gateway", "running", "Reading the gateway's certificate request")
	csr, err := t.RunRetry("sudo cat "+shellQuote(path.Join(r.cfg.GatewayDir, "tls.csr")), nil, 10, 6*time.Second)
	if err != nil || !strings.Contains(csr, "CERTIFICATE REQUEST") {
		return nil, fmt.Errorf("read gateway CSR: %v", err)
	}

	emit("Securing gateway", "running", "Checking the contract with the governance layer")
	ip := net.ParseIP(strings.TrimSpace(serverIP))
	if ip == nil {
		return nil, fmt.Errorf("gateway certificate: server IP %q is not an IP address", serverIP)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	auth, err := r.gate.GatewayAuthorization(ctx, jobID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("gateway certificate: %w", err)
	}

	emit("Securing gateway", "running", "Issuing the gateway certificate")
	issued, err := r.ca.Issue(csr, ip, *auth, time.Now())
	// While the database is away it is tried until the session is stopped, or
	// its contract ends.
	for errors.Is(err, gatewayca.ErrNotRecorded) && t.ctx().Err() == nil {
		log.Printf("[post-apply] %s: %v; trying again", jobID, err)
		select {
		case <-t.ctx().Done():
		case <-time.After(recordRetry):
		}
		issued, err = r.ca.Issue(csr, ip, *auth, time.Now())
	}
	if err != nil {
		return nil, fmt.Errorf("gateway certificate: %w", err)
	}
	cert := GatewayCert{
		Serial: issued.Serial, CertPEM: string(issued.CertPEM), CAPEM: string(r.ca.CAPEM()),
		Fingerprint: issued.FingerprintSHA256, NotAfter: issued.NotAfter.UTC().Format(time.RFC3339),
		ContractID: auth.ContractID, JobID: auth.JobID, ValidUntil: auth.ValidUntil.UTC().Format(time.RFC3339),
		Parties: auth.Parties,
	}

	parties, _ := json.MarshalIndent(map[string]any{
		"contract_id": cert.ContractID, "job_id": cert.JobID, "valid_until": cert.ValidUntil, "parties": cert.Parties,
	}, "", "  ")
	for _, f := range []struct {
		name    string
		content []byte
	}{{"tls.crt", []byte(cert.CertPEM)}, {"ca.crt", []byte(cert.CAPEM)}, {"parties.json", parties}} {
		if err := r.install(t, path.Join(r.cfg.GatewayDir, f.name), "0644", f.content); err != nil {
			return nil, fmt.Errorf("write %s: %w", f.name, err)
		}
	}

	// Compose reads this file next to docker-compose.yaml by itself.
	if _, err := t.Run("cd "+r.home("deployment")+" && sudo tee docker-compose.override.yaml >/dev/null", r.override); err != nil {
		return nil, fmt.Errorf("write gateway settings: %w", err)
	}
	emit("Securing gateway", "running", "Starting the gateway")
	if _, err := t.Run("cd "+r.home("deployment")+" && sudo docker compose up -d --force-recreate gateway", nil); err != nil {
		return nil, fmt.Errorf("start gateway: %w", err)
	}
	if err := waitHealthy(t, "flotilla-gateway", r.cfg.GatewayReadyTimeout); err != nil {
		return nil, err
	}
	emit("Securing gateway", "ok", fmt.Sprintf("Gateway certificate %s issued for contract %s, valid until %s",
		cert.Serial, cert.ContractID, cert.NotAfter))
	return &cert, nil
}

func waitHealthy(t SSHTarget, container string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		out, err := t.Run("sudo docker inspect -f '{{.State.Health.Status}}' "+container, nil)
		if err == nil && strings.TrimSpace(out) == "healthy" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s not healthy after %s (last: %q %v)", container, timeout, strings.TrimSpace(out), err)
		}
		select {
		case <-t.ctx().Done():
			return t.ctx().Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// ClientInput is what "Connecting to the session" needs for one client VM.
type ClientInput struct {
	JobID        string
	CredentialID string
	Token        []byte // the provider's VM offline token — wiped by DeliverClient
	SelfIP       string // this client VM's public IP (the sidecar's advertised address)
	GatewayHost  string // this job's server VM IP
	CAPEM        string
}

// DeliverClient configures the sidecar on a new client VM, writes the VM
// credential and starts client + sidecar.
func (r *Runner) DeliverClient(t SSHTarget, in ClientInput, emit Emit) error {
	defer wipe(in.Token)
	emit("Connecting to the session", "running", "Configuring the client's gateway sidecar")
	env := fmt.Sprintf("GATEWAY_HOST=%s\nSIDECAR_ADVERTISE_HOST=%s\nAAA_URL=%s\n", in.GatewayHost, in.SelfIP, r.cfg.AAAPublicURL)
	if err := r.install(t, path.Join(r.cfg.SidecarDir, "sidecar.env"), "0644", []byte(env)); err != nil {
		return fmt.Errorf("write sidecar.env: %w", err)
	}
	if err := r.install(t, path.Join(r.cfg.SidecarDir, "ca.crt"), "0644", []byte(in.CAPEM)); err != nil {
		return fmt.Errorf("write ca.crt: %w", err)
	}

	emit("Connecting to the session", "running", "Writing the VM credential")
	credential, err := json.Marshal(map[string]string{
		"credential_id": in.CredentialID, "offline_token": string(in.Token), "aaa_url": r.cfg.AAAPublicURL,
	})
	if err != nil {
		return err
	}
	err = r.install(t, path.Join(r.cfg.SidecarDir, "credential"), "0600", credential)
	wipe(credential)
	if err != nil {
		return fmt.Errorf("write VM credential: %w", err)
	}

	emit("Connecting to the session", "running", "Starting the client and its sidecar")
	if _, err := t.Run("cd "+r.home("")+" && sudo docker compose -f client-compose.yaml up -d", nil); err != nil {
		return fmt.Errorf("start client: %w", err)
	}
	emit("Connecting to the session", "ok", "Client and sidecar started; joining through the session gateway")
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
