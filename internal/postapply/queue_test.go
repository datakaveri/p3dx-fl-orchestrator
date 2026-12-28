package postapply

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Queue mode: the gateway is told to trust the orchestrator's own tokens
// before it starts, and nobody else is told about a delivered credential.
func TestUseOwnTokens(t *testing.T) {
	t.Setenv("GORACE", "atexit_sleep_ms=0") // or each fake ssh takes a second under -race
	dir := setupFakeSSH(t)
	b := newBackend(t)
	r := b.runner()
	r.UseOwnTokens("http://orch:3002", "http://orch:3002/p3dx/fl/gateway-keys$x")
	if _, err := r.SecureGateway(target, "20.1.2.3", "s1", noEmit); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, c := range readJSONL[sshCall](t, filepath.Join(dir, "calls.jsonl")) {
		switch {
		case strings.Contains(c.Remote, "docker-compose.override.yaml"):
			order = append(order, "override")
			want := "services:\n  gateway:\n    environment:\n" +
				"      KEYCLOAK_ISSUER: \"http://orch:3002\"\n" +
				"      KEYCLOAK_JWKS_URL: \"http://orch:3002/p3dx/fl/gateway-keys$$x\"\n"
			if c.Stdin != want || !strings.Contains(c.Remote, "cd ~/flotilla/deployment && sudo tee ") {
				t.Errorf("override %q via %q", c.Stdin, c.Remote)
			}
		case strings.Contains(c.Remote, "docker compose up"):
			order = append(order, "up")
		}
	}
	if strings.Join(order, ",") != "override,up" {
		t.Fatalf("order = %v", order)
	}
	err := r.DeliverClient(target, ClientInput{SubmissionID: "s1", CredentialID: "c1", Token: []byte("secret"),
		SelfIP: "10.0.0.5", GatewayHost: "20.1.2.3", CAPEM: "ca"}, noEmit)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.aaaCalls != 0 {
		t.Fatalf("told gov_layer about the delivery %d times", b.aaaCalls)
	}
}

func TestCancelledContextKillsSSHAndEndsRetries(t *testing.T) {
	setupFakeSSH(t)
	ctx, cancel := context.WithCancel(context.Background())
	to := target
	to.Ctx = ctx
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	if _, err := to.RunRetry("sleep-test", nil, 10, time.Minute); err == nil {
		t.Fatal("want an error")
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Fatalf("took %s", took)
	}
	if err := waitHealthy(to, "c", time.Minute); err == nil || time.Since(start) > 15*time.Second {
		t.Fatalf("waitHealthy after cancel: %v", err)
	}
}
