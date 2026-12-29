package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInfraManagerConfig(t *testing.T) {
	t.Setenv("INFRA_MANAGER_URL", "")
	t.Setenv("INFRA_MANAGER_KEY", "")
	cfg := Load()
	if cfg.InfraManagerURL != "http://localhost:3003" || cfg.InfraManagerKey != "" {
		t.Fatalf("defaults: %q %q", cfg.InfraManagerURL, cfg.InfraManagerKey)
	}
	t.Setenv("INFRA_MANAGER_URL", "http://infra:3003/")
	t.Setenv("INFRA_MANAGER_KEY", "k")
	cfg = Load()
	if cfg.InfraManagerURL != "http://infra:3003" || cfg.InfraManagerKey != "k" {
		t.Fatalf("set: %q %q", cfg.InfraManagerURL, cfg.InfraManagerKey)
	}
}

func TestDatabaseConfig(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	t.Setenv("STATE_ENCRYPTION_KEY", "")
	if cfg := Load(); cfg.DatabaseURL != "" || cfg.StateKey != "" {
		t.Fatal("there is no default database or key")
	}
	t.Setenv("DATABASE_URL", "postgres://u:p@h/db")
	t.Setenv("STATE_ENCRYPTION_KEY", "k")
	if cfg := Load(); cfg.DatabaseURL != "postgres://u:p@h/db" || cfg.StateKey != "k" {
		t.Fatalf("set: %+v", cfg)
	}
	if got := (&Config{Port: "3002"}).TempDir(); got != filepath.Join(os.TempDir(), "p3dx-fl-orchestrator-3002") {
		t.Fatalf("temporary folder = %q", got)
	}
}

func TestQueueConfig(t *testing.T) {
	for _, k := range []string{"FL_RMQ_URL", "FL_RMQ_QUEUE", "FL_TOKEN_WAIT",
		"FL_JOIN_WAIT", "FL_REPORT_INTERVAL", "VM_CREDENTIAL_CLAIM_TTL"} {
		t.Setenv(k, "")
	}
	cfg := Load()
	if cfg.RMQURL != "" || cfg.VMCredentialClaimTTL != 90*time.Minute {
		t.Fatalf("unset: %q %s", cfg.RMQURL, cfg.VMCredentialClaimTTL)
	}
	t.Setenv("FL_RMQ_URL", "amqp://u:p@h/")
	cfg = Load()
	if cfg.RMQURL != "amqp://u:p@h/" || cfg.RMQQueue != "fl-request" || cfg.VMCredentialClaimTTL != 90*time.Minute ||
		cfg.TokenWait != 2*time.Hour || cfg.JoinWait != 30*time.Minute || cfg.ReportInterval != 2*time.Minute {
		t.Fatalf("defaults: %+v", cfg)
	}
	t.Setenv("FL_RMQ_QUEUE", "q")
	t.Setenv("FL_TOKEN_WAIT", "1m")
	t.Setenv("FL_JOIN_WAIT", "2m")
	t.Setenv("FL_REPORT_INTERVAL", "3s")
	t.Setenv("VM_CREDENTIAL_CLAIM_TTL", "10m")
	cfg = Load()
	if cfg.RMQQueue != "q" ||
		cfg.TokenWait != time.Minute || cfg.JoinWait != 2*time.Minute || cfg.ReportInterval != 3*time.Second ||
		cfg.VMCredentialClaimTTL != 10*time.Minute {
		t.Fatalf("set: %+v", cfg)
	}
}
