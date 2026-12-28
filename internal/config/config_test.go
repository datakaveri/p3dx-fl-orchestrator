package config

import (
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

func TestAutoTeardownConfig(t *testing.T) {
	t.Setenv("AUTO_TEARDOWN", "")
	t.Setenv("TEARDOWN_STATE_DIR", "")
	cfg := Load()
	if !cfg.AutoTeardown || cfg.TeardownStateDir != filepath.Join(cfg.ServiceRoot, "state", "teardown") {
		t.Fatalf("defaults: %v %q", cfg.AutoTeardown, cfg.TeardownStateDir)
	}
	t.Setenv("AUTO_TEARDOWN", "false")
	t.Setenv("TEARDOWN_STATE_DIR", "/var/td")
	cfg = Load()
	if cfg.AutoTeardown || cfg.TeardownStateDir != "/var/td" {
		t.Fatalf("set: %v %q", cfg.AutoTeardown, cfg.TeardownStateDir)
	}
}

func TestQueueModeConfig(t *testing.T) {
	for _, k := range []string{"FL_RMQ_URL", "FL_RMQ_QUEUE", "FL_JOBS_DIR", "FL_OUTPUT_DIR", "FL_TOKEN_WAIT",
		"FL_JOIN_WAIT", "FL_REPORT_INTERVAL", "VM_CREDENTIAL_CLAIM_TTL"} {
		t.Setenv(k, "")
	}
	cfg := Load()
	if cfg.QueueMode() || cfg.VMCredentialClaimTTL != 30*time.Minute {
		t.Fatalf("off by default: %v %s", cfg.QueueMode(), cfg.VMCredentialClaimTTL)
	}
	t.Setenv("FL_RMQ_URL", "amqp://u:p@h/")
	cfg = Load()
	if !cfg.QueueMode() || cfg.RMQQueue != "fl-request" || cfg.VMCredentialClaimTTL != 90*time.Minute ||
		cfg.TokenWait != 2*time.Hour || cfg.JoinWait != 30*time.Minute || cfg.ReportInterval != 2*time.Minute ||
		cfg.JobsDir != filepath.Join(cfg.ServiceRoot, "state", "fl-jobs") ||
		cfg.OutputDir != filepath.Join(cfg.ServiceRoot, "state", "fl-output") {
		t.Fatalf("defaults: %+v", cfg)
	}
	t.Setenv("FL_RMQ_QUEUE", "q")
	t.Setenv("FL_JOBS_DIR", "/j")
	t.Setenv("FL_OUTPUT_DIR", "o")
	t.Setenv("FL_TOKEN_WAIT", "1m")
	t.Setenv("FL_JOIN_WAIT", "2m")
	t.Setenv("FL_REPORT_INTERVAL", "3s")
	t.Setenv("VM_CREDENTIAL_CLAIM_TTL", "10m")
	cfg = Load()
	if cfg.RMQQueue != "q" || cfg.JobsDir != "/j" || cfg.OutputDir != filepath.Join(cfg.ServiceRoot, "o") ||
		cfg.TokenWait != time.Minute || cfg.JoinWait != 2*time.Minute || cfg.ReportInterval != 3*time.Second ||
		cfg.VMCredentialClaimTTL != 10*time.Minute {
		t.Fatalf("set: %+v", cfg)
	}
}
