package config

import (
	"path/filepath"
	"testing"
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
