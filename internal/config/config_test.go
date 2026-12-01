package config

import (
	"path/filepath"
	"testing"
)

func TestParseDryRunVMs(t *testing.T) {
	got, err := ParseDryRunVMs(" user = 192.0.2.10 , data-provider=198.51.100.20 ")
	if err != nil || len(got) != 2 || got["user"] != "192.0.2.10" || got["data-provider"] != "198.51.100.20" {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := ParseDryRunVMs("  "); err != nil || len(got) != 0 {
		t.Fatalf("empty: got %v, %v", got, err)
	}
	got, err = ParseDryRunVMs("user=192.0.2.10,vm:Client One=198.51.100.20,vm:client-2=198.51.100.30")
	if err != nil || len(got) != 3 || got["vm:Client One"] != "198.51.100.20" || got["vm:client-2"] != "198.51.100.30" {
		t.Fatalf("vm entries: got %v, %v", got, err)
	}
	got, err = ParseDryRunVMs("data-provider=192.0.2.10,user:alice=198.51.100.20")
	if err != nil || len(got) != 2 || got["user:alice"] != "198.51.100.20" {
		t.Fatalf("user entries: got %v, %v", got, err)
	}
	for _, bad := range []string{"user:=192.0.2.10", "user: =192.0.2.10", "user", "user=", "=192.0.2.10", "admin=192.0.2.10", "user=192.0.2.10,", "user=a,,data-provider=b", "vm:=192.0.2.10", "vm: =192.0.2.10"} {
		if _, err := ParseDryRunVMs(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestAzureConfig(t *testing.T) {
	t.Setenv("AZ_SHIM_PATH", "")
	for _, k := range []string{"AZURE_SERVER_CLIENT_ID", "AZURE_SERVER_CLIENT_SECRET", "AZURE_SERVER_TENANT_ID", "AZURE_SERVER_SUBSCRIPTION_ID"} {
		t.Setenv(k, "v")
	}
	cfg := Load()
	if want := filepath.Join(cfg.ServiceRoot, "bin", "az-shim"); cfg.AzShimPath != want {
		t.Errorf("AzShimPath = %q, want %q", cfg.AzShimPath, want)
	}
	if !cfg.AzureServerConfigured() {
		t.Error("server app should be configured")
	}
	t.Setenv("AZURE_SERVER_SUBSCRIPTION_ID", "")
	if !Load().AzureServerConfigured() {
		t.Error("subscription id is optional")
	}
	t.Setenv("AZ_SHIM_PATH", "/opt/az-shim")
	t.Setenv("AZURE_SERVER_CLIENT_SECRET", "")
	cfg = Load()
	if cfg.AzShimPath != "/opt/az-shim" || cfg.AzureServerConfigured() {
		t.Errorf("AzShimPath = %q, configured = %v", cfg.AzShimPath, cfg.AzureServerConfigured())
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
