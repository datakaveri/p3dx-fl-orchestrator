package provisioning

import (
	"reflect"
	"testing"
	"time"
)

func TestStripConflictingAzureAuthVars(t *testing.T) {
	in := []string{
		"PATH=/bin", "HOME=/h", "ARM_CLIENT_ID=x", "ARM_CLIENT_SECRET=x", "ARM_CLIENT_CERTIFICATE_PATH=x",
		"ARM_CLIENT_CERTIFICATE_PASSWORD=x", "ARM_USE_MSI=true", "ARM_USE_OIDC=true", "ARM_OIDC_TOKEN=x",
		"ARM_OIDC_REQUEST_URL=x", "AZURE_CLIENT_ID=x", "AZURE_CLIENT_SECRET=x", "AZURE_FEDERATED_TOKEN_FILE=x",
		"ARM_TENANT_ID=mine", "TF_VAR_role=user", "ARM_SKIP_PROVIDER_REGISTRATION=true", "AZURE_TENANT_ID=keep",
	}
	ours := map[string]bool{"ARM_TENANT_ID": true}
	got := stripEnv(in, func(k string) bool { return !ours[k] && isConflictingAzureAuthVar(k) })
	want := []string{"PATH=/bin", "HOME=/h", "ARM_TENANT_ID=mine", "TF_VAR_role=user", "ARM_SKIP_PROVIDER_REGISTRATION=true", "AZURE_TENANT_ID=keep"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stripEnv = %q\nwant %q", got, want)
	}
	if len(in) != 17 || in[2] != "ARM_CLIENT_ID=x" {
		t.Fatal("stripEnv modified its input")
	}
}

func TestJWTClaims(t *testing.T) {
	exp := time.Unix(1_800_000_000, 0)
	tok := fakeJWT(exp)
	if got, ok := jwtExpiry(tok); !ok || !got.Equal(exp) {
		t.Errorf("jwtExpiry = %v, %v", got, ok)
	}
	if got := jwtTenant(tok); got != "t-guid" {
		t.Errorf("jwtTenant = %q", got)
	}
	for _, bad := range []string{"", "opaque", "a.!!!.c", "a." + "e30" + ".c"} {
		if _, ok := jwtExpiry(bad); ok {
			t.Errorf("jwtExpiry(%q) ok", bad)
		}
	}
}
