package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testTenant = "11111111-1111-1111-1111-111111111111"
	testSub    = "22222222-2222-2222-2222-222222222222"
)

func fakeJWT(t *testing.T, claims string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc([]byte(claims)) + ".sig"
}

func TestRun(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	exp := now.Add(time.Hour)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	goodTok := fakeJWT(t, `{"tid":"`+testTenant+`","exp":`+jsonInt(exp.Unix())+`}`)
	good := write("good", goodTok+"\n")
	expired := write("expired", fakeJWT(t, `{"exp":`+jsonInt(now.Add(-time.Minute).Unix())+`}`))
	noExp := write("noexp", fakeJWT(t, `{"tid":"x"}`))
	opaque := write("opaque", "not-a-jwt")

	baseEnv := map[string]string{"ARM_TENANT_ID": testTenant, "ARM_SUBSCRIPTION_ID": testSub, "P3DX_ARM_TOKEN_FILE": good}
	with := func(over map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range baseEnv {
			m[k] = v
		}
		for k, v := range over {
			m[k] = v
		}
		return m
	}

	for _, tc := range []struct {
		name    string
		args    []string
		env     map[string]string
		code    int
		check   func(t *testing.T, out map[string]any)
		isList  bool
		errPart string
	}{
		{name: "version", args: []string{"version", "-o=json"}, env: map[string]string{}, check: func(t *testing.T, out map[string]any) {
			if out["azure-cli"] != cliVersion || out["azure-cli-core"] != cliVersion {
				t.Errorf("version = %v", out)
			}
			if _, ok := out["extensions"].(map[string]any); !ok {
				t.Errorf("extensions = %v", out["extensions"])
			}
		}},
		{name: "account show", args: []string{"account", "show", "-o=json"}, env: baseEnv, check: func(t *testing.T, out map[string]any) {
			if out["id"] != testSub || out["tenantId"] != testTenant || out["isDefault"] != true {
				t.Errorf("account = %v", out)
			}
			user := out["user"].(map[string]any)
			if user["type"] != "servicePrincipal" || user["name"] != "p3dx-orchestrator" {
				t.Errorf("user = %v", user)
			}
		}},
		{name: "account show --output json", args: []string{"account", "show", "--output", "json"}, env: baseEnv, check: func(t *testing.T, out map[string]any) {
			if out["id"] != testSub {
				t.Errorf("account = %v", out)
			}
		}},
		{name: "account list", args: []string{"account", "list", "-o=json"}, env: baseEnv, isList: true},
		{name: "get-access-token with subscription", args: []string{"account", "get-access-token", "--scope", "https://management.azure.com//.default", "--subscription", testSub, "-o=json"}, env: baseEnv,
			check: func(t *testing.T, out map[string]any) {
				if out["accessToken"] != goodTok {
					t.Errorf("accessToken = %v", out["accessToken"])
				}
				if out["tokenType"] != "Bearer" || out["tenant"] != testTenant || out["subscription"] != testSub {
					t.Errorf("token = %v", out)
				}
				if out["expires_on"] != float64(exp.Unix()) {
					t.Errorf("expires_on = %v", out["expires_on"])
				}
				// Parsed exactly as go-azure-sdk's azure_cli_authorizer.go does.
				got, err := time.ParseInLocation("2006-01-02 15:04:05.999999", out["expiresOn"].(string), time.Local)
				if err != nil || !got.Equal(exp) {
					t.Errorf("expiresOn = %v (%v), want %v", out["expiresOn"], err, exp)
				}
			}},
		{name: "get-access-token with tenant", args: []string{"account", "get-access-token", "--resource", "https://management.azure.com/", "--tenant", testTenant, "-o", "json"}, env: baseEnv,
			check: func(t *testing.T, out map[string]any) {
				if out["accessToken"] != goodTok {
					t.Errorf("accessToken = %v", out["accessToken"])
				}
			}},
		{name: "missing token file", args: []string{"account", "get-access-token"}, env: with(map[string]string{"P3DX_ARM_TOKEN_FILE": filepath.Join(dir, "nope")}), code: 1, errPart: "cannot read"},
		{name: "token file unset", args: []string{"account", "get-access-token"}, env: with(map[string]string{"P3DX_ARM_TOKEN_FILE": ""}), code: 1, errPart: "P3DX_ARM_TOKEN_FILE"},
		{name: "expired token", args: []string{"account", "get-access-token"}, env: with(map[string]string{"P3DX_ARM_TOKEN_FILE": expired}), code: 1, errPart: "expired"},
		{name: "no exp", args: []string{"account", "get-access-token"}, env: with(map[string]string{"P3DX_ARM_TOKEN_FILE": noExp}), code: 1, errPart: "no exp"},
		{name: "opaque token", args: []string{"account", "get-access-token"}, env: with(map[string]string{"P3DX_ARM_TOKEN_FILE": opaque}), code: 1, errPart: "not a JWT"},
		{name: "missing tenant", args: []string{"account", "show"}, env: with(map[string]string{"ARM_TENANT_ID": ""}), code: 1, errPart: "ARM_TENANT_ID"},
		{name: "login refused", args: []string{"login", "--use-device-code"}, env: baseEnv, code: 1, errPart: "unsupported"},
		{name: "no args", args: nil, env: baseEnv, code: 1, errPart: "unsupported"},
		{name: "other account cmd", args: []string{"account", "set", "--subscription", testSub}, env: baseEnv, code: 1, errPart: "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, func(k string) string { return tc.env[k] }, func() time.Time { return now }, &stdout, &stderr)
			if code != tc.code {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tc.code, stderr.String())
			}
			if tc.code != 0 {
				if stdout.Len() != 0 {
					t.Errorf("stdout on failure: %q", stdout.String())
				}
				if !strings.Contains(stderr.String(), tc.errPart) {
					t.Errorf("stderr = %q, want it to mention %q", stderr.String(), tc.errPart)
				}
				if strings.Contains(stderr.String(), goodTok) {
					t.Error("token leaked to stderr")
				}
				return
			}
			if tc.isList {
				var list []map[string]any
				if err := json.Unmarshal(stdout.Bytes(), &list); err != nil || len(list) != 1 || list[0]["id"] != testSub {
					t.Fatalf("list = %s (%v)", stdout.String(), err)
				}
				return
			}
			var out map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
				t.Fatalf("stdout not JSON: %q", stdout.String())
			}
			if tc.check != nil {
				tc.check(t, out)
			}
		})
	}
}

func TestCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"account", "get-access-token", "--scope", "x", "--subscription", "y", "-o=json"}, "account get-access-token"},
		{[]string{"--debug", "account", "show"}, "account show"},
		{[]string{"account", "show", "--query", "id", "-o", "tsv"}, "account show"},
		{[]string{"version"}, "version"},
	} {
		if got := command(tc.args); got != tc.want {
			t.Errorf("command(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
