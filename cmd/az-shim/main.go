// Command az-shim is a stand-in for the Azure CLI, used only while terraform
// creates a data provider's client VM.
//
// Terraform's azurerm provider cannot be handed a bearer token directly; its
// Azure CLI auth mode shells out to `az` instead. The orchestrator puts this
// binary first on PATH (as "az") for that one terraform run, and it answers
// the few commands go-azure-sdk's Azure CLI authorizer runs
// (sdk/auth/azure_cli_authorizer.go, sdk/internal/azurecli/azcli.go):
//
//	az version -o=json
//	az account show -o=json
//	az account list -o=json
//	az account get-access-token --scope <scope> [--subscription <id> | --tenant <id>] -o=json
//
// with the provider's stored ARM access token (read from the file named by
// P3DX_ARM_TOKEN_FILE) and the tenant/subscription in ARM_TENANT_ID /
// ARM_SUBSCRIPTION_ID. Anything else fails; it never runs a real az.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// cliVersion must fall inside go-azure-sdk's supported range
// (>= 2.0.81, < 3.0.0).
const cliVersion = "2.67.0"

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, time.Now, os.Stdout, os.Stderr))
}

// flagsWithValue are the az flags that take a separate value argument.
var flagsWithValue = map[string]bool{
	"-o": true, "--output": true, "--query": true,
	"--scope": true, "--resource": true, "--resource-type": true,
	"--tenant": true, "-t": true, "--subscription": true, "-s": true,
}

// command returns the positional words of args (e.g. "account show"),
// skipping flags and their values.
func command(args []string) string {
	var words []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && flagsWithValue[a] {
				i++
			}
			continue
		}
		words = append(words, a)
	}
	return strings.Join(words, " ")
}

func run(args []string, getenv func(string) string, now func() time.Time, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "az (p3dx shim): "+format+"\n", a...)
		return 1
	}
	cmd := command(args)
	if cmd == "version" {
		return writeJSON(stdout, map[string]any{
			"azure-cli": cliVersion, "azure-cli-core": cliVersion,
			"azure-cli-telemetry": "1.1.0", "extensions": map[string]any{},
		})
	}
	if cmd != "account show" && cmd != "account list" && cmd != "account get-access-token" {
		return fail("unsupported command %q", strings.Join(args, " "))
	}

	tenant, sub := getenv("ARM_TENANT_ID"), getenv("ARM_SUBSCRIPTION_ID")
	if tenant == "" || sub == "" {
		return fail("ARM_TENANT_ID and ARM_SUBSCRIPTION_ID must be set")
	}
	account := map[string]any{
		"id": sub, "tenantId": tenant, "homeTenantId": tenant,
		"name": "p3dx-provider", "state": "Enabled", "isDefault": true,
		"user":            map[string]any{"name": "p3dx-orchestrator", "type": "servicePrincipal"},
		"environmentName": "AzureCloud",
	}
	switch cmd {
	case "account show":
		return writeJSON(stdout, account)
	case "account list":
		return writeJSON(stdout, []any{account})
	}

	path := getenv("P3DX_ARM_TOKEN_FILE")
	if path == "" {
		return fail("P3DX_ARM_TOKEN_FILE is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fail("cannot read the stored Azure token: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return fail("the stored Azure token is empty")
	}
	exp, err := tokenExpiry(token)
	if err != nil {
		return fail("the stored Azure token is unusable: %v", err)
	}
	if !exp.After(now()) {
		return fail("the stored Azure token expired at %s", exp.UTC().Format(time.RFC3339))
	}
	return writeJSON(stdout, map[string]any{
		"accessToken": token,
		// go-azure-sdk parses this in local time ("2006-01-02 15:04:05.999999").
		"expiresOn":    exp.Local().Format("2006-01-02 15:04:05.000000"),
		"expires_on":   exp.Unix(),
		"subscription": sub,
		"tenant":       tenant,
		"tokenType":    "Bearer",
	})
}

// tokenExpiry reads the exp claim of a JWT (no signature check).
func tokenExpiry(token string) (time.Time, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return time.Time{}, errors.New("JWT payload is not base64url")
	}
	var claims struct {
		Exp json.Number `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return time.Time{}, errors.New("JWT payload is not JSON")
	}
	exp, err := claims.Exp.Float64()
	if err != nil || exp <= 0 {
		return time.Time{}, errors.New("JWT has no exp claim")
	}
	return time.Unix(int64(exp), 0), nil
}

func writeJSON(w io.Writer, v any) int {
	if err := json.NewEncoder(w).Encode(v); err != nil {
		return 1
	}
	return 0
}
