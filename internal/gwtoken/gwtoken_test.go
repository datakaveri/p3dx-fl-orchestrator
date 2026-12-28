package gwtoken

import (
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// publicKey rebuilds the key from the published set, as the gateway does.
func publicKey(t *testing.T, s *Signer) (*rsa.PublicKey, string) {
	t.Helper()
	k := s.JWKS()["keys"].([]map[string]string)[0]
	if k["kty"] != "RSA" || k["use"] != "sig" || k["alg"] != "RS256" || k["d"] != "" {
		t.Fatalf("jwk = %v", k)
	}
	n, err1 := base64.RawURLEncoding.DecodeString(k["n"])
	e, err2 := base64.RawURLEncoding.DecodeString(k["e"])
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, k["kid"]
}

func claimsOf(t *testing.T, s *Signer, token string) jwt.MapClaims {
	t.Helper()
	pub, kid := publicKey(t, s)
	claims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return pub, nil },
		jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("http://orch"), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || parsed.Header["kid"] != kid {
		t.Fatalf("token: %v (kid %v)", err, parsed.Header["kid"])
	}
	exp, _ := claims.GetExpirationTime()
	iat, _ := claims.GetIssuedAt()
	if exp.Sub(iat.Time) != 5*time.Minute || claims["jti"] == "" {
		t.Fatalf("claims = %v", claims)
	}
	return claims
}

func role(c jwt.MapClaims) any {
	return c["realm_access"].(map[string]any)["roles"].([]any)[0]
}

func TestKeyIsKeptAndTokensCarryWhatTheGatewayChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jobs", "gateway-signing.key")
	s, err := LoadOrCreate(path, "http://orch")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", info, err)
	}
	if s.key.N.BitLen() < 2048 {
		t.Fatal("key too short")
	}
	provider, err := s.ProviderToken("u-1", "alice")
	if err != nil {
		t.Fatal(err)
	}
	c := claimsOf(t, s, provider)
	if c["sub"] != "u-1" || c["preferred_username"] != "alice" || c["azp"] != "flotilla-vm" || role(c) != "provider" {
		t.Fatalf("provider claims = %v", c)
	}
	own, err := s.OrchestratorToken()
	if err != nil {
		t.Fatal(err)
	}
	c = claimsOf(t, s, own)
	if c["azp"] != "p3dx-fl-orchestrator" || role(c) != "fl-orchestrator" {
		t.Fatalf("orchestrator claims = %v", c)
	}
	again, err := LoadOrCreate(path, "http://orch")
	if err != nil || again.kid != s.kid {
		t.Fatalf("a restart changed the key: %v", err)
	}
	claimsOf(t, again, provider) // a token from before the restart still verifies
}

func TestBrokenKeyIsNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(path, "x"); err == nil {
		t.Fatal("want an error")
	}
	if b, _ := os.ReadFile(path); string(b) != "garbage" {
		t.Fatal("the file was overwritten")
	}
}

func TestVMSecret(t *testing.T) {
	a, hashA := NewVMSecret()
	b, _ := NewVMSecret()
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw) != 32 || a == b || hashA == a {
		t.Fatalf("secret %q hash %q", a, hashA)
	}
	if !SecretMatches(hashA, a) || SecretMatches(hashA, b) || SecretMatches(hashA, "") || SecretMatches("", "") {
		t.Fatal("matching is wrong")
	}
}
