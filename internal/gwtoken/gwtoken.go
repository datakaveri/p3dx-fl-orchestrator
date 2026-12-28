// Package gwtoken lets the orchestrator act as the token issuer of its own
// session gateways (queue mode): it signs the short-lived tokens the gateway
// accepts from client VMs and from the orchestrator, publishes the public key,
// and makes the per-VM secrets a client VM trades for its tokens.
package gwtoken

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TTL is how long a gateway access token lasts.
const TTL = 5 * time.Minute

// What the gateway checks (fedml-ng-flotilla-deploy, deployment/gateway).
const (
	vmClient           = "flotilla-vm"
	vmRole             = "provider"
	orchestratorClient = "p3dx-fl-orchestrator"
	orchestratorRole   = "fl-orchestrator"
)

const keyBits = 2048

// Signer signs gateway tokens as issuer.
type Signer struct {
	key    *rsa.PrivateKey
	kid    string
	issuer string
}

// LoadOrCreate loads the signing key at path (PKCS#8 PEM), creating it with
// mode 0600 when missing.
func LoadOrCreate(path, issuer string) (*Signer, error) {
	key, err := loadOrCreateKey(path)
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, kid: thumbprint(&key.PublicKey), issuer: issuer}, nil
}

func loadOrCreateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("signing key %s is not valid PEM", path)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("signing key %s: %w", path, err)
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok || key.N.BitLen() < keyBits {
			return nil, fmt.Errorf("signing key %s is not an RSA key of at least %d bits", path, keyBits)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Temp file + rename: a crash never leaves half a key behind.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, err
	}
	return key, nil
}

func encodedKey(pub *rsa.PublicKey) (n, e string) {
	return base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
}

// thumbprint is the RFC 7638 JWK thumbprint of pub.
func thumbprint(pub *rsa.PublicKey) string {
	n, e := encodedKey(pub)
	sum := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// JWKS is the public key set the gateway verifies tokens against.
func (s *Signer) JWKS() map[string]any {
	n, e := encodedKey(&s.key.PublicKey)
	return map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": s.kid, "use": "sig", "alg": "RS256", "n": n, "e": e,
	}}}
}

func (s *Signer) sign(claims jwt.MapClaims, role string) (string, error) {
	now := time.Now()
	claims["iss"] = s.issuer
	claims["iat"] = now.Unix()
	claims["exp"] = now.Add(TTL).Unix()
	claims["jti"] = randomString(16)
	claims["realm_access"] = map[string]any{"roles": []string{role}}
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	t.Header["kid"] = s.kid
	return t.SignedString(s.key)
}

// ProviderToken is a client VM's access token: the gateway admits it when sub
// and preferred_username match a party of the session's contract.
func (s *Signer) ProviderToken(userID, name string) (string, error) {
	return s.sign(jwt.MapClaims{"sub": userID, "preferred_username": name, "azp": vmClient}, vmRole)
}

// OrchestratorToken is the token for the gateway's REST API.
func (s *Signer) OrchestratorToken() (string, error) {
	return s.sign(jwt.MapClaims{
		"sub": orchestratorClient, "preferred_username": "service-account-" + orchestratorClient, "azp": orchestratorClient,
	}, orchestratorRole)
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails on Linux
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewVMSecret returns a client VM's secret (32 random bytes) and the hash
// that is all the orchestrator keeps of it.
func NewVMSecret() (secret, hash string) {
	secret = randomString(32)
	return secret, hashSecret(secret)
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// SecretMatches compares secret against a stored hash in constant time.
func SecretMatches(hash, secret string) bool {
	return hash != "" && subtle.ConstantTimeCompare([]byte(hash), []byte(hashSecret(secret))) == 1
}
