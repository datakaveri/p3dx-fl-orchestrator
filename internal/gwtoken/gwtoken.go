// Package gwtoken lets the orchestrator act as the token issuer of its own
// session gateways: it signs the short-lived tokens the gateway
// accepts from client VMs and from the orchestrator, publishes the public key,
// and makes the per-VM secrets a client VM trades for its tokens.
package gwtoken

import (
	"context"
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
	"math/big"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TTL is how long a gateway access token lasts.
const TTL = 5 * time.Minute

// What the gateway checks (fedml-ng-flotilla-deploy, deployment/gateway).
const (
	VMClient           = "flotilla-vm"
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

// Database keeps the signing key.
type Database interface {
	// ServiceKey returns a nil key when there is none by that name.
	ServiceKey(ctx context.Context, name string) (key, certificate []byte, err error)
	// AddServiceKey stores a key unless one by that name is there already.
	AddServiceKey(ctx context.Context, name string, key, certificate []byte) error
}

// keyName is the signing key in the database.
const keyName = "gateway-signing"

// LoadOrCreate loads the signing key from db, creating it on first start. A
// stored key that cannot be used is an error: it is never replaced.
func LoadOrCreate(ctx context.Context, db Database, issuer string) (*Signer, error) {
	key, err := loadOrCreateKey(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	return &Signer{key: key, kid: thumbprint(&key.PublicKey), issuer: issuer}, nil
}

func loadOrCreateKey(ctx context.Context, db Database) (*rsa.PrivateKey, error) {
	data, _, err := db.ServiceKey(ctx, keyName)
	if err != nil {
		return nil, err
	}
	if data == nil {
		key, err := rsa.GenerateKey(rand.Reader, keyBits)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := db.AddServiceKey(ctx, keyName, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil); err != nil {
			return nil, err
		}
		// Read back: what is stored is what is used.
		if data, _, err = db.ServiceKey(ctx, keyName); err != nil {
			return nil, err
		}
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < keyBits {
		return nil, fmt.Errorf("not an RSA key of at least %d bits", keyBits)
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
	return s.sign(jwt.MapClaims{"sub": userID, "preferred_username": name, "azp": VMClient}, vmRole)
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
