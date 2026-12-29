// Package gatewayca is the orchestrator's certificate authority for Flotilla
// join gateways (moved here from gov_layer). Each FL session's gateway gets a
// TLS server certificate signed by this CA, and FL clients trust exactly this
// CA certificate.
//
// The CA has its own RSA key; gov_layer's governance key is only for contract
// signing now. The key and its self-signed certificate are generated on first
// start and kept in the database, never to be replaced: clients pin the
// certificate.
//
// A certificate is only issued for a contract gov_layer vouches for (see
// fljob.Store.GatewayAuthorization). It names the gateway's IP, carries the
// contract id as a URI SAN, and expires with the contract, so a client that
// trusts this CA knows the gateway it reached belongs to a live, fully signed
// FL contract. Every issued certificate is recorded in the database before it
// is handed out.
package gatewayca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/url"
	"time"
)

const (
	// caKeyBits is the CA key size.
	caKeyBits = 3072
	// caValidity is how long a freshly generated CA certificate lasts.
	caValidity = 5 * 365 * 24 * time.Hour
	// certBackdate covers clock skew between the orchestrator and FL clients.
	certBackdate = 5 * time.Minute
	// minCSRKeyBits is the smallest RSA key a gateway CSR may carry.
	minCSRKeyBits = 2048
)

// Party is one data provider on the contract, as parties.json lists it.
type Party struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Authorization is the contract a gateway certificate is issued for, as the
// job gov_layer queued names it: final, FL, signed by every data provider, not
// expired (fljob.Store.GatewayAuthorization).
type Authorization struct {
	ContractID string
	JobID      string
	ValidUntil time.Time
	Parties    []Party
}

// Issued is one issued gateway certificate.
type Issued struct {
	Serial            string // hex
	CertPEM           []byte
	FingerprintSHA256 string // hex SHA-256 of the certificate DER
	NotAfter          time.Time
}

// Record is one issued certificate as recorded.
type Record struct {
	Serial            string    `json:"serial"`
	ContractID        string    `json:"contract_id"`
	JobID             string    `json:"job_id"`
	ServerIP          string    `json:"server_ip"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	NotAfter          time.Time `json:"not_after"`
	IssuedAt          time.Time `json:"issued_at"`
}

// Database keeps the CA's key and the record of what it issued.
type Database interface {
	// ServiceKey returns a nil key when there is none by that name.
	ServiceKey(ctx context.Context, name string) (key, certificate []byte, err error)
	// AddServiceKey stores a key unless one by that name is there already.
	AddServiceKey(ctx context.Context, name string, key, certificate []byte) error
	RecordCertificate(ctx context.Context, r Record) error
}

// keyName is the CA's key in the database.
const keyName = "gateway-ca"

// CA signs gateway certificates.
type CA struct {
	key     *rsa.PrivateKey
	cert    *x509.Certificate
	certPEM []byte
	db      Database
}

// LoadOrCreate loads the CA key and certificate from db, generating them on
// first start. A stored key or certificate that cannot be used is an error:
// it is never replaced.
func LoadOrCreate(ctx context.Context, db Database) (*CA, error) {
	keyPEM, certPEM, err := db.ServiceKey(ctx, keyName)
	if err != nil {
		return nil, fmt.Errorf("read gateway CA key: %w", err)
	}
	if keyPEM == nil {
		if keyPEM, certPEM, err = generate(); err != nil {
			return nil, err
		}
		if err := db.AddServiceKey(ctx, keyName, keyPEM, certPEM); err != nil {
			return nil, fmt.Errorf("save gateway CA key: %w", err)
		}
		// Read back: what is stored is what is used.
		if keyPEM, certPEM, err = db.ServiceKey(ctx, keyName); err != nil || keyPEM == nil {
			return nil, fmt.Errorf("read gateway CA key back: %w", err)
		}
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("the stored gateway CA key is not valid PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the stored gateway CA key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the stored gateway CA key is not an RSA key")
	}
	block, _ = pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the stored gateway CA certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the stored gateway CA certificate: %w", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("the stored gateway CA certificate does not match its key")
	}
	return &CA{key: key, cert: cert, certPEM: pem.EncodeToMemory(block), db: db}, nil
}

// generate makes a CA key and its certificate, both PEM.
func generate() (keyPEM, certPEM []byte, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, caKeyBits)
	if err != nil {
		return nil, nil, fmt.Errorf("generate gateway CA key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	if _, certPEM, err = newCACert(priv, time.Now()); err != nil {
		return nil, nil, err
	}
	log.Printf("[GATEWAY-CA] Generated a new CA key")
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), certPEM, nil
}

// CAPEM is the CA certificate, PEM.
func (ca *CA) CAPEM() []byte { return ca.certPEM }

// Certificate is the CA certificate.
func (ca *CA) Certificate() *x509.Certificate { return ca.cert }

// newCACert builds the self-signed CA certificate for key. It may only sign
// leaf certificates (MaxPathLen 0).
func newCACert(key *rsa.PrivateKey, now time.Time) (*x509.Certificate, []byte, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA serial: %w", err)
	}
	skid, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "P3DX FL Gateway CA", Organization: []string{"P3DX"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          skid,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create gateway CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ParseCSR decodes a PEM CERTIFICATE REQUEST, checks its self-signature, and
// requires an RSA ≥2048 or ECDSA P-256 public key.
func ParseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("CSR is not a PEM CERTIFICATE REQUEST")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	switch pub := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		if pub.N.BitLen() < minCSRKeyBits {
			return nil, errors.New("RSA key must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() {
			return nil, errors.New("ECDSA key must be on P-256")
		}
	default:
		return nil, errors.New("key must be RSA or ECDSA P-256")
	}
	return csr, nil
}

// ContractURI is the URI SAN naming the contract a gateway certificate was
// issued for.
func ContractURI(contractID string) *url.URL {
	return &url.URL{Scheme: "urn", Opaque: "p3dx:fl:contract:" + contractID}
}

// ErrNotRecorded: the database did not take a certificate, so it is not used.
var ErrNotRecorded = errors.New("record issued certificate")

// Issue signs a gateway server certificate for csrPEM's key, valid at ip,
// for contract a, from now until a.ValidUntil, and records it. A
// certificate that could not be recorded is not returned.
func (ca *CA) Issue(csrPEM string, ip net.IP, a Authorization, now time.Time) (*Issued, error) {
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid CSR: %w", err)
	}
	if ip == nil {
		return nil, errors.New("server IP is not an IP address")
	}
	if a.ContractID == "" || !now.Before(a.ValidUntil) {
		return nil, errors.New("contract is missing or expired")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	keyUsage := x509.KeyUsageDigitalSignature
	if _, ok := csr.PublicKey.(*rsa.PublicKey); ok {
		keyUsage |= x509.KeyUsageKeyEncipherment
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "flotilla-gateway-" + a.ContractID},
		IPAddresses:           []net.IP{ip},
		URIs:                  []*url.URL{ContractURI(a.ContractID)},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:              keyUsage,
		BasicConstraintsValid: true,
		NotBefore:             now.Add(-certBackdate),
		NotAfter:              a.ValidUntil,
		AuthorityKeyId:        ca.cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	fp := sha256.Sum256(der)
	out := &Issued{
		Serial:            serial.Text(16),
		CertPEM:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		FingerprintSHA256: hex.EncodeToString(fp[:]),
		NotAfter:          cert.NotAfter,
	}
	// Record before returning: a certificate that isn't on record is never
	// handed out.
	if err := ca.db.RecordCertificate(context.Background(), Record{
		Serial:     out.Serial,
		ContractID: a.ContractID, JobID: a.JobID, ServerIP: ip.String(),
		FingerprintSHA256: out.FingerprintSHA256, NotAfter: cert.NotAfter.UTC(), IssuedAt: now.UTC(),
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotRecorded, err)
	}
	log.Printf("[GATEWAY-CERTS] Issued serial %s for job %s (contract %s) at %s, expires %s",
		out.Serial, a.JobID, a.ContractID, ip, cert.NotAfter.UTC().Format(time.RFC3339))
	return out, nil
}

// randomSerial returns a random positive 128-bit certificate serial number.
func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

// subjectKeyID is the RFC 5280 method-1 key identifier of pub: the SHA-1 of
// its subjectPublicKey bit string.
func subjectKeyID(pub any) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	}
	sum := sha1.Sum(spki.SubjectPublicKey.Bytes)
	return sum[:], nil
}
