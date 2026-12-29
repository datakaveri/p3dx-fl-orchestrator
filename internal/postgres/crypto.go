package postgres

// The secrets in the database are encrypted with AES-256-GCM, each bound to its
// table and row, so that one cannot be moved to another.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const keySize = 32

// ParseKey reads STATE_ENCRYPTION_KEY: base64 of exactly 32 bytes. Its errors
// never repeat the value.
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("must be set (make one with: openssl rand -base64 32)")
	}
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != keySize {
		return nil, errors.New("must be base64 of exactly 32 bytes (openssl rand -base64 32)")
	}
	return key, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != keySize {
		return nil, errors.New("the encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// seal encrypts a secret of one row; the random nonce comes first.
func (d *DB) seal(table, row string, secret []byte) ([]byte, error) {
	nonce := make([]byte, d.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return d.aead.Seal(nonce, nonce, secret, []byte(table+"\x00"+row)), nil
}

func (d *DB) open(table, row string, sealed []byte) ([]byte, error) {
	n := d.aead.NonceSize()
	if len(sealed) >= n {
		if secret, err := d.aead.Open(nil, sealed[:n], sealed[n:], []byte(table+"\x00"+row)); err == nil {
			return secret, nil
		}
	}
	return nil, fmt.Errorf("cannot decrypt a row of %s: STATE_ENCRYPTION_KEY is not the one it was written with, or the row was changed", table)
}
