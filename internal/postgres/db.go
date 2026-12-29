// Package postgres is the orchestrator's database: everything it keeps. It
// implements the Database interface of each package that keeps something. Its
// schema is defined by the numbered files in migrations/ (see migrate.go).
//
// Every query has a timeout of its own, and every text is cleaned (clean.go)
// so that no value can make a save fail for ever.
package postgres

import (
	"context"
	"crypto/cipher"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	queryTimeout = 5 * time.Second
	// modelTimeout is for the queries that move a model.
	modelTimeout = 2 * time.Minute
	maxConns     = 10
)

// errURL does not repeat DATABASE_URL, which holds the password.
var errURL = errors.New("DATABASE_URL is not a valid PostgreSQL address")

// DB is the orchestrator's database.
type DB struct {
	pool *pgxpool.Pool
	aead cipher.AEAD
}

// Open connects to the database at url and brings its schema up to date. key
// (see ParseKey) encrypts the secrets kept there.
func Open(ctx context.Context, url string, key []byte) (*DB, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errURL
	}
	cfg.MaxConns = maxConns
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	ping, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if err := pool.Ping(ping); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	log.Printf("[database] connected to database %q", cfg.ConnConfig.Database)
	if err := applyMigrations(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &DB{pool: pool, aead: aead}, nil
}

// Close releases the pool.
func (d *DB) Close() { d.pool.Close() }

func query(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, queryTimeout)
}
