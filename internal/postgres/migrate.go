package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Schema changes are numbered files under migrations/. Each runs once, in its
// own transaction, and is then recorded in schema_migrations. Never edit a file
// that has been applied anywhere; add a new one.
//
//go:embed migrations/*.sql
var migrationFiles embed.FS

// The advisory lock keys, "p3dx" "flo": one held while migrating, one for as
// long as the instance runs (lock.go).
const (
	migrationLockID int64 = 0x70336478_666c6f
	instanceLockID  int64 = 0x70336478_666c70
)

// errOtherDatabase: the database belongs to another service.
var errOtherDatabase = errors.New("this database was made by another service; point DATABASE_URL at one of its own")

type migration struct {
	version int
	name    string
	sql     string
}

func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFiles, "migrations") // sorted by name
	if err != nil {
		return nil, err
	}
	var ms []migration
	for _, e := range entries {
		num, _, ok := strings.Cut(e.Name(), "_")
		version, err := strconv.Atoi(num)
		if !ok || err != nil || version != len(ms)+1 {
			return nil, fmt.Errorf("migration %q: name must look like %04d_description.sql", e.Name(), len(ms)+1)
		}
		body, err := migrationFiles.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		ms = append(ms, migration{version: version, name: e.Name(), sql: string(body)})
	}
	return ms, nil
}

const createMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	name TEXT NOT NULL,
	applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
)`

// appliedVersions returns the versions of ms the database has. It fails on a
// database that another service made: its versions have other names, and its
// tables are not the ones this code uses.
func appliedVersions(ctx context.Context, conn *pgxpool.Conn, ms []migration) (map[int]bool, error) {
	rows, err := conn.Query(ctx, `SELECT version, name FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	applied := map[int]bool{}
	var version int
	var name string
	_, err = pgx.ForEachRow(rows, []any{&version, &name}, func() error {
		if version >= 1 && version <= len(ms) && ms[version-1].name != name {
			return fmt.Errorf("%w: it has %s where this service has %s", errOtherDatabase, name, ms[version-1].name)
		}
		applied[version] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	return applied, nil
}

func applyMigrations(ctx context.Context, pool *pgxpool.Pool) error {
	ms, err := loadMigrations()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()

	// Advisory locks belong to a session, so hold one connection throughout.
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("migrate: acquire connection: %w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockID); err != nil {
		return fmt.Errorf("migrate: lock: %w", err)
	}
	defer func() {
		unlock, done := query(context.Background())
		defer done()
		if _, err := conn.Exec(unlock, `SELECT pg_advisory_unlock($1)`, migrationLockID); err != nil {
			log.Printf("[database] migrate: unlock: %v", err)
		}
	}()

	if _, err := conn.Exec(ctx, createMigrationsTable); err != nil {
		return fmt.Errorf("migrate: create schema_migrations: %w", err)
	}
	// Read only after taking the lock: whoever held it before may have just
	// applied some of these.
	applied, err := appliedVersions(ctx, conn, ms)
	if err != nil {
		return fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	for _, m := range ms {
		if applied[m.version] {
			continue
		}
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			// No arguments, so pgx sends the whole file as one query.
			if _, err := tx.Exec(ctx, m.sql); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, name) VALUES ($1, $2)`, m.version, m.name)
			return err
		})
		if err != nil {
			return fmt.Errorf("migrate %s: %w", m.name, err)
		}
		log.Printf("[database] applied migration %s", m.name)
	}
	return nil
}
