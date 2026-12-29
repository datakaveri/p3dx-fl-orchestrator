// Package pgtest gives tests a database of their own on the server named by
// FL_TEST_DATABASE_URL (a postgres:// URL of a user that may create
// databases); without it they are skipped.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// New creates an empty database, dropped after the test, and returns its URL.
func New(t testing.TB) string {
	t.Helper()
	server := os.Getenv("FL_TEST_DATABASE_URL")
	if server == "" {
		t.Skip("FL_TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal("FL_TEST_DATABASE_URL is not a postgres:// URL")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := "fltest_" + hex.EncodeToString(b)
	Exec(t, server, "CREATE DATABASE "+name)
	t.Cleanup(func() { Exec(t, server, "DROP DATABASE "+name+" WITH (FORCE)") })
	u.Path = "/" + name
	return u.String()
}

// Exec runs one statement on the database at url.
func Exec(t testing.TB, url, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

// Dump is every row of every table as text, bytea as hex.
func Dump(t testing.TB, url string) string {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	collect := func(sql string) []string {
		rows, err := conn.Query(ctx, sql)
		if err != nil {
			t.Fatal(err)
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := ""
	for _, table := range collect(`SELECT tablename FROM pg_tables WHERE schemaname = 'public'`) {
		for _, row := range collect(`SELECT t::text FROM ` + table + ` t`) {
			out += table + " " + row + "\n"
		}
	}
	return out
}
