package postgres

// One instance runs per database: it holds a session advisory lock on a
// connection of its own for as long as it lives. A transaction-pooling proxy
// would not keep that session, so DATABASE_URL must reach Postgres directly.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errLocked = errors.New("another instance of the orchestrator holds this database")

const lockRetry = 500 * time.Millisecond

// lockCheck is how often the lock's connection is looked at.
var lockCheck = 2 * time.Second

// Lock is the instance lock, held.
type Lock struct {
	cfg    *pgx.ConnConfig
	stop   context.CancelFunc
	done   chan struct{}
	conn   *pgx.Conn
	holder session
}

// session tells one server session from every other.
type session struct {
	pid   uint32
	since time.Time
}

// AcquireLock takes the instance lock, waiting up to wait for an instance that
// is going away. It then keeps it: a dropped connection is replaced and the
// lock taken again. lost is called, once, if another instance has taken it.
func AcquireLock(ctx context.Context, url string, wait time.Duration, lost func(error)) (*Lock, error) {
	// Parsed as the pool's is, so that pool settings in the URL are not sent on.
	pool, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, errURL
	}
	cfg := pool.ConnConfig
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = queryTimeout
	}
	l := &Lock{cfg: cfg, done: make(chan struct{})}
	deadline := time.Now().Add(wait)
	for said := false; ; {
		if err = l.take(ctx); err == nil {
			break
		}
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("instance lock: %w", err)
		}
		if !said {
			said = true
			log.Printf("[database] waiting up to %s for the instance lock: %v", wait, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(lockRetry):
		}
	}
	keep, stop := context.WithCancel(context.Background())
	l.stop = stop
	go l.keep(keep, lost)
	return l, nil
}

// take connects and takes the lock, errLocked when another session has it.
func (l *Lock) take(ctx context.Context) error {
	ctx, cancel := query(ctx)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, l.cfg.Copy())
	if err != nil {
		return err
	}
	var held bool
	err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, instanceLockID).Scan(&held)
	if err == nil && !held {
		// The server may not have noticed yet that our old connection is
		// gone: then the holder is that session, and it is ended.
		if l.holder.pid != 0 {
			_, err = conn.Exec(ctx, `SELECT pg_terminate_backend(a.pid) FROM pg_stat_activity a
				JOIN pg_locks k ON k.pid = a.pid AND k.locktype = 'advisory' AND k.granted
				WHERE a.pid = $1 AND a.backend_start = $2`, int32(l.holder.pid), l.holder.since)
		}
		if err == nil {
			err = errLocked
		}
	}
	if err == nil {
		l.holder.pid = conn.PgConn().PID()
		err = conn.QueryRow(ctx, `SELECT backend_start FROM pg_stat_activity WHERE pid = pg_backend_pid()`).Scan(&l.holder.since)
	}
	if err != nil {
		_ = conn.Close(ctx)
		return err
	}
	l.conn = conn
	return nil
}

func (l *Lock) keep(ctx context.Context, lost func(error)) {
	defer close(l.done)
	// refused counts the tries that found the lock taken: the first may only
	// have found our own old session.
	for refused := 0; ; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(lockCheck):
		}
		if l.conn != nil {
			ping, cancel := query(ctx)
			err := l.conn.Ping(ping)
			cancel()
			if err == nil || ctx.Err() != nil {
				continue
			}
			log.Printf("[database] lost the connection holding the instance lock: %v", err)
			closing, done := query(context.Background())
			_ = l.conn.Close(closing)
			done()
			l.conn = nil
		}
		err := l.take(ctx)
		switch {
		case err == nil:
			refused = 0
			log.Print("[database] instance lock taken again")
		case errors.Is(err, errLocked):
			if refused++; refused > 2 {
				lost(err)
				return
			}
		}
	}
}

// Release gives the lock up.
func (l *Lock) Release() {
	l.stop()
	<-l.done
	if l.conn != nil {
		ctx, cancel := query(context.Background())
		defer cancel()
		_ = l.conn.Close(ctx)
	}
}
