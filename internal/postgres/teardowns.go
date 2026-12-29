package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
)

// stamp reads a record's time; one that cannot be read is long ago.
func stamp(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func unstamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// SaveTeardown adds the job's record or replaces it.
func (d *DB) SaveTeardown(ctx context.Context, r teardown.Record) error {
	ctx, cancel := query(ctx)
	defer cancel()
	parts, err := jsonb(r.Parts)
	if err != nil {
		return err
	}
	_, err = d.pool.Exec(ctx, `INSERT INTO teardowns (job_id, status, message, parts, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (job_id) DO UPDATE SET status=$2, message=$3, parts=$4, created_at=$5, updated_at=$6`,
		clean(r.JobID), clean(r.Status), clean(r.Message), parts, stamp(r.CreatedAt), stamp(r.UpdatedAt))
	return err
}

const selectTeardown = `SELECT job_id, status, message, parts, created_at, updated_at FROM teardowns`

func scanTeardown(row pgx.CollectableRow) (*teardown.Record, error) {
	var r teardown.Record
	var parts []byte
	var created, updated time.Time
	if err := row.Scan(&r.JobID, &r.Status, &r.Message, &parts, &created, &updated); err != nil {
		return nil, err
	}
	r.CreatedAt, r.UpdatedAt = unstamp(created), unstamp(updated)
	return &r, fromJSON(parts, &r.Parts)
}

// LoadTeardown returns the job's record, teardown.ErrNotFound if there is none.
func (d *DB) LoadTeardown(ctx context.Context, jobID string) (*teardown.Record, error) {
	ctx, cancel := query(ctx)
	defer cancel()
	rows, err := d.pool.Query(ctx, selectTeardown+` WHERE job_id = $1`, clean(jobID))
	if err != nil {
		return nil, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scanTeardown)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, teardown.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("teardown record: %w", err)
	}
	return r, nil
}

// UnfinishedTeardowns returns the records that still have VMs to delete.
func (d *DB) UnfinishedTeardowns(ctx context.Context) ([]*teardown.Record, error) {
	ctx, cancel := query(ctx)
	defer cancel()
	rows, err := d.pool.Query(ctx, selectTeardown+` WHERE status IN ($1, $2) ORDER BY job_id`,
		teardown.RecordRunning, teardown.RecordIncomplete)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanTeardown)
}
