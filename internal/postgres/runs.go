package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// tokenHash names a run's row, so that the table does not hand out working run
// tokens.
func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// SaveRun adds the run or replaces it.
func (d *DB) SaveRun(ctx context.Context, r vmsession.Session) error {
	ctx, cancel := query(ctx)
	defer cancel()
	hash := tokenHash(r.Token)
	token, err := d.seal("vm_runs", hash, []byte(r.Token))
	if err != nil {
		return err
	}
	events, err := jsonb(r.Events)
	if err != nil {
		return err
	}
	if events == nil {
		events = []byte("[]")
	}
	_, err = d.pool.Exec(ctx, `INSERT INTO vm_runs (token_hash, token, job_id, username, role, vm_name, output_owner,
			status, vm_ready, failed, events, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (token_hash) DO UPDATE SET token=$2, job_id=$3, username=$4, role=$5, vm_name=$6,
			output_owner=$7, status=$8, vm_ready=$9, failed=$10, events=$11, created_at=$12, updated_at=$13`,
		hash, token, clean(r.JobID), clean(r.Username), clean(r.Role), clean(r.VMName), clean(r.OutputOwner),
		clean(r.Status), r.VMReady, r.Failed, events, r.CreatedAt, r.UpdatedAt)
	return err
}

// DeleteRun forgets the run.
func (d *DB) DeleteRun(ctx context.Context, token string) error {
	ctx, cancel := query(ctx)
	defer cancel()
	_, err := d.pool.Exec(ctx, `DELETE FROM vm_runs WHERE token_hash = $1`, tokenHash(token))
	return err
}

// LoadRuns returns every run.
func (d *DB) LoadRuns(ctx context.Context) ([]vmsession.Session, error) {
	ctx, cancel := query(ctx)
	defer cancel()
	rows, err := d.pool.Query(ctx, `SELECT token_hash, token, job_id, username, role, vm_name, output_owner, status,
		vm_ready, failed, events, created_at, updated_at FROM vm_runs`)
	if err != nil {
		return nil, fmt.Errorf("load runs: %w", err)
	}
	runs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (vmsession.Session, error) {
		var r vmsession.Session
		var hash string
		var token, events []byte
		if err := row.Scan(&hash, &token, &r.JobID, &r.Username, &r.Role, &r.VMName, &r.OutputOwner, &r.Status,
			&r.VMReady, &r.Failed, &events, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return r, err
		}
		plain, err := d.open("vm_runs", hash, token)
		if err != nil {
			return r, err
		}
		r.Token = string(plain)
		return r, fromJSON(events, &r.Events)
	})
	if err != nil {
		return nil, fmt.Errorf("load runs: %w", err)
	}
	return runs, nil
}
