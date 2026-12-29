package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
)

// partSize is how much of a model one row holds.
const partSize = 4 << 20

// SaveResult writes the model and its metrics in one transaction.
func (d *DB) SaveResult(ctx context.Context, r floutput.Result) error {
	if len(r.Model) > floutput.MaxModelBytes {
		return fmt.Errorf("the model is %d bytes, over the limit of %d MB", len(r.Model), floutput.MaxModelBytes>>20)
	}
	ctx, cancel := context.WithTimeout(ctx, modelTimeout)
	defer cancel()
	id := clean(r.JobID)
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO job_results
			(job_id, model_file, model_size, model_round, metrics, model_summary, fetched_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (job_id) DO UPDATE SET model_file=$2, model_size=$3, model_round=$4, metrics=$5,
				model_summary=$6, fetched_at=$7`,
			id, clean(r.ModelFile), len(r.Model), r.Round, jsonText(r.Metrics), jsonText(r.Summary), r.FetchedAt)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM job_result_parts WHERE job_id = $1`, id); err != nil {
			return err
		}
		for position, rest := 0, r.Model; len(rest) > 0; position++ {
			part := rest[:min(partSize, len(rest))]
			rest = rest[len(part):]
			if _, err := tx.Exec(ctx, `INSERT INTO job_result_parts (job_id, position, data) VALUES ($1,$2,$3)`,
				id, position, part); err != nil {
				return err
			}
		}
		return nil
	})
}

// LoadResult returns the job's result, nil if there is none. Without withModel
// the model's bytes are not read.
func (d *DB) LoadResult(ctx context.Context, jobID string, withModel bool) (*floutput.Result, error) {
	timeout := queryTimeout
	if withModel {
		timeout = modelTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	id := clean(jobID)
	var r floutput.Result
	err := d.pool.QueryRow(ctx, `SELECT job_id, model_file, model_size, model_round, metrics,
		model_summary, fetched_at FROM job_results WHERE job_id = $1`, id).
		Scan(&r.JobID, &r.ModelFile, &r.Size, &r.Round, &r.Metrics, &r.Summary, &r.FetchedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.FetchedAt = r.FetchedAt.UTC()
	if !withModel {
		return &r, nil
	}
	r.Model = make([]byte, 0, r.Size)
	for position := 0; int64(len(r.Model)) < r.Size; position++ {
		var part []byte
		err := d.pool.QueryRow(ctx, `SELECT data FROM job_result_parts WHERE job_id = $1 AND position = $2`, id, position).Scan(&part)
		if err != nil {
			return nil, fmt.Errorf("model part %d: %w", position, err)
		}
		r.Model = append(r.Model, part...)
	}
	if int64(len(r.Model)) != r.Size {
		return nil, fmt.Errorf("the saved model has %d bytes, expected %d", len(r.Model), r.Size)
	}
	return &r, nil
}
