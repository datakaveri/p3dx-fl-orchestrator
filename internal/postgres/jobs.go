package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
)

// SaveJob adds the job or replaces it, with its providers, in one transaction.
func (d *DB) SaveJob(ctx context.Context, j fljob.Job) error {
	ctx, cancel := query(ctx)
	defer cancel()
	var settings, output, infraJobs, tried []byte
	for _, f := range []struct {
		to *[]byte
		v  any
	}{{&settings, j.Settings}, {&output, j.Output}, {&infraJobs, j.InfraJobs}, {&tried, j.TriedTokens}} {
		b, err := jsonb(f.v)
		if err != nil {
			return err
		}
		*f.to = b
	}
	id := clean(j.JobID)
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO jobs (job_id, contract_id, contract_hash, purpose, valid_until,
				consumer_id, consumer_name, settings, problem, seq, received_at, started, stopping, result,
				message, output, report_pending, cleanup_pending, teardown_started, infra_jobs, tried_tokens, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,now())
			ON CONFLICT (job_id) DO UPDATE SET contract_id=$2, contract_hash=$3, purpose=$4, valid_until=$5,
				consumer_id=$6, consumer_name=$7, settings=$8, problem=$9, seq=$10, received_at=$11, started=$12,
				stopping=$13, result=$14, message=$15, output=$16, report_pending=$17, cleanup_pending=$18,
				teardown_started=$19, infra_jobs=$20, tried_tokens=$21, updated_at=now()`,
			id, clean(j.ContractID), clean(j.ContractHash), clean(j.Purpose), j.ValidUntil,
			clean(j.Consumer.UserID), clean(j.Consumer.Name), settings, clean(j.Problem), j.Seq, j.ReceivedAt,
			j.Started, j.Stopping, clean(j.Result), clean(j.Message), output, j.ReportPending, j.CleanupPending,
			j.TeardownStarted, infraJobs, tried)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM job_providers WHERE job_id = $1`, id); err != nil {
			return err
		}
		for i, p := range j.Providers {
			if _, err := tx.Exec(ctx, `INSERT INTO job_providers (job_id, position, user_id, name, credential_hash)
				VALUES ($1,$2,$3,$4,$5)`, id, i, clean(p.UserID), clean(p.Name), clean(p.CredentialHash)); err != nil {
				return err
			}
		}
		return nil
	})
}

// LoadJobs returns every job.
func (d *DB) LoadJobs(ctx context.Context) ([]fljob.Job, error) {
	ctx, cancel := query(ctx)
	defer cancel()
	rows, err := d.pool.Query(ctx, `SELECT job_id, contract_id, contract_hash, purpose, valid_until, consumer_id,
			consumer_name, settings, problem, seq, received_at, started, stopping, result, message, output,
			report_pending, cleanup_pending, teardown_started, infra_jobs, tried_tokens
		FROM jobs ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("load jobs: %w", err)
	}
	jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (fljob.Job, error) {
		var j fljob.Job
		var settings, output, infraJobs, tried []byte
		if err := row.Scan(&j.JobID, &j.ContractID, &j.ContractHash, &j.Purpose, &j.ValidUntil, &j.Consumer.UserID,
			&j.Consumer.Name, &settings, &j.Problem, &j.Seq, &j.ReceivedAt, &j.Started, &j.Stopping, &j.Result,
			&j.Message, &output, &j.ReportPending, &j.CleanupPending, &j.TeardownStarted, &infraJobs, &tried); err != nil {
			return j, err
		}
		j.ValidUntil, j.ReceivedAt = j.ValidUntil.UTC(), j.ReceivedAt.UTC()
		for _, f := range []struct {
			b  []byte
			to any
		}{{settings, &j.Settings}, {output, &j.Output}, {infraJobs, &j.InfraJobs}, {tried, &j.TriedTokens}} {
			if err := fromJSON(f.b, f.to); err != nil {
				return j, fmt.Errorf("job %s: %w", j.JobID, err)
			}
		}
		return j, nil
	})
	if err != nil {
		return nil, fmt.Errorf("load jobs: %w", err)
	}
	at := map[string]int{}
	for i, j := range jobs {
		at[j.JobID] = i
	}
	rows, err = d.pool.Query(ctx, `SELECT job_id, user_id, name, credential_hash FROM job_providers ORDER BY job_id, position`)
	if err != nil {
		return nil, fmt.Errorf("load job providers: %w", err)
	}
	var id string
	var p fljob.Provider
	_, err = pgx.ForEachRow(rows, []any{&id, &p.UserID, &p.Name, &p.CredentialHash}, func() error {
		if i, ok := at[id]; ok {
			jobs[i].Providers = append(jobs[i].Providers, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load job providers: %w", err)
	}
	return jobs, nil
}
