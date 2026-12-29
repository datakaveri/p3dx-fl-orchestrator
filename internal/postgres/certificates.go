package postgres

import (
	"context"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
)

// RecordCertificate records an issued gateway certificate.
func (d *DB) RecordCertificate(ctx context.Context, r gatewayca.Record) error {
	ctx, cancel := query(ctx)
	defer cancel()
	_, err := d.pool.Exec(ctx, `INSERT INTO gateway_certificates
		(serial, contract_id, job_id, server_ip, fingerprint_sha256, not_after, issued_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		clean(r.Serial), clean(r.ContractID), clean(r.JobID), clean(r.ServerIP), clean(r.FingerprintSHA256),
		r.NotAfter, r.IssuedAt)
	return err
}
