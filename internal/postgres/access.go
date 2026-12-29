package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// SaveServerAccess keeps how the job's server VM is reached.
func (d *DB) SaveServerAccess(ctx context.Context, jobID, ip string, key, knownHosts []byte) error {
	ctx, cancel := query(ctx)
	defer cancel()
	id := clean(jobID)
	sealed, err := d.seal("server_vm_access", id, key)
	if err != nil {
		return err
	}
	_, err = d.pool.Exec(ctx, `INSERT INTO server_vm_access (job_id, ip, ssh_key, known_hosts)
		VALUES ($1,$2,$3,$4) ON CONFLICT (job_id) DO UPDATE SET ip=$2, ssh_key=$3, known_hosts=$4, created_at=now()`,
		id, clean(ip), sealed, knownHosts)
	return err
}

// ServerAccess returns a nil key when the job has none saved.
func (d *DB) ServerAccess(ctx context.Context, jobID string) (ip string, key, knownHosts []byte, err error) {
	ctx, cancel := query(ctx)
	defer cancel()
	id := clean(jobID)
	var sealed []byte
	err = d.pool.QueryRow(ctx, `SELECT ip, ssh_key, known_hosts FROM server_vm_access WHERE job_id = $1`, id).
		Scan(&ip, &sealed, &knownHosts)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, nil, nil
	}
	if err != nil {
		return "", nil, nil, err
	}
	if key, err = d.open("server_vm_access", id, sealed); err != nil {
		return "", nil, nil, err
	}
	return ip, key, knownHosts, nil
}

// DeleteServerAccess forgets the job's server VM key.
func (d *DB) DeleteServerAccess(ctx context.Context, jobID string) error {
	ctx, cancel := query(ctx)
	defer cancel()
	_, err := d.pool.Exec(ctx, `DELETE FROM server_vm_access WHERE job_id = $1`, clean(jobID))
	return err
}
