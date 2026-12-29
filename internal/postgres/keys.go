package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ServiceKey returns a nil key when there is none by that name.
func (d *DB) ServiceKey(ctx context.Context, name string) (key, certificate []byte, err error) {
	ctx, cancel := query(ctx)
	defer cancel()
	var sealed []byte
	err = d.pool.QueryRow(ctx, `SELECT key, certificate FROM service_keys WHERE name = $1`, name).Scan(&sealed, &certificate)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if key, err = d.open("service_keys", name, sealed); err != nil {
		return nil, nil, err
	}
	return key, certificate, nil
}

// AddServiceKey stores a key unless one by that name is there already.
func (d *DB) AddServiceKey(ctx context.Context, name string, key, certificate []byte) error {
	ctx, cancel := query(ctx)
	defer cancel()
	sealed, err := d.seal("service_keys", name, key)
	if err != nil {
		return err
	}
	_, err = d.pool.Exec(ctx, `INSERT INTO service_keys (name, key, certificate) VALUES ($1,$2,$3)
		ON CONFLICT (name) DO NOTHING`, name, sealed, certificate)
	return err
}
