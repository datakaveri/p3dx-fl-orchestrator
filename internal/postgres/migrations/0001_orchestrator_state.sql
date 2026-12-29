-- Everything the orchestrator keeps. Columns holding secrets are encrypted
-- (bytea) by the service; see crypto.go.

CREATE TABLE jobs (
  job_id           TEXT PRIMARY KEY,
  contract_id      TEXT NOT NULL,
  contract_hash    TEXT NOT NULL,
  purpose          TEXT NOT NULL,
  valid_until      TIMESTAMPTZ NOT NULL,
  consumer_id      TEXT NOT NULL,
  consumer_name    TEXT NOT NULL,
  settings         JSONB NOT NULL,
  problem          TEXT NOT NULL,
  seq              BIGINT NOT NULL UNIQUE, -- order of arrival
  received_at      TIMESTAMPTZ NOT NULL,
  started          BOOLEAN NOT NULL,
  stopping         BOOLEAN NOT NULL,
  result           TEXT NOT NULL,
  message          TEXT NOT NULL,
  output           JSONB,
  report_pending   BOOLEAN NOT NULL,
  cleanup_pending  BOOLEAN NOT NULL,
  teardown_started BOOLEAN NOT NULL,
  infra_jobs       JSONB,
  tried_tokens     JSONB,
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE job_providers (
  job_id          TEXT NOT NULL REFERENCES jobs(job_id) ON DELETE CASCADE,
  position        INTEGER NOT NULL,
  user_id         TEXT NOT NULL,
  name            TEXT NOT NULL,
  credential_hash TEXT NOT NULL,
  PRIMARY KEY (job_id, position)
);

-- One row per progress panel.
CREATE TABLE vm_runs (
  token_hash   TEXT PRIMARY KEY,
  token        BYTEA NOT NULL, -- encrypted
  job_id       TEXT NOT NULL,
  username     TEXT NOT NULL,
  role         TEXT NOT NULL,
  vm_name      TEXT NOT NULL,
  output_owner TEXT NOT NULL,
  status       TEXT NOT NULL,
  vm_ready     BOOLEAN NOT NULL,
  failed       BOOLEAN NOT NULL,
  events       JSONB NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE teardowns (
  job_id     TEXT PRIMARY KEY,
  status     TEXT NOT NULL,
  message    TEXT NOT NULL,
  parts      JSONB,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE gateway_certificates (
  serial             TEXT PRIMARY KEY,
  contract_id        TEXT NOT NULL,
  job_id             TEXT NOT NULL,
  server_ip          TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  not_after          TIMESTAMPTZ NOT NULL,
  issued_at          TIMESTAMPTZ NOT NULL
);

-- How a session's server VM is reached, until its result is saved.
CREATE TABLE server_vm_access (
  job_id      TEXT PRIMARY KEY,
  ip          TEXT NOT NULL,
  ssh_key     BYTEA NOT NULL, -- encrypted
  known_hosts BYTEA,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A row is a complete result: it is written together with the model's parts.
CREATE TABLE job_results (
  job_id        TEXT PRIMARY KEY,
  model_file    TEXT NOT NULL,
  model_size    BIGINT NOT NULL,
  model_round   INTEGER NOT NULL,
  -- json, not jsonb: answered as it was written.
  metrics       JSON NOT NULL,
  model_summary JSON,
  fetched_at    TIMESTAMPTZ NOT NULL
);

-- The model in pieces: one large value takes the server several times its size
-- in memory.
CREATE TABLE job_result_parts (
  job_id   TEXT NOT NULL REFERENCES job_results(job_id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  data     BYTEA NOT NULL,
  PRIMARY KEY (job_id, position)
);

CREATE TABLE service_keys (
  name        TEXT PRIMARY KEY,
  key         BYTEA NOT NULL, -- encrypted
  certificate BYTEA,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
