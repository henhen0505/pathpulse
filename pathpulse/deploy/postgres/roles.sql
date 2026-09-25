-- Read-only role for the public dashboard (ADR 0006: the dashboard must use a
-- separate read-only role with no ingest credentials).
--
-- NOT a numbered migration: it needs a password and is per-environment.
-- Run once as a superuser or the schema owner, AFTER migrations are applied,
-- passing the password via a psql variable so it never lands in a file:
--
--   psql "$ADMIN_DSN" -v ON_ERROR_STOP=1 \
--        -v dash_password="$PATHPULSE_DASHBOARD_DB_PASSWORD" \
--        -v dbname=pathpulse -f deploy/postgres/roles.sql
--
-- The ingest role (owner of the tables, or a separate role with INSERT/UPDATE/
-- DELETE) is provisioned separately and is never used by the dashboard.

SELECT format('CREATE ROLE pathpulse_dashboard LOGIN PASSWORD %L NOSUPERUSER '
              'NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT',
              :'dash_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pathpulse_dashboard')
\gexec

SELECT format('ALTER ROLE pathpulse_dashboard PASSWORD %L', :'dash_password')
\gexec

-- Belt and braces: every session of this role is read-only.
ALTER ROLE pathpulse_dashboard SET default_transaction_read_only = on;
ALTER ROLE pathpulse_dashboard SET statement_timeout = '5s';

SELECT format('GRANT CONNECT ON DATABASE %I TO pathpulse_dashboard', :'dbname')
\gexec
GRANT USAGE ON SCHEMA public TO pathpulse_dashboard;

-- Start from nothing, then grant exactly what the dashboard reads.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM pathpulse_dashboard;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM pathpulse_dashboard;

-- agents: column-level, so token_hash is unreadable.
GRANT SELECT (id, label, created_at, last_seen) ON agents TO pathpulse_dashboard;
GRANT SELECT ON batches TO pathpulse_dashboard;
GRANT SELECT ON edge_summaries TO pathpulse_dashboard;

-- No INSERT/UPDATE/DELETE/TRUNCATE anywhere, no sequence USAGE.
-- Note: the public-demo restriction (demo agent_id only) is enforced in the
-- dashboard query layer; grants here are table/column level only.
