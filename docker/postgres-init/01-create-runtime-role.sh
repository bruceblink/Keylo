#!/bin/sh
set -eu

runtime_role="${POSTGRES_RUNTIME_USER:-keylo_runtime}"
runtime_password_file="${KEYLO_RUNTIME_PASSWORD_FILE:-/run/secrets/.database_runtime_password}"
runtime_password="$(cat "$runtime_password_file")"

# Create the non-owner role before migrations. Migration SQL grants its current
# DML boundary after all tables exist.
psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=runtime_role="$runtime_role" \
  --set=runtime_password="$runtime_password" <<'SQL'
SELECT format(
  'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS',
  :'runtime_role', :'runtime_password'
)
WHERE NOT EXISTS (
  SELECT 1 FROM pg_roles WHERE rolname = :'runtime_role'
)\gexec
SQL
