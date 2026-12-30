#!/bin/sh
set -eu
umask 077

password="$(cat /run/secrets/postgres_password)"
pgpass_file="/tmp/t7-postgres-replication.pgpass"
printf '%s:5432:replication:%s:%s\n' "$T7_REPLICATION_SOURCE" "$POSTGRES_USER" "$password" > "$pgpass_file"
chown postgres:postgres "$pgpass_file"
chmod 0600 "$pgpass_file"
unset password
export PGPASSFILE="$pgpass_file"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    mkdir -p "$PGDATA"
    chown postgres:postgres "$PGDATA"
    gosu postgres pg_basebackup \
        -h "$T7_REPLICATION_SOURCE" \
        -p 5432 \
        -U "$POSTGRES_USER" \
        -D "$PGDATA" \
        -X stream \
        --checkpoint=fast \
        -R \
        -C \
        -S "$T7_REPLICATION_SLOT" \
        -w \
        -P
fi

exec /usr/local/bin/docker-entrypoint.sh "$@"
