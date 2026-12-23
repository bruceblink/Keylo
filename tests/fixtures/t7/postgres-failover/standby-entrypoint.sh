#!/bin/sh
set -eu
umask 077

password="$(cat /run/secrets/postgres_password)"
pgpass_file="/tmp/t7-postgres-replication.pgpass"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    mkdir -p "$PGDATA"
    chown postgres:postgres "$PGDATA"
    printf 'primary:5432:replication:%s:%s\n' "$POSTGRES_USER" "$password" > "$pgpass_file"
    chown postgres:postgres "$pgpass_file"
    chmod 0600 "$pgpass_file"
    PGPASSFILE="$pgpass_file" gosu postgres pg_basebackup \
        -h primary \
        -p 5432 \
        -U "$POSTGRES_USER" \
        -D "$PGDATA" \
        -X stream \
        -R \
        -C \
        -S t7_standby_slot \
        -w \
        -P
fi

printf 'primary:5432:replication:%s:%s\n' "$POSTGRES_USER" "$password" > "$pgpass_file"
chown postgres:postgres "$pgpass_file"
chmod 0600 "$pgpass_file"
unset password
export PGPASSFILE="$pgpass_file"

exec /usr/local/bin/docker-entrypoint.sh "$@"
