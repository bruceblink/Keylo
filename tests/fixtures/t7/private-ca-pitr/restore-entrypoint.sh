#!/bin/sh
set -eu

# Restore once into the separate data volume. A restart uses its existing PGDATA.
mkdir -p "$PGDATA"
if [ ! -f "$PGDATA/keylo-pitr-ready" ]; then
    test -s /backup/base/PG_VERSION
    test -s /backup/base/backup_manifest
    test -z "$(ls -A "$PGDATA")"
    cp -a /backup/base/. "$PGDATA/"
    touch "$PGDATA/recovery.signal"
    chown -R postgres:postgres "$PGDATA"
    chmod 700 "$PGDATA"
    touch "$PGDATA/keylo-pitr-ready"
else
    test -s "$PGDATA/PG_VERSION"
fi

exec /usr/local/bin/docker-entrypoint.sh "$@"
