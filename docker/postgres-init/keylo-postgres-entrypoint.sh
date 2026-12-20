#!/bin/sh
set -eu

database_password_source="/run/secrets/.database_password"
database_password_file="/run/postgresql/.keylo-migrator-password"
source_password_file="/run/secrets/.database_runtime_password"
runtime_password_file="/run/postgresql/.keylo-runtime-password"

test -r "$database_password_source"
test -r "$source_password_file"
install -d -o postgres -g postgres -m 0700 /run/postgresql
install -o postgres -g postgres -m 0400 "$database_password_source" "$database_password_file"
install -o postgres -g postgres -m 0400 "$source_password_file" "$runtime_password_file"
export KEYLO_RUNTIME_PASSWORD_FILE="$runtime_password_file"

exec /usr/local/bin/docker-entrypoint.sh "$@"
