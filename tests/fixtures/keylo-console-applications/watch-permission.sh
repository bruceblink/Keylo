#!/usr/bin/env bash
# Watch local browser-test signals and restore the permission on exit.
# Remove any old .done files before submitting a new request. The signal files
# contain no data. One revoke/restore pair completes the watcher.
set -euo pipefail

if [[ $# != 4 ]]; then
    printf 'Usage: bash %s ORGANIZATION_UUID DATABASE SIGNAL_DIR COMPOSE_PROJECT\n' "$0" >&2
    exit 2
fi
organization=$1
database=$2
signal_dir=$3
project=$4
if [[ ! $organization =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] ||
   [[ ! $database =~ ^keylo_console_applications_browser_[a-z0-9_]+$ || ${#database} -gt 63 ]] ||
   [[ $signal_dir != /* || ! -d $signal_dir || ! $project =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
    printf 'Invalid organization, database, signal directory, or Compose project.\n' >&2
    exit 2
fi

# Ignore endpoint overrides and require a local Docker socket context.
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS_VERIFY DOCKER_CERT_PATH
context=$(docker context show 2>/dev/null) || exit 1
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null) || exit 1
if [[ $endpoint != unix:///* ]]; then
    printf 'A local Docker socket context is required.\n' >&2
    exit 1
fi
container=$(docker --context "$context" ps --filter "label=com.docker.compose.project=$project" \
    --filter 'label=com.docker.compose.service=postgres' --filter 'status=running' \
    --format '{{.ID}}' 2>/dev/null) || exit 1
if [[ ! $container =~ ^[a-f0-9]{12,64}$ ]]; then
    printf 'Exactly one running Compose postgres service is required.\n' >&2
    exit 1
fi
service=$(docker --context "$context" inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Running}}' "$container" 2>/dev/null) || exit 1
if [[ $service != 'postgres true' ]]; then
    printf 'The selected container is not a running Compose postgres service.\n' >&2
    exit 1
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
permission_sql=$script_dir/permission.sql
[[ -f $permission_sql ]] || { printf 'Permission SQL is missing.\n' >&2; exit 1; }

apply_permission() {
    docker --context "$context" exec -i "$container" psql -X -qAt -w \
        -U keylo_migrator -d "$database" -v ON_ERROR_STOP=1 \
        -v "organization_id=$organization" -v "action=$1" \
        < "$permission_sql" > /dev/null 2>&1
}

permission_present() {
    docker --context "$context" exec "$container" psql -X -qAt -w \
        -U keylo_migrator -d "$database" -v ON_ERROR_STOP=1 \
        -c "SELECT EXISTS (SELECT 1 FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id WHERE rp.role_id = 'keylo-console-org-admin' AND p.name = 'organization.applications.read')" 2>/dev/null
}

initial_permission=$(permission_present) || exit 1
if [[ $initial_permission != t ]]; then
    printf 'The initial application read permission must be present.\n' >&2
    exit 1
fi

revoked=0
cleanup() {
    local result=$?
    trap - EXIT
    if (( revoked )); then
        if apply_permission restore && [[ $(permission_present) == t ]]; then
            printf 'Permission restored on exit.\n'
        else
            printf 'Permission restoration failed. Run permission.sql with action=restore.\n' >&2
            result=1
        fi
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

printf 'Watching browser permission signals for up to 900 seconds.\n'
SECONDS=0
while (( SECONDS < 900 )); do
    if [[ -e $signal_dir/revoke.request && -e $signal_dir/restore.request ]]; then
        printf 'Conflicting permission requests.\n' >&2
        exit 1
    fi
    if [[ -f $signal_dir/revoke.request && ! -L $signal_dir/revoke.request ]]; then
        (( revoked == 0 )) || { printf 'Permission is already revoked.\n' >&2; exit 1; }
        rm -f -- "$signal_dir/revoke.request" "$signal_dir/revoke.done"
        # Restore even if the SQL call is interrupted after the database commits.
        revoked=1
        apply_permission revoke || { printf 'Permission revocation failed.\n' >&2; exit 1; }
        current_permission=$(permission_present) || exit 1
        [[ $current_permission == f ]] || { printf 'Revocation verification failed.\n' >&2; exit 1; }
        : > "$signal_dir/revoke.done"
        printf 'Permission revoked.\n'
    fi
    if [[ -f $signal_dir/restore.request && ! -L $signal_dir/restore.request ]]; then
        (( revoked == 1 )) || { printf 'Permission has not been revoked.\n' >&2; exit 1; }
        rm -f -- "$signal_dir/restore.request" "$signal_dir/restore.done"
        apply_permission restore || { printf 'Permission restoration failed.\n' >&2; exit 1; }
        current_permission=$(permission_present) || exit 1
        [[ $current_permission == t ]] || { printf 'Restoration verification failed.\n' >&2; exit 1; }
        revoked=0
        : > "$signal_dir/restore.done"
        printf 'Permission restored.\n'
        exit 0
    fi
    sleep 1
done
printf 'Permission watcher timed out.\n' >&2
exit 1
