#!/usr/bin/env python3
"""Run an isolated production Compose regression against a supplied image."""
import argparse
import copy
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid

from production_compose_diagnostics import classify_service_output
from production_compose_http import check
from production_compose_checks import (
    start_production, verify_signing, verify_restart, verify_database_roles, verify_shared_state,
)

ROOT = Path(__file__).resolve().parents[1]

ISSUER = "https://identity.example.test"
ADMIN_ID = "compose-smoke-admin"


def validate_template(config, env, compose, work):
    services = config["services"]
    service = services["keylo"]
    migration_service = services["keylo-migrate"]
    postgres_healthcheck = services["postgres"]["healthcheck"]["test"]
    postgres_healthcheck_command = " ".join(postgres_healthcheck)
    postgres_entrypoint = services["postgres"].get("entrypoint")
    postgres_volume_targets = {
        volume["target"] for volume in services["postgres"].get("volumes", [])
    }
    check(services["postgres"]["environment"]["POSTGRES_USER"] == "keylo_migrator",
          "PostgreSQL migration role mapping")
    check(postgres_entrypoint == ["/usr/local/bin/keylo-postgres-entrypoint.sh"],
          "PostgreSQL secret entrypoint mapping")
    check("/docker-entrypoint-initdb.d/01-create-runtime-role.sh" in postgres_volume_targets
          and "/usr/local/bin/keylo-postgres-entrypoint.sh" in postgres_volume_targets,
          "PostgreSQL initialization wrapper mounts")
    check("PGPASSWORD=" in postgres_healthcheck_command
          and "/run/postgresql/.keylo-migrator-password" in postgres_healthcheck_command
          and "pg_isready -h 127.0.0.1" in postgres_healthcheck_command
          and "psql -h 127.0.0.1" in postgres_healthcheck_command
          and "pg_roles" in postgres_healthcheck_command
          and "POSTGRES_RUNTIME_USER" in postgres_healthcheck_command,
          "PostgreSQL healthcheck must verify the runtime role over TCP")
    check(service["environment"]["DATABASE_URL"].startswith("postgres://keylo_runtime@"),
          "Runtime database role mapping")
    check(service["environment"]["RUN_DATABASE_MIGRATIONS"] == "false",
          "Runtime must not run migrations")
    check(migration_service["command"] == ["migrate"]
          and migration_service["environment"]["RUN_DATABASE_MIGRATIONS"] == "true",
          "Migration service command mapping")
    check(migration_service["environment"]["DATABASE_URL"].startswith("postgres://keylo_migrator@"),
          "Migration database role mapping")
    check(service["environment"]["OIDC_PUBLIC_ISSUER"] == ISSUER, "Issuer mapping")
    check(service["environment"]["MFA_SECRET_KEY"] == env["MFA_SECRET_KEY"], "MFA key mapping")
    check(service["environment"].get("MFA_REQUIRE_FOR_ADMINS") == "false", "Default MFA policy mapping")
    check(str(service["environment"]["SERVER_PORT"]) == "2345", "Container listener port")
    check(any(str(p["published"]) == "18435" and p["target"] == 2345 for p in service["ports"]),
          "Host port mapping")
    mount = next(v for v in service["volumes"] if v["target"] == "/app/keys")
    check(mount.get("read_only") is not True, "Managed signing keys must be writable")
    check(service["healthcheck"]["test"] == ["CMD", "/app/keylo", "healthcheck"],
          "Shell-free readiness probe")
    for required in ("OIDC_PUBLIC_ISSUER", "MFA_SECRET_KEY"):
        incomplete = env.copy()
        del incomplete[required]
        result = subprocess.run(
            compose + ["config", "--quiet"], cwd=work, env=incomplete,
            capture_output=True, text=True, timeout=30,
        )
        check(result.returncode != 0 and required in result.stderr,
              f"Missing {required} must fail")
    print("Production template checks passed", flush=True)


def prepare_fixture(work, project, image):
    shutil.copyfile(ROOT / "docker-compose.yml", work / "docker-compose.yml")
    shutil.copytree(ROOT / "docker/postgres-init", work / "docker/postgres-init")
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    env.pop("MFA_REQUIRE_FOR_ADMINS", None)
    admin_fixture = secrets.token_urlsafe(24) + "Aa1!"
    user_fixture = secrets.token_urlsafe(24) + "Aa1!"
    human_admin_username = "compose-human-" + uuid.uuid4().hex[:12]
    human_admin_email = human_admin_username + "@example.test"
    human_admin_password = secrets.token_urlsafe(24) + "Aa1!"
    fixture_secrets = work / ".secrets"
    fixture_secrets.mkdir(mode=0o700)
    env.update(
        ENVIRONMENT="production",
        OIDC_PUBLIC_ISSUER=ISSUER,
        MFA_SECRET_KEY=secrets.token_hex(16),
        ADMIN_CLIENT_ID=ADMIN_ID,
        ADMIN_CLIENT_SECRET=admin_fixture,
        ENABLE_SETUP_WIZARD="true",
        SERVER_PORT="18435",
        POSTGRES_PORT="18432",
        CORS_ALLOWED_ORIGINS="http://127.0.0.1:5173",
        JWT_KEYS_DIR="./keys",
        LOG_TO_FILE="false",
        KEYLO_RUST_LOG="keylo=info",
    )

    def run(args, label, timeout=180, **kwargs):
        result = subprocess.run(
            args, cwd=work, env=kwargs.get("env", env),
            capture_output=True, text=True, timeout=timeout,
        )
        check(result.returncode == 0, f"{label} failed (exit {result.returncode})")
        return result.stdout

    fixture_tool = [sys.executable, str(ROOT / "scripts/secret_tool.py")]
    run(fixture_tool + ["generate-deployment", "--keep-database-plain"], "Generate CI fixtures")
    check((fixture_secrets / ".database_runtime_password").exists(),
          "Fixture generator must retain the runtime role password for PostgreSQL init")
    run(fixture_tool + ["generate-rsa"], "Generate CI signing keys")
    (work / "logs").mkdir()
    compose = [
        "docker", "compose", "--project-name", project, "--project-directory",
        str(work), "--env-file", "/dev/null", "-f", str(work / "docker-compose.yml"),
    ]
    config = json.loads(run(compose + ["config", "--format", "json"], "Render Compose"))
    validate_template(config, env, compose, work)
    env["MFA_REQUIRE_FOR_ADMINS"] = "true"
    config = json.loads(run(compose + ["config", "--format", "json"], "Render MFA policy"))
    check(config["services"]["keylo"]["environment"].get("MFA_REQUIRE_FOR_ADMINS") == "true",
          "Enabled MFA policy mapping")
    services = config["services"]
    service = services["keylo"]
    migration_service = services["keylo-migrate"]

    # Keep the resolved production configuration, changing only names,
    # host port exposure and selection of the prebuilt runtime image.
    for name, definition in services.items():
        definition["container_name"] = project + "-" + name
    services["postgres"].pop("ports", None)
    service.pop("build", None)
    service["image"] = image
    migration_service.pop("build", None)
    migration_service["image"] = image
    service["ports"] = [{"target": 2345, "published": "0",
                         "host_ip": "127.0.0.1", "protocol": "tcp"}]
    runtime = work / "compose.runtime.json"
    human_admin_environment = {
        "ENABLE_SUPER_ADMIN_BOOTSTRAP": "true",
        "SUPER_ADMIN_USERNAME": human_admin_username,
        "SUPER_ADMIN_EMAIL": human_admin_email,
        "SUPER_ADMIN_PASSWORD": human_admin_password,
    }
    service["environment"].update(human_admin_environment)
    migration_service["environment"].update(human_admin_environment)
    migration_service["environment"]["MFA_REQUIRE_FOR_ADMINS"] = "true"
    peer = copy.deepcopy(service)
    peer["container_name"] = project + "-keylo-peer"
    peer["profiles"] = ["peer"]
    peer["ports"] = [{"target": 2345, "published": "0",
                      "host_ip": "127.0.0.1", "protocol": "tcp"}]
    services["keylo-peer"] = peer
    runtime.write_text(json.dumps(config), encoding="utf-8")
    runtime.chmod(0o600)
    compose[-1] = str(runtime)
    return (env, run, compose, services, admin_fixture, user_fixture,
            human_admin_username, human_admin_password)


def verify(image):
    project = "keylo-ci-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix=project + "-") as directory:
        work = Path(directory)
        env, run, compose, services, admin_fixture, user_fixture, username, password = (
            prepare_fixture(work, project, image)
        )

        def cmd(args, label, timeout=180):
            return run(compose + args, label, timeout)

        def base_url():
            address = cmd(["port", "keylo", "2345"], "Resolve loopback port").strip()
            check(address.startswith("127.0.0.1:"), "Test port must be isolated")
            return "http://" + address

        def report_failure():
            # Do not print raw container logs, inspect output, or resolved
            # environment variables. Report only fixed diagnostic categories.
            for name in services:
                try:
                    container = cmd(["ps", "-a", "-q", name], f"Inspect {name}").strip()
                    if not container:
                        print(f"Diagnostic {name}: no container", flush=True)
                        continue
                    state = json.loads(run(
                        ["docker", "inspect", "--format", "{{json .State}}", container],
                        f"Read {name} state", 20,
                    ))
                    print(
                        f"Diagnostic {name}: running={state.get('Running') is True}, "
                        f"exit={int(state.get('ExitCode', -1))}, "
                        f"health={state.get('Health', {}).get('Status', 'none')}",
                        flush=True,
                    )
                    logs = subprocess.run(
                        ["docker", "logs", "--tail", "150", container],
                        cwd=work, env=env, capture_output=True, text=True, timeout=20,
                    )
                    detected = classify_service_output(
                        name,
                        logs.stdout,
                        logs.stderr,
                        exit_code=int(state.get("ExitCode", -1)),
                        health=state.get("Health", {}).get("Status", "none"),
                    )
                    print(
                        f"Diagnostic {name}: " + (", ".join(detected) or "no classified error"),
                        flush=True,
                    )
                except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired):
                    print(f"Diagnostic {name}: unavailable", flush=True)

        try:
            base = start_production(cmd, base_url, compose, work, env)
            signing = verify_signing(base, admin_fixture, username, password, user_fixture)
            base, recovered_admin = verify_restart(
                cmd, base_url, run, compose, work, env, base, admin_fixture, signing
            )
            postgres_query = verify_database_roles(run, compose, work, env)
            verify_shared_state(cmd, base, recovered_admin, signing["human"], signing["username"],
                                user_fixture, postgres_query)
        except Exception:
            report_failure()
            raise
        finally:
            cmd(["--profile", "peer", "down", "--volumes", "--remove-orphans"],
                "Clean only the isolated project", 120)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    try:
        verify(args.image)
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        message = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        print("Production Compose check failed: " + message, file=sys.stderr)
        raise SystemExit(1) from None
