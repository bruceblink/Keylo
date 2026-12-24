import {
  REPO_ROOT, CONTAINER_OWNER_LABEL, CONTAINER_READINESS_TIMEOUT_MS,
  RunnerFailure, fail, writeStatus, sanitizedEnvironment
} from './real-service-common.mjs';
import { runCommand, throwIfInterrupted, getFreeLoopbackPort } from './real-service-process.mjs';

const POSTGRES_IMAGE = 'postgres:17-alpine';
const MAILPIT_IMAGE = 'axllent/mailpit:v1.21.8';

async function dockerCommand(args, options = {}) {
  return runCommand('docker', args, {
    env: sanitizedEnvironment(),
    cwd: REPO_ROOT,
    captureStdout: options.captureStdout ?? false,
    timeoutMs: options.timeoutMs ?? 180_000,
    ignoreInterrupt: options.ignoreInterrupt ?? false
  });
}

async function ensureLocalDocker() {
  const context = await dockerCommand(['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], {
    captureStdout: true,
    timeoutMs: 20_000
  });
  if (context.code !== 0) fail('local_docker_context_unavailable');
  const host = context.stdout.trim();
  const localSocket = /^(unix|npipe):\/\//i.test(host);
  const localTcp = /^tcp:\/\/(localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?(?:\/.*)?$/i.test(host);
  if (!localSocket && !localTcp) fail('remote_docker_context_rejected');

  const info = await dockerCommand(['info'], { timeoutMs: 30_000 });
  if (info.code !== 0) fail('local_docker_unavailable');
}

function parsePublishedLoopbackPort(output) {
  const line = output.split(/\r?\n/).map((item) => item.trim()).find((item) => item.length > 0);
  const match = line?.match(/^127\.0\.0\.1:(\d+)$/);
  if (!match) return undefined;
  const port = Number(match[1]);
  return Number.isInteger(port) && port > 0 && port <= 65_535 ? port : undefined;
}

async function createContainer(container, args) {
  const label = `${CONTAINER_OWNER_LABEL}=${container.owner}`;
  const result = await dockerCommand(['create', '--name', container.name, '--label', label, ...args]);
  if (result.code !== 0) fail(container.stage);
  container.created = true;
}

async function getContainerPort(container, internalPort) {
  const result = await dockerCommand(['port', container.name, `${internalPort}/tcp`], { captureStdout: true });
  if (result.code !== 0) fail('docker_published_port_unavailable');
  const port = parsePublishedLoopbackPort(result.stdout);
  if (!port) fail('docker_loopback_binding_invalid');
  return port;
}

async function assertPostgresPublishedPort(state, stage) {
  const publishedPort = await getContainerPort(state.postgresContainer, 5432);
  if (publishedPort !== state.databasePort) fail(stage);
}

async function startContainer(container) {
  const result = await dockerCommand(['start', container.name]);
  if (result.code !== 0) fail(container.stage);
}

async function waitFor(check, stage, timeoutMs, intervalMs = 500) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    throwIfInterrupted();
    try {
      if (await check()) return;
    } catch (error) {
      if (error instanceof RunnerFailure) throw error;
      // Readiness probes can fail while the service is still starting.
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  fail(stage);
}

async function provisionPostgres(state, bundledService) {
  // Docker can reassign an omitted host port when this container is restarted;
  // keep the DATABASE_URL endpoint stable across the outage probe.
  const databasePort = await getFreeLoopbackPort();
  state.databasePort = databasePort;
  const container = {
    name: `keylo-real-pg-${state.runId}`,
    owner: state.runId,
    stage: 'postgres_container_start_failed',
    created: false
  };
  state.containers.push(container);
  state.postgresContainer = container;
  const passwordPath = state.databaseCredentials.postgresPasswordFile;
  await createContainer(container, [
    ...bundledService.networkArgs(state, 'postgres'),
    '--env', 'POSTGRES_USER=postgres',
    '--env', 'POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password',
    '--env', 'POSTGRES_DB=keylo_test',
    '--volume', `${passwordPath}:/run/secrets/postgres_password:ro`,
    '--publish', `127.0.0.1:${databasePort}:5432`,
    '--volume', '/var/lib/postgresql/data',
    POSTGRES_IMAGE
  ]);
  await startContainer(container);
  await assertPostgresPublishedPort(state, 'postgres_published_port_changed');
  await waitFor(async () => {
    const ready = await dockerCommand(['exec', container.name, 'pg_isready', '-U', 'postgres', '-d', 'keylo_test'], {
      timeoutMs: 10_000
    });
    return ready.code === 0;
  }, 'postgres_readiness_timed_out', CONTAINER_READINESS_TIMEOUT_MS);
  writeStatus(`PostgreSQL ready: ${POSTGRES_IMAGE} on 127.0.0.1:${state.databasePort} -> 5432.`);
}

async function provisionMailpit(state, bundledService) {
  const container = {
    name: `keylo-real-mail-${state.runId}`,
    owner: state.runId,
    stage: 'mailpit_container_start_failed',
    created: false
  };
  state.containers.push(container);
  await createContainer(container, [
    ...bundledService.networkArgs(state, 'mailpit'),
    '--publish', '127.0.0.1::1025',
    '--publish', '127.0.0.1::8025',
    MAILPIT_IMAGE
  ]);
  await startContainer(container);
  state.smtpPort = await getContainerPort(container, 1025);
  state.mailpitPort = await getContainerPort(container, 8025);
  const endpoint = `http://127.0.0.1:${state.mailpitPort}/api/v1/messages`;
  await waitFor(async () => {
    const response = await fetch(endpoint, { signal: AbortSignal.timeout(2_000) });
    return response.status === 200;
  }, 'mailpit_readiness_timed_out', CONTAINER_READINESS_TIMEOUT_MS);
  writeStatus(`Mailpit ready: ${MAILPIT_IMAGE}; SMTP 127.0.0.1:${state.smtpPort} -> 1025; API/UI 127.0.0.1:${state.mailpitPort} -> 8025.`);
}

// Remove a container only after its runner label proves it belongs to this invocation.
async function cleanupContainers(containers, runId) {
  let complete = true;
  for (const container of [...containers].reverse()) {
    const inspect = await dockerCommand([
      'inspect', '--format', `{{ index .Config.Labels "${CONTAINER_OWNER_LABEL}" }}`, container.name
    ], { captureStdout: true, timeoutMs: 20_000, ignoreInterrupt: true });

    if (inspect.code !== 0) {
      const dockerAvailable = await dockerCommand(['info'], { timeoutMs: 20_000, ignoreInterrupt: true });
      if (dockerAvailable.code !== 0) complete = false;
      continue;
    }
    if (inspect.stdout.trim() !== runId) {
      complete = false;
      continue;
    }

    const removed = await dockerCommand(['rm', '-f', '-v', container.name], {
      timeoutMs: 60_000,
      ignoreInterrupt: true
    });
    if (removed.code !== 0) complete = false;
  }
  return complete;
}

export {
  dockerCommand, ensureLocalDocker, createContainer, startContainer, waitFor,
  assertPostgresPublishedPort, provisionPostgres, provisionMailpit, cleanupContainers
};
