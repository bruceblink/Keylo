import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createBundledService } from './real-service-bundled.mjs';
import { selectsRenewalPermissions } from './real-service-selection.mjs';
import {
  WEB_ROOT, CONTAINER_OWNER_LABEL, SERVICE_READINESS_TIMEOUT_MS,
  RunnerFailure, fail, writeStatus, sanitizedEnvironment
} from './real-service-common.mjs';
import {
  runnerState, isChildRunning, terminateProcessTree, handleSignal, requestServeStop,
  signalExitCode, runCommand, getFreeLoopbackPort, waitForShutdown
} from './real-service-process.mjs';
import {
  dockerCommand, ensureLocalDocker, createContainer, startContainer, waitFor,
  provisionPostgres, provisionMailpit, cleanupContainers
} from './real-service-docker.mjs';
import {
  createTemporaryDirectory, prepareDatabaseCredentials, prepareTemporaryKeyloConfig,
  prepareTemporaryWebAssets, cargoTargetDirectory, buildArtifacts, initializeKeyloSetup,
  verifyReadinessFaultMatrix, provisionDemoClient, provisionHumanAdminTotp, demoAuthorizeURL
} from './real-service-application.mjs';

const SAFE_TEST_TITLES = new Set([
  'OIDC consent reaches the registered callback and preserves denial and code replay checks',
  'OIDC recovery opens an isolated tab and preserves authorization state',
  'OIDC login failures can be retried without retaining passwords',
  'real SMTP links verify email and reset a password exactly once',
  'Admin console loads against the Rust service',
  'Enterprise panels load against the Rust service',
  'Passkey management uses a real local virtual authenticator',
  'Standalone PKI console completes a live configuration and certificate-state flow',
  'Standalone PKI renewal permissions use live authorization',
  'Product mode console enforces live module boundaries'
]);
const PKI_REAL_TEST_TITLE = 'Standalone PKI console completes a live configuration and certificate-state flow';
const PASSKEY_REAL_TEST_TITLE = 'Passkey management uses a real local virtual authenticator';
const PRODUCT_MODE_REAL_TEST_TITLE = 'Product mode console enforces live module boundaries';
const PRODUCT_MODES = ['standalone-admin', 'standalone-iam', 'saas-platform', 'standalone-pki'];
const bundledService = createBundledService({
  dockerCommand, createContainer, startContainer, waitFor, fail, writeStatus,
  ownerLabel: CONTAINER_OWNER_LABEL, readinessTimeout: SERVICE_READINESS_TIMEOUT_MS
});

function parseArguments(argv) {
  const options = { serve: false, skipBuild: false, passkey: false, help: false, mode: 'standalone-admin', bundledImage: undefined, playwrightArgs: [] };
  let forwarding = false;

  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (forwarding) {
      options.playwrightArgs.push(argument);
      continue;
    }
    if (argument === '--') {
      forwarding = true;
      continue;
    }
    if (argument === '--skip-build') {
      options.skipBuild = true;
      continue;
    }
    if (argument === '--passkey') {
      options.passkey = true;
      continue;
    }
    if (argument === '--serve') {
      options.serve = true;
      continue;
    }
    if (argument === '--mode') {
      const mode = argv[index + 1];
      if (!PRODUCT_MODES.includes(mode)) fail('unsupported_mode', 64);
      options.mode = mode;
      index += 1;
      continue;
    }
    if (argument === '--bundled-image') {
      const image = argv[index + 1];
      if (!image || !/^[a-zA-Z0-9][a-zA-Z0-9._/:@-]*$/.test(image)) fail('invalid_bundled_image', 64);
      options.bundledImage = image;
      index += 1;
      continue;
    }
    if (argument === '--help' || argument === '-h') {
      options.help = true;
      continue;
    }
    fail('invalid_arguments', 64);
  }

  for (let index = 0; index < options.playwrightArgs.length; index += 1) {
    const argument = options.playwrightArgs[index];
    if (argument.startsWith('--grep=') || argument.startsWith('--grep-invert=')) continue;
    if (
      (argument === '--grep' || argument === '--grep-invert')
      && index + 1 < options.playwrightArgs.length
    ) {
      index += 1;
      continue;
    }
    fail('unsupported_playwright_argument', 64);
  }

  if (options.serve && options.playwrightArgs.length > 0) {
    fail('serve_does_not_accept_playwright_arguments', 64);
  }
  if (options.skipBuild && options.bundledImage) fail('skip_build_conflicts_with_bundled_image', 64);
  if (options.passkey && options.mode !== 'standalone-admin') fail('passkey_mode_conflicts_with_product_mode', 64);
  if (options.passkey && options.serve) fail('passkey_mode_does_not_support_serve', 64);
  return options;
}

function printUsage() {
  writeStatus('Usage: node tests/real-service-runner.mjs [--skip-build | --bundled-image IMAGE] [--serve] [--passkey | --mode standalone-admin|standalone-iam|saas-platform|standalone-pki] [-- PLAYWRIGHT_ARGS...]');
}

function isRustKeyloBinary(binary) {
  const normalized = path.normalize(binary);
  const expectedName = process.platform === 'win32' ? 'keylo.exe' : 'keylo';
  return path.basename(normalized) === expectedName
    && normalized.split(path.sep).includes('target')
    && normalized.split(path.sep).includes('debug');
}

async function verifyRustStaticHosting(state) {
  if (state.options.bundledImage) {
    await bundledService.verifyImage(state);
  } else {
    if (!state.service || !state.serviceBinaryPath || !isRustKeyloBinary(state.serviceBinaryPath)) {
      fail('rust_service_binary_verification_failed');
    }
    if (!isChildRunning(state.service)) fail('rust_service_not_running');
  }

  // Only the service may be active here. The runner starts no frontend server.
  const unexpectedChildren = [...runnerState.activeChildren].filter((child) => child !== state.service);
  if (unexpectedChildren.length > 0) fail('independent_frontend_process_detected');

  const shellResponse = await fetch(`${state.baseURL}/setup/admin/`, {
    signal: AbortSignal.timeout(10_000)
  });
  if (shellResponse.status !== 200) fail(`rust_frontend_shell_http_${shellResponse.status}`);
  const shell = await shellResponse.text();
  if (!shell.includes('<div id="root"></div>')) fail('rust_frontend_shell_invalid');

  const assetPaths = [...shell.matchAll(/(?:src|href)="(\/setup\/assets\/[^"]+)"/g)]
    .map((match) => match[1]);
  if (assetPaths.length === 0) fail('rust_frontend_assets_missing');
  for (const assetPath of assetPaths) {
    const assetResponse = await fetch(`${state.baseURL}${assetPath}`, {
      signal: AbortSignal.timeout(10_000)
    });
    if (assetResponse.status !== 200) fail('rust_frontend_asset_unavailable');
    const asset = await assetResponse.arrayBuffer();
    if (asset.byteLength === 0) fail('rust_frontend_asset_empty');
  }

  const service = state.options.bundledImage ? `bundled image ${state.bundledImageId}` : path.basename(state.serviceBinaryPath);
  writeStatus(`Rust service hosting check: ${service} served shell and ${assetPaths.length} web assets; no independent Vite frontend process started.`);
}

async function startKeylo(state) {
  if (state.options.bundledImage) {
    await bundledService.start(state);
    return;
  }
  const binary = path.join(await cargoTargetDirectory(), 'debug', process.platform === 'win32' ? 'keylo.exe' : 'keylo');
  try {
    await fs.access(binary);
  } catch {
    fail('keylo_binary_missing');
  }

  state.serviceBinaryPath = binary;
  const child = spawn(binary, [], {
    cwd: state.tempRoot,
    env: sanitizedEnvironment({ RUST_LOG: 'off' }),
    stdio: 'ignore',
    detached: process.platform !== 'win32',
    windowsHide: true
  });
  state.service = child;
  runnerState.activeChildren.add(child);
  child.once('close', () => runnerState.activeChildren.delete(child));
  child.once('error', () => runnerState.activeChildren.delete(child));

  await waitFor(async () => {
    if (!isChildRunning(child)) fail('keylo_exited_before_readiness');
    const response = await fetch(`${state.keyloURL}/healthz`, { signal: AbortSignal.timeout(2_000) });
    if (response.status !== 200) return false;
    const body = await response.json();
    return body.status === 'ok' && body.service === 'keylo';
  }, 'keylo_readiness_timed_out', SERVICE_READINESS_TIMEOUT_MS, 400);
  writeStatus(`Keylo health endpoint ready: ${state.keyloURL}/healthz.`);
}

function createReporterFilter() {
  let pending = '';
  let testCount = 0;
  let summary;
  const consume = (rawLine) => {
    const line = rawLine.trim();
    const testMatch = line.match(/^\[real-browser\] (.+): (passed|failed|timedOut|skipped|interrupted)(?: at ([a-z0-9_]+))?$/);
    if (testMatch && SAFE_TEST_TITLES.has(testMatch[1])) {
      testCount += 1;
      const stage = testMatch[3] ? ` at ${testMatch[3]}` : '';
      writeStatus(`Browser test ${testCount}: ${testMatch[1]} — ${testMatch[2]}${stage}.`);
      return;
    }
    const summaryMatch = line.match(/^\[real-browser\] (passed|failed|timedOut|interrupted); (\d+) passed, (\d+) failed$/);
    if (summaryMatch) {
      summary = {
        status: summaryMatch[1],
        passed: Number(summaryMatch[2]),
        failed: Number(summaryMatch[3])
      };
    }
  };
  return {
    onChunk(chunk) {
      pending += chunk;
      const lines = pending.split(/\r?\n/);
      pending = lines.pop() ?? '';
      for (const line of lines) consume(line);
    },
    finish() {
      if (pending) consume(pending);
      return { testCount, summary };
    }
  };
}

async function cleanup(state) {
  let complete = true;
  let serviceStopped = true;

  if (state.service) {
    await terminateProcessTree(state.service);
    serviceStopped = !isChildRunning(state.service);
    if (!serviceStopped) complete = false;
    state.service = undefined;
  }

  let otherChildrenStopped = true;
  for (const child of [...runnerState.activeChildren]) {
    await terminateProcessTree(child);
    if (isChildRunning(child)) otherChildrenStopped = false;
  }
  if (!otherChildrenStopped) {
    complete = false;
    writeStatus('Child process cleanup: incomplete; temporary files may still be in use.');
  }

  let containersRemoved = true;
  if (state.containers.length > 0) {
    if (await cleanupContainers(state.containers, state.runId)) {
      writeStatus('Docker containers and anonymous volumes: removed.');
    } else {
      containersRemoved = false;
      complete = false;
      writeStatus('Docker cleanup: incomplete; check the local Docker daemon.');
    }
  }

  if (state.network) {
    if (containersRemoved && await bundledService.cleanupNetwork(state.network, state.runId)) {
      writeStatus('Isolated Docker network: removed.');
    } else {
      complete = false;
      containersRemoved = false;
      writeStatus('Docker network cleanup: incomplete; check the local Docker daemon.');
    }
  }

  if (state.tempRoot) {
    const resolvedTempRoot = path.resolve(tmpdir());
    const resolvedTarget = path.resolve(state.tempRoot);
    const safeTarget = path.dirname(resolvedTarget) === resolvedTempRoot
      && /^keylo-real-service-[a-zA-Z0-9_-]+$/.test(path.basename(resolvedTarget));
    if (!safeTarget) {
      complete = false;
      writeStatus('Temporary file cleanup: refused an unexpected path.');
    } else if (containersRemoved && serviceStopped && otherChildrenStopped) {
      try {
        await fs.rm(resolvedTarget, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
        writeStatus('Temporary configuration, RSA keys, database credentials, and web assets: removed.');
      } catch {
        complete = false;
        writeStatus('Temporary file cleanup: incomplete; a local file may be locked.');
      }
    } else {
      complete = false;
      writeStatus('Temporary secrets retained because a service or container may still use them.');
    }
  }
  return complete;
}

async function initializeService(state, options) {
  state.runId = randomUUID().replaceAll('-', '');
  state.adminId = `real-admin-${randomBytes(8).toString('hex')}`;
  state.adminSecret = randomBytes(32).toString('hex');
  state.humanAdminUsername = `real-human-${randomBytes(8).toString('hex')}`;
  state.humanAdminEmail = `${state.humanAdminUsername}@example.test`;
  state.humanAdminPassword = `RealAdmin#${randomBytes(24).toString('hex')}A9!`;
  state.mfaSecretKey = randomBytes(32).toString('base64');

  await buildArtifacts(options);
  await ensureLocalDocker();
  if (options.bundledImage) await bundledService.prepareNetwork(state);

  state.tempRoot = await createTemporaryDirectory();
  state.databaseCredentials = await prepareDatabaseCredentials(state.tempRoot);

  await provisionPostgres(state, bundledService);
  await provisionMailpit(state, bundledService);

  state.keyloPort = await getFreeLoopbackPort();
  state.keyloURL = `http://127.0.0.1:${state.keyloPort}`;
  state.passkeyURL = `http://localhost:${state.keyloPort}`;
  state.baseURL = state.keyloURL;
  await prepareTemporaryKeyloConfig(state.tempRoot, {
    runId: state.runId,
    mode: options.mode,
    shortTokenLifetime: state.renewalPermissionsSelected,
    bundled: Boolean(options.bundledImage),
    keyloPort: state.keyloPort,
    databasePort: state.databasePort,
    smtpPort: state.smtpPort,
    baseURL: options.passkey ? state.passkeyURL : state.baseURL,
    adminId: state.adminId,
    adminSecret: state.adminSecret,
    humanAdminUsername: state.humanAdminUsername,
    humanAdminEmail: state.humanAdminEmail,
    humanAdminPassword: state.humanAdminPassword,
    mfaSecretKey: state.mfaSecretKey
  });
  if (!options.bundledImage) await prepareTemporaryWebAssets(state.tempRoot);

  await startKeylo(state);
  await verifyRustStaticHosting(state);
  await initializeKeyloSetup(state);
  await verifyReadinessFaultMatrix(state);
}

async function serveService(state, options) {
  if (options.mode === 'standalone-pki') {
    await provisionHumanAdminTotp(state);
    writeStatus(`Standalone PKI console: ${state.keyloURL}/setup/admin/.`);
    writeStatus('Standalone PKI browser service is ready; OIDC demo provisioning was skipped.');
  } else {
    await provisionDemoClient(state);
  }
  writeStatus(`Mailpit UI/API: http://127.0.0.1:${state.mailpitPort}/`);
  if (options.mode !== 'standalone-pki') {
    writeStatus(`Demo sign-in: ${demoAuthorizeURL(state.baseURL)}`);
  }
  writeStatus('Serve mode is ready. Type stop or press Ctrl+C to remove the isolated services.');
  process.stdin.setEncoding('utf8');
  let stdinBuffer = '';
  const onStdinData = (chunk) => {
    stdinBuffer += chunk;
    const lines = stdinBuffer.split(/\r?\n/);
    stdinBuffer = lines.pop() ?? '';
    if (lines.some((line) => line.trim().toLowerCase() === 'stop')) requestServeStop();
  };
  process.stdin.on('data', onStdinData);
  try {
    await waitForShutdown();
  } finally {
    process.stdin.removeListener('data', onStdinData);
    process.stdin.pause();
  }
  return runnerState.requestedSignal ? signalExitCode() : 0;
}

async function runBrowserChecks(state, options) {
  await provisionHumanAdminTotp(state);
  const mailpitURL = `http://127.0.0.1:${state.mailpitPort}`;
  const outputDirectory = path.join(state.tempRoot, 'playwright-results');
  await fs.mkdir(outputDirectory, { recursive: true, mode: 0o700 });
  const testEnv = sanitizedEnvironment({
    KEYLO_REAL_BASE_URL: state.baseURL,
    KEYLO_REAL_PASSKEY_BASE_URL: state.passkeyURL,
    KEYLO_REAL_MAILPIT_URL: mailpitURL,
    KEYLO_REAL_PRODUCT_MODE: options.mode,
    KEYLO_REAL_ADMIN_ID: state.adminId,
    KEYLO_REAL_ADMIN_SECRET: state.adminSecret,
    KEYLO_REAL_HUMAN_ADMIN_USERNAME: state.humanAdminUsername,
    KEYLO_REAL_HUMAN_ADMIN_PASSWORD: state.humanAdminPassword,
    KEYLO_REAL_HUMAN_ADMIN_TOTP_SEED: state.humanAdminTotpSeed,
    KEYLO_REAL_HUMAN_ADMIN_TOTP_LAST_STEP: String(state.humanAdminTotpLastStep),
    ...(state.renewalPermissionsSelected ? {
      KEYLO_REAL_FIXTURE_PG_PORT: String(state.databasePort),
      KEYLO_REAL_FIXTURE_PASSWORD_FILE: state.databaseCredentials.postgresPasswordFile,
      ...(process.env.CARGO_TARGET_DIR ? { CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR } : {})
    } : {}),
    KEYLO_REAL_OUTPUT_DIR: outputDirectory,
    PLAYWRIGHT_NO_COPY_PROMPT: '1'
  });
  writeStatus('Running real-service Playwright checks.');
  const reporterFilter = createReporterFilter();
  const playwrightCli = path.join(WEB_ROOT, 'node_modules', '@playwright', 'test', 'cli.js');
  const result = await runCommand(process.execPath, [
    playwrightCli, 'test', '--config', 'playwright.real.config.ts', ...options.playwrightArgs
  ], {
    cwd: WEB_ROOT,
    env: testEnv,
    captureStdout: true,
    onStdout: reporterFilter.onChunk,
    timeoutMs: 390_000
  });
  if (runnerState.requestedSignal) fail('interrupted', signalExitCode());
  const report = reporterFilter.finish();
  if (report.summary) {
    writeStatus(`Playwright summary: ${report.summary.passed} passed, ${report.summary.failed} failed.`);
  }
  if (result.code !== 0) {
    writeStatus(`Playwright process exit status: ${result.code}.`);
    fail(result.timedOut ? 'playwright_timed_out' : 'playwright_failed', result.code);
  }
  if (report.summary?.status !== 'passed' || report.summary.passed === 0 || report.summary.failed !== 0) {
    fail('playwright_report_incomplete');
  }
  if (!report.summary) fail('playwright_report_incomplete');
  writeStatus(`Playwright checks: ${report.summary.passed} passed, ${report.summary.failed} failed.`);
}

async function main() {
  const state = {
    containers: [],
    tempRoot: undefined,
    databaseCredentials: undefined,
    service: undefined
  };
  let exitCode = 0;

  process.on('SIGINT', handleSignal);
  process.on('SIGTERM', handleSignal);

  try {
    const options = parseArguments(process.argv.slice(2));
    if (options.help) {
      printUsage();
      return 0;
    }
    state.options = options;
    if (!options.serve) {
      const hasGrep = options.playwrightArgs.some((argument) => argument === '--grep' || argument.startsWith('--grep='));
      if (options.passkey) {
        if (!hasGrep) options.playwrightArgs.push('--grep', PASSKEY_REAL_TEST_TITLE);
      } else if (options.mode === 'standalone-pki') {
        if (!hasGrep) options.playwrightArgs.push('--grep', PKI_REAL_TEST_TITLE);
      } else if (options.mode !== 'standalone-admin') {
        if (!hasGrep) options.playwrightArgs.push('--grep', PRODUCT_MODE_REAL_TEST_TITLE);
      } else {
        options.playwrightArgs.push('--grep-invert', `${PKI_REAL_TEST_TITLE}|Standalone PKI renewal permissions|${PASSKEY_REAL_TEST_TITLE}|${PRODUCT_MODE_REAL_TEST_TITLE}`);
      }
    }
    state.renewalPermissionsSelected = !options.serve
      && options.mode === 'standalone-pki'
      && selectsRenewalPermissions(options.playwrightArgs);
    await initializeService(state, options);
    if (options.serve) {
      exitCode = await serveService(state, options);
    } else {
      await runBrowserChecks(state, options);
    }
  } catch (error) {
    if (runnerState.requestedSignal) {
      exitCode = signalExitCode();
      writeStatus(`Interrupted (${runnerState.requestedSignal}); preserving exit status ${exitCode}.`);
    } else if (error instanceof RunnerFailure) {
      exitCode = error.exitCode;
      writeStatus(`Failed at ${error.stage}; diagnostics and service logs are suppressed.`);
    } else {
      exitCode = 1;
      writeStatus('Failed during runner setup; diagnostics and service logs are suppressed.');
    }
  } finally {
    runnerState.cleanupInProgress = true;
    try {
      const cleanupComplete = await cleanup(state);
      if (!cleanupComplete && exitCode === 0) exitCode = 1;
      if (cleanupComplete) writeStatus('Cleanup complete.');
    } catch {
      if (exitCode === 0) exitCode = 1;
      writeStatus('Cleanup failed; diagnostics are suppressed.');
    } finally {
      process.removeListener('SIGINT', handleSignal);
      process.removeListener('SIGTERM', handleSignal);
    }
  }

  return exitCode;
}

main().then((code) => {
  process.exitCode = code;
}).catch(() => {
  writeStatus('Runner failed; diagnostics are suppressed.');
  process.exitCode = runnerState.requestedSignal ? signalExitCode() : 1;
});
