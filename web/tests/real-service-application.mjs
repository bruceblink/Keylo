import { createCipheriv, createHash, createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  REPO_ROOT, WEB_ROOT, SERVICE_READINESS_TIMEOUT_MS, CONTAINER_READINESS_TIMEOUT_MS,
  RunnerFailure, fail, writeStatus, sanitizedEnvironment, sanitizedBuildEnvironment
} from './real-service-common.mjs';
import { runCommand } from './real-service-process.mjs';
import { dockerCommand, waitFor, assertPostgresPublishedPort } from './real-service-docker.mjs';

async function createTemporaryDirectory() {
  return fs.mkdtemp(path.join(tmpdir(), 'keylo-real-service-'));
}

async function prepareDatabaseCredentials(tempRoot) {
  const secretsDirectory = path.join(tempRoot, '.secrets');
  await fs.mkdir(secretsDirectory, { recursive: true, mode: 0o700 });
  const postgresPasswordFile = path.join(secretsDirectory, 'postgres_password');
  const encryptedPasswordFile = path.join(secretsDirectory, 'database_password.enc');
  const encryptionKeyFile = path.join(secretsDirectory, 'database_password.key');

  // Docker receives only a mounted one-time password file; Keylo receives only its AES-GCM form.
  const postgresPassword = randomBytes(32).toString('hex');
  const encryptionKey = randomBytes(32);
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', encryptionKey, nonce);
  const ciphertext = Buffer.concat([cipher.update(postgresPassword, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  const encryptedValue = [
    'secret', 'v1', 'aes-256-gcm', nonce.toString('base64'), ciphertext.toString('base64')
  ].join(':');

  await fs.writeFile(postgresPasswordFile, `${postgresPassword}\n`, { mode: 0o600 });
  await fs.writeFile(encryptionKeyFile, `${encryptionKey.toString('base64')}\n`, { mode: 0o600 });
  await fs.writeFile(encryptedPasswordFile, `${encryptedValue}\n`, { mode: 0o600 });
  return { postgresPasswordFile, encryptedPasswordFile, encryptionKeyFile };
}

async function prepareTemporaryKeyloConfig(tempRoot, values) {
  const keyDirectory = path.join(tempRoot, 'keys');
  await fs.mkdir(keyDirectory, { recursive: true, mode: 0o700 });
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' }
  });
  await fs.writeFile(path.join(keyDirectory, 'private.pem'), privateKey, { mode: 0o600 });
  await fs.writeFile(path.join(keyDirectory, 'public.pem'), publicKey, { mode: 0o600 });

  const entries = {
    ENVIRONMENT: 'development',
    SERVER_ADDR: values.bundled ? '0.0.0.0' : '127.0.0.1',
    SERVER_PORT: values.bundled ? '2345' : String(values.keyloPort),
    DATABASE_URL: values.bundled ? 'postgres://postgres@postgres:5432/keylo_test' : `postgres://postgres@127.0.0.1:${values.databasePort}/keylo_test`,
    DATABASE_PASSWORD_ENC_FILE: './.secrets/database_password.enc',
    DATABASE_PASSWORD_KEY_FILE: './.secrets/database_password.key',
    JWT_PRIVATE_KEY_PATH: './keys/private.pem',
    JWT_PUBLIC_KEY_PATH: './keys/public.pem',
    JWT_KEY_ID: `real-${values.runId.slice(0, 16)}`,
    OIDC_PUBLIC_ISSUER: values.baseURL,
    ALLOW_INSECURE_INTERNAL_HTTP: 'true',
    CORS_ALLOWED_ORIGINS: values.baseURL,
    MAIL_PROVIDER: 'smtp',
    SMTP_HOST: values.bundled ? 'mailpit' : '127.0.0.1',
    SMTP_PORT: values.bundled ? '1025' : String(values.smtpPort),
    SMTP_TLS_MODE: 'plain',
    SMTP_FROM: 'no-reply@example.test',
    SMTP_TIMEOUT_SECONDS: '5',
    ADMIN_CLIENT_ID: values.adminId,
    ADMIN_CLIENT_SECRET: values.adminSecret,
    ENABLE_SUPER_ADMIN_BOOTSTRAP: 'true',
    SUPER_ADMIN_USERNAME: values.humanAdminUsername,
    SUPER_ADMIN_EMAIL: values.humanAdminEmail,
    SUPER_ADMIN_PASSWORD: values.humanAdminPassword,
    MFA_REQUIRE_FOR_ADMINS: 'true',
    MFA_SECRET_KEY: values.mfaSecretKey,
    LOG_TO_FILE: 'false',
    ENABLE_SETUP_WIZARD: 'true',
    ALLOW_IN_MEMORY_FALLBACK: 'false'
  };
  entries.KEYLO_MODE = values.mode;
  if (values.shortTokenLifetime) entries.TOKEN_EXPIRY_SECONDS = '90';

  const dotenv = `${Object.entries(entries).map(([key, value]) => `${key}=${value}`).join('\n')}\n`;
  await fs.writeFile(path.join(tempRoot, '.env'), dotenv, { mode: 0o600 });
}

async function prepareTemporaryWebAssets(tempRoot) {
  const source = path.join(WEB_ROOT, 'dist');
  const indexFile = path.join(source, 'index.html');
  try {
    await fs.access(indexFile);
  } catch {
    fail('frontend_build_output_missing');
  }
  await fs.cp(source, path.join(tempRoot, 'web', 'dist'), { recursive: true });
}

async function cargoTargetDirectory() {
  const result = await runCommand('cargo', [
    'metadata', '--no-deps', '--format-version', '1', '--manifest-path', path.join(REPO_ROOT, 'Cargo.toml')
  ], {
    cwd: REPO_ROOT,
    env: sanitizedBuildEnvironment(),
    captureStdout: true,
    // cargo metadata places target_directory after the package records. Keep
    // enough output to parse the complete JSON without changing normal command
    // diagnostics or exposing child output.
    maxStdoutBytes: 1_048_576,
    timeoutMs: 60_000
  });
  if (result.code !== 0) fail('cargo_metadata_failed');
  try {
    const metadata = JSON.parse(result.stdout);
    if (typeof metadata.target_directory === 'string') return metadata.target_directory;
  } catch {
    // Do not surface command output because it may include user-specific paths.
  }
  fail('cargo_target_directory_unavailable');
}

async function buildArtifacts(options) {
  if (options.bundledImage) {
    writeStatus('Build: using the explicitly selected local bundled image.');
    return;
  }
  if (options.skipBuild) {
    writeStatus('Build: skipped by --skip-build.');
    return;
  }

  writeStatus('Type checking the frontend.');
  const typecheck = await runCommand(process.execPath, [
    path.join(WEB_ROOT, 'node_modules', 'typescript', 'bin', 'tsc'), '-b'
  ], {
    cwd: WEB_ROOT,
    env: sanitizedEnvironment(),
    timeoutMs: 600_000
  });
  if (typecheck.code !== 0) fail(typecheck.timedOut ? 'frontend_typecheck_timed_out' : 'frontend_typecheck_failed');

  writeStatus('Building frontend assets.');
  const frontend = await runCommand(process.execPath, [
    path.join(WEB_ROOT, 'node_modules', 'vite', 'bin', 'vite.js'), 'build'
  ], {
    cwd: WEB_ROOT,
    env: sanitizedEnvironment(),
    timeoutMs: 600_000
  });
  if (frontend.code !== 0) fail(frontend.timedOut ? 'frontend_build_timed_out' : 'frontend_build_failed');
  writeStatus('Frontend build: passed.');

  writeStatus('Building Keylo.');
  const backend = await runCommand('cargo', ['build', '--manifest-path', path.join(REPO_ROOT, 'Cargo.toml'), '--bin', 'keylo'], {
    cwd: REPO_ROOT,
    env: sanitizedBuildEnvironment(),
    timeoutMs: 900_000
  });
  if (backend.code !== 0) fail(backend.timedOut ? 'keylo_build_timed_out' : 'keylo_build_failed');
  writeStatus('Keylo build: passed.');
}

async function initializeKeyloSetup(state) {
  let response;
  try {
    response = await fetch(`${state.keyloURL}/setup/initialize`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        admin_client_id: state.adminId,
        admin_client_secret: state.adminSecret
      }),
      signal: AbortSignal.timeout(15_000)
    });
  } catch {
    fail('keylo_setup_initialization_failed');
  }
  if (response.status !== 200) fail(`keylo_setup_initialization_http_${response.status}`);

  await waitFor(async () => {
    const ready = await fetch(`${state.keyloURL}/readyz`, { signal: AbortSignal.timeout(2_000) });
    if (ready.status !== 200) return false;
    const body = await ready.json();
    return body.status === 'ok' && body.service === 'keylo' && body.checks?.database === 'ok';
  }, 'keylo_readiness_timed_out', SERVICE_READINESS_TIMEOUT_MS, 400);
  writeStatus(`Keylo ready: ${state.keyloURL}/readyz reports database readiness.`);
}

async function readReadiness(state) {
  // setup status and the database probe each have the service's bounded
  // readiness budget; allow both bounded checks to finish before aborting the
  // client request so an outage probe does not leave an in-flight handler.
  const response = await fetch(`${state.keyloURL}/readyz`, { signal: AbortSignal.timeout(8_000) });
  let body;
  try {
    body = await response.json();
  } catch {
    body = undefined;
  }
  return { status: response.status, body };
}

function postgresDependency(body) {
  return body?.checks?.mode_dependencies?.dependencies?.find(
    (dependency) => dependency.key === 'postgresql'
  );
}

function healthyReadiness(result) {
  const dependency = postgresDependency(result.body);
  return result.status === 200
    && result.body?.status === 'ok'
    && result.body?.checks?.database === 'ok'
    && result.body?.checks?.mode_dependencies?.ready === true
    && dependency?.state === 'ready'
    && dependency?.ready === true;
}

async function waitForPostgresContainer(state, stage) {
  await waitFor(async () => {
    const ready = await dockerCommand([
      'exec', state.postgresContainer.name, 'pg_isready', '-U', 'postgres', '-d', 'keylo_test'
    ], { timeoutMs: 10_000 });
    return ready.code === 0;
  }, stage, CONTAINER_READINESS_TIMEOUT_MS);
}

// Exercise the live service while the isolated PostgreSQL 17 container is
// healthy, stopped, and recovered. Mode and missing-database branches are
// covered by the Rust matrix test because changing KEYLO_MODE requires a fresh
// process and the production startup path intentionally fails closed first.
async function verifyReadinessFaultMatrix(state) {
  const healthy = await readReadiness(state);
  if (!healthyReadiness(healthy)) fail('readiness_healthy_database_failed');
  writeStatus('Readiness fault matrix: PostgreSQL 17 healthy -> /readyz 200 with database and mode dependency ready.');

  if (!state.postgresContainer?.created) fail('readiness_postgres_container_missing');
  const stopped = await dockerCommand(['stop', '--time', '1', state.postgresContainer.name]);
  if (stopped.code !== 0) fail('readiness_database_stop_failed');

  let outageError;
  try {
    await waitFor(async () => {
      const result = await readReadiness(state);
      return result.status === 503 && result.body?.error_code === 'database_not_ready';
    }, 'readiness_database_outage_not_observed', 15_000, 250);
  } catch (error) {
    outageError = error;
  }

  const restarted = await dockerCommand(['start', state.postgresContainer.name]);
  if (restarted.code !== 0) fail('readiness_database_restart_failed');
  await assertPostgresPublishedPort(state, 'readiness_database_port_changed_after_restart');
  await waitForPostgresContainer(state, 'readiness_database_restart_timed_out');
  let recoveryResult;
  try {
    await waitFor(async () => {
      recoveryResult = await readReadiness(state);
      return healthyReadiness(recoveryResult);
    }, 'readiness_database_recovery_timed_out', 60_000, 250);
  } catch (error) {
    const dependency = postgresDependency(recoveryResult?.body);
    writeStatus(`Readiness recovery observation: HTTP ${recoveryResult?.status ?? 'unobserved'}, error ${recoveryResult?.body?.error_code ?? 'none'}, database ${recoveryResult?.body?.checks?.database ?? 'unobserved'}, setup ${JSON.stringify(recoveryResult?.body?.checks?.setup ?? null)}, PostgreSQL state ${dependency?.state ?? 'unobserved'}, body ${JSON.stringify(recoveryResult?.body ?? null)}.`);
    throw error;
  }

  if (outageError) throw outageError;
  writeStatus('Readiness fault matrix: PostgreSQL 17 stopped -> /readyz 503 database_not_ready; restart -> /readyz 200 recovered.');
}

async function provisionDemoClient(state) {
  let tokenResponse;
  try {
    tokenResponse = await fetch(`${state.baseURL}/v1/admin/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_id: state.adminId, client_secret: state.adminSecret }),
      signal: AbortSignal.timeout(10_000)
    });
    if (!tokenResponse.ok) fail(`demo_client_admin_auth_http_${tokenResponse.status}`);
    const token = await tokenResponse.json();
    if (typeof token.access_token !== 'string') fail('demo_client_admin_auth_failed');

    const clientResponse = await fetch(`${state.baseURL}/v1/admin/oidc/clients`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${token.access_token}`
      },
      body: JSON.stringify({
        client_id: 'real-browser-demo',
        name: 'Real Browser Demo',
        client_type: 'public',
        redirect_uris: ['http://127.0.0.1:32000/callback'],
        scopes: ['openid', 'profile'],
        grant_types: ['authorization_code']
      }),
      signal: AbortSignal.timeout(10_000)
    });
    if (!clientResponse.ok) fail(`demo_client_creation_http_${clientResponse.status}`);
  } catch (error) {
    if (error instanceof RunnerFailure) throw error;
    fail('demo_client_creation_failed');
  }
}

function decodeBase32(value) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const character of value.toUpperCase().replace(/=+$/, '')) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) fail('human_admin_totp_seed_invalid');
    buffer = ((buffer << 5) | digit) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function totpCodeAtStep(seed, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', decodeBase32(seed)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const value = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(value % 1_000_000).padStart(6, '0');
}

// Prepare the isolated admin's TOTP factor once so both browser projects use
// distinct recent proofs without repeating enrollment in the shared database.
async function provisionHumanAdminTotp(state) {
  const login = await fetch(`${state.baseURL}/v1/auth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client_id: state.humanAdminUsername,
      client_secret: state.humanAdminPassword
    }),
    signal: AbortSignal.timeout(10_000)
  });
  if (!login.ok) fail(`human_admin_totp_login_http_${login.status}`);
  const loginBody = await login.json();
  if (typeof loginBody.access_token !== 'string') fail('human_admin_totp_login_invalid');
  const headers = {
    'content-type': 'application/json',
    authorization: `Bearer ${loginBody.access_token}`
  };

  const enrollment = await fetch(`${state.baseURL}/v1/user/mfa/totp/enroll`, {
    method: 'POST',
    headers,
    signal: AbortSignal.timeout(10_000)
  });
  if (!enrollment.ok) fail(`human_admin_totp_enrollment_http_${enrollment.status}`);
  const enrollmentBody = await enrollment.json();
  const seed = enrollmentBody?.data?.manual_entry_key;
  if (typeof seed !== 'string' || seed.length === 0) fail('human_admin_totp_enrollment_invalid');

  const step = Math.floor(Date.now() / 30_000);
  const activation = await fetch(`${state.baseURL}/v1/user/mfa/totp/verify`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ code: totpCodeAtStep(seed, step) }),
    signal: AbortSignal.timeout(10_000)
  });
  if (!activation.ok) fail(`human_admin_totp_activation_http_${activation.status}`);
  state.humanAdminTotpSeed = seed;
  state.humanAdminTotpLastStep = step;
  writeStatus('Synthetic named admin TOTP: enabled through the existing enrollment API.');
}

function demoAuthorizeURL(baseURL) {
  const verifier = randomBytes(32);
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: 'real-browser-demo',
    redirect_uri: 'http://127.0.0.1:32000/callback',
    scope: 'openid profile',
    state: 'codex-real-browser',
    nonce: 'codex-real-browser',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256'
  });
  return `${baseURL}/v1/oidc/authorize?${params.toString()}`;
}

export {
  createTemporaryDirectory, prepareDatabaseCredentials, prepareTemporaryKeyloConfig,
  prepareTemporaryWebAssets, cargoTargetDirectory, buildArtifacts, initializeKeyloSetup,
  verifyReadinessFaultMatrix, provisionDemoClient, provisionHumanAdminTotp, demoAuthorizeURL
};
