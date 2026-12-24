import { fileURLToPath } from 'node:url';
import path from 'node:path';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const WEB_ROOT = path.join(REPO_ROOT, 'web');
const CONTAINER_OWNER_LABEL = 'io.keylo.real-service-runner';
const SERVICE_READINESS_TIMEOUT_MS = 120_000;
const CONTAINER_READINESS_TIMEOUT_MS = 60_000;

class RunnerFailure extends Error {
  constructor(stage, exitCode = 1) {
    super(stage);
    this.stage = stage;
    this.exitCode = exitCode;
  }
}

function writeStatus(message) {
  process.stdout.write(`[real-service] ${message}\n`);
}

function fail(stage, exitCode = 1) {
  throw new RunnerFailure(stage, exitCode);
}

function sanitizedEnvironment(overrides = {}) {
  const allowed = [
    'PATHEXT', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'ComSpec', 'COMSPEC',
    'TEMP', 'TMP', 'TMPDIR', 'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA',
    'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'PLAYWRIGHT_BROWSERS_PATH'
  ];
  const env = {};
  for (const key of allowed) {
    const value = process.env[key];
    if (value !== undefined && value !== '') env[key] = value;
  }
  const pathValue = process.env.PATH ?? process.env.Path;
  if (pathValue) env[process.platform === 'win32' ? 'Path' : 'PATH'] = pathValue;
  return { ...env, ...overrides };
}

// Build tools receive only their toolchain locations and platform linker settings.
function sanitizedBuildEnvironment() {
  const env = sanitizedEnvironment();
  const buildKeys = [
    'CARGO_HOME', 'RUSTUP_HOME', 'CARGO_TARGET_DIR', 'RUSTUP_TOOLCHAIN', 'RUSTC', 'RUSTDOC',
    'VCINSTALLDIR', 'VCToolsInstallDir', 'VCToolsVersion', 'WindowsSdkDir', 'WindowsSDKVersion',
    'UniversalCRTSdkDir', 'UCRTVersion', 'VisualStudioVersion', 'VSINSTALLDIR', 'LIB', 'LIBPATH', 'INCLUDE'
  ];
  for (const key of buildKeys) {
    const value = process.env[key];
    if (value !== undefined && value !== '') env[key] = value;
  }
  return env;
}

export {
  REPO_ROOT, WEB_ROOT, CONTAINER_OWNER_LABEL, SERVICE_READINESS_TIMEOUT_MS,
  CONTAINER_READINESS_TIMEOUT_MS, RunnerFailure, writeStatus, fail,
  sanitizedEnvironment, sanitizedBuildEnvironment
};
