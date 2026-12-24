import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { RunnerFailure, fail } from './real-service-common.mjs';

const runnerState = {
  activeChildren: new Set(),
  requestedSignal: undefined,
  serveShutdown: undefined,
  cleanupInProgress: false
};

function isChildRunning(child) {
  return Boolean(child && child.exitCode === null && child.signalCode === null);
}

function waitForChildClose(child, timeoutMs) {
  if (!isChildRunning(child)) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => finish(false), timeoutMs);
    const onClose = () => finish(true);
    const finish = (closed) => {
      clearTimeout(timer);
      child.removeListener('close', onClose);
      resolve(closed);
    };
    child.once('close', onClose);
  });
}

function launchQuiet(command, args, options = {}) {
  const child = spawn(command, args, {
    cwd: options.cwd,
    env: options.env,
    stdio: options.captureStdout ? ['ignore', 'pipe', 'ignore'] : 'ignore',
    detached: process.platform !== 'win32',
    windowsHide: true,
    shell: options.shell ?? false
  });
  runnerState.activeChildren.add(child);
  child.once('close', () => runnerState.activeChildren.delete(child));
  child.once('error', () => runnerState.activeChildren.delete(child));
  return child;
}

async function taskkill(pid, force) {
  return new Promise((resolve) => {
    const args = ['/PID', String(pid), '/T'];
    if (force) args.push('/F');
    const killer = spawn('taskkill.exe', args, { stdio: 'ignore', windowsHide: true });
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    killer.once('error', done);
    killer.once('close', done);
    setTimeout(done, 3_000).unref();
  });
}

async function terminateProcessTree(child) {
  if (!isChildRunning(child)) return;

  if (process.platform === 'win32') {
    await taskkill(child.pid, false);
  } else {
    try {
      process.kill(-child.pid, 'SIGTERM');
    } catch {
      // The process can exit between the status check and the signal.
    }
  }

  if (await waitForChildClose(child, 2_000)) return;
  if (process.platform === 'win32') {
    await taskkill(child.pid, true);
  } else {
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      // The process can exit while the termination signal is being sent.
    }
  }
  await waitForChildClose(child, 3_000);
}

// Signals stop detached process groups on Unix and full child trees on Windows.
function handleSignal(signal) {
  if (runnerState.cleanupInProgress) return;
  runnerState.requestedSignal = signal;
  if (runnerState.serveShutdown) runnerState.serveShutdown();
  for (const child of runnerState.activeChildren) void terminateProcessTree(child);
}

function requestServeStop() {
  if (runnerState.cleanupInProgress) return;
  runnerState.requestedSignal = 'STOP';
  if (runnerState.serveShutdown) runnerState.serveShutdown();
  for (const child of runnerState.activeChildren) void terminateProcessTree(child);
}

function signalExitCode() {
  if (runnerState.requestedSignal === 'STOP') return 0;
  return runnerState.requestedSignal === 'SIGINT' ? 130 : 143;
}

function throwIfInterrupted() {
  if (runnerState.requestedSignal) fail('interrupted', signalExitCode());
}

// Child commands can time out; their process trees are stopped before the runner reports failure.
function runCommand(command, args, options = {}) {
  if (!options.ignoreInterrupt) throwIfInterrupted();
  return new Promise((resolve) => {
    const child = launchQuiet(command, args, options);
    let stdout = '';
    let timedOut = false;
    let settled = false;
    let timer;

    if (options.captureStdout) {
      child.stdout?.on('data', (chunk) => {
        const value = chunk.toString('utf8');
        const stdoutLimit = options.maxStdoutBytes ?? 16_384;
        if (stdout.length < stdoutLimit) stdout += value.slice(0, stdoutLimit - stdout.length);
        if (options.onStdout) options.onStdout(value);
      });
    }

    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve({ ...result, stdout });
    };

    if (options.timeoutMs) {
      timer = setTimeout(() => {
        timedOut = true;
        void terminateProcessTree(child).finally(() => finish({ code: 124, timedOut: true }));
      }, options.timeoutMs);
      timer.unref();
    }

    child.once('error', () => finish({ code: 127, timedOut }));
    child.once('close', (code, signal) => {
      finish({ code: timedOut ? 124 : code ?? (signal ? 1 : 127), timedOut });
    });
  });
}

async function getFreeLoopbackPort() {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    fail('loopback_port_allocation_failed');
  }
  const port = address.port;
  await new Promise((resolve) => server.close(resolve));
  return port;
}

async function waitForShutdown() {
  if (runnerState.requestedSignal) return;
  await new Promise((resolve) => {
    runnerState.serveShutdown = resolve;
  });
  runnerState.serveShutdown = undefined;
}

export {
  runnerState, isChildRunning, terminateProcessTree, handleSignal, requestServeStop,
  signalExitCode, throwIfInterrupted, runCommand, getFreeLoopbackPort, waitForShutdown
};
