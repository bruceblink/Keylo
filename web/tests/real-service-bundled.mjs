import path from 'node:path';

// The runner owns command execution and cleanup. This module owns only the
// additional Docker network and the bundled Keylo container lifecycle.
export function createBundledService({
  dockerCommand, createContainer, startContainer, waitFor, fail, writeStatus, ownerLabel, readinessTimeout
}) {
  async function prepareNetwork(state) {
    const image = await dockerCommand(['image', 'inspect', '--format', '{{.Id}}', state.options.bundledImage], {
      captureStdout: true
    });
    const imageId = image.stdout.trim();
    if (image.code !== 0 || !/^sha256:[a-f0-9]{64}$/.test(imageId)) fail('bundled_image_not_available_locally');
    state.bundledImageId = imageId;
    state.network = { name: `keylo-real-net-${state.runId}` };
    const created = await dockerCommand([
      'network', 'create', '--label', `${ownerLabel}=${state.runId}`, state.network.name
    ]);
    if (created.code !== 0) fail('bundled_network_create_failed');
    state.network.created = true;
    writeStatus(`Bundled image selected: ${imageId}; isolated Docker network ready.`);
  }

  function networkArgs(state, alias) {
    return state.network ? ['--network', state.network.name, '--network-alias', alias] : [];
  }

  async function start(state) {
    const container = {
      name: `keylo-real-app-${state.runId}`,
      owner: state.runId,
      stage: 'bundled_keylo_start_failed',
      created: false
    };
    state.containers.push(container);
    state.keyloContainer = container;
    await createContainer(container, [
      '--network', state.network.name,
      '--publish', `127.0.0.1:${state.keyloPort}:2345`,
      '--env', 'ENVIRONMENT=development',
      '--env', 'SERVER_ADDR=0.0.0.0',
      '--env', 'SERVER_PORT=2345',
      '--env', 'RUST_LOG=off',
      '--volume', `${path.join(state.tempRoot, '.env')}:/app/.env:ro`,
      '--volume', `${path.join(state.tempRoot, '.secrets')}:/app/.secrets:ro`,
      '--volume', `${path.join(state.tempRoot, 'keys')}:/app/keys`,
      state.bundledImageId
    ]);
    await startContainer(container);
    await verifyImage(state);
    await waitFor(async () => {
      const response = await fetch(`${state.keyloURL}/healthz`, { signal: AbortSignal.timeout(2_000) });
      if (response.status !== 200) return false;
      const body = await response.json();
      return body.status === 'ok' && body.service === 'keylo';
    }, 'bundled_keylo_readiness_timed_out', readinessTimeout, 400);
    writeStatus(`Bundled Keylo health endpoint ready: ${state.keyloURL}/healthz.`);
  }

  async function verifyImage(state) {
    const inspected = await dockerCommand([
      'inspect', '--format', '{{.Image}} {{.State.Running}}', state.keyloContainer.name
    ], { captureStdout: true });
    if (inspected.code !== 0 || inspected.stdout.trim() !== `${state.bundledImageId} true`) {
      fail('bundled_service_image_verification_failed');
    }
  }

  async function cleanupNetwork(network, runId) {
    const inspected = await dockerCommand([
      'network', 'inspect', '--format', `{{ index .Labels "${ownerLabel}" }}`, network.name
    ], { captureStdout: true, ignoreInterrupt: true });
    if (inspected.code !== 0) return !network.created;
    if (inspected.stdout.trim() !== runId) return false;
    const removed = await dockerCommand(['network', 'rm', network.name], { ignoreInterrupt: true });
    return removed.code === 0;
  }

  return { prepareNetwork, networkArgs, start, verifyImage, cleanupNetwork };
}
