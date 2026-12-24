import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execute = promisify(execFile);
const root = fileURLToPath(new URL('../../../', import.meta.url));

/** Run the test-only database fixture against the runner-owned database. */
export async function pkiReaderFixture(action: string, values: Record<string, string>) {
  const port = process.env.KEYLO_REAL_FIXTURE_PG_PORT;
  const passwordFile = process.env.KEYLO_REAL_FIXTURE_PASSWORD_FILE;
  if (!port || !passwordFile) throw new Error('Isolated database fixture is unavailable.');
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH, HOME: process.env.HOME, RUSTUP_HOME: process.env.RUSTUP_HOME,
    CARGO_HOME: process.env.CARGO_HOME, CARGO_TARGET_DIR: process.env.CARGO_TARGET_DIR,
    KEYLO_REAL_FIXTURE_PG_PORT: port, KEYLO_REAL_FIXTURE_PASSWORD_FILE: passwordFile,
    KEYLO_REAL_FIXTURE_ACTION: action, ...values
  };
  try {
    await execute('cargo', [
      'test', '--locked', '--test', 'real_pki_browser_permissions_fixture', '--',
      '--ignored', '--exact', 'prepare_pki_browser_permission_fixture', '--test-threads=1'
    ], { cwd: root, env, timeout: 180_000, maxBuffer: 1024 * 1024 });
  } catch {
    throw new Error('Isolated database fixture failed.');
  }
}
