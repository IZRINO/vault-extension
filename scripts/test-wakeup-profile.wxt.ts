import { basename, dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import base from '../apps/extension/wxt.config';

const diagnostic = process.env.VAULT_WAKE_PROFILE_DIR;
if (!diagnostic || !isAbsolute(diagnostic)) {
  throw new Error('VAULT_WAKE_PROFILE_DIR must be an absolute path');
}

const standard = fileURLToPath(new URL('../crates/vault-core/pkg', import.meta.url));
const core = resolve(diagnostic, 'core');

export default {
  ...base,
  outDir: resolve(diagnostic, 'dist'),
  async vite(env) {
    const config = await base.vite?.(env) ?? {};
    return {
      ...config,
      plugins: [...(config.plugins ?? []), {
        name: 'vault-test-wake-core',
        enforce: 'pre',
        async resolveId(source, importer) {
          if (!importer || !source.startsWith('.')) return;
          const [path = '', ...query] = source.split('?');
          const file = basename(path);
          if (file !== 'vault_core.js' && file !== 'vault_core_bg.wasm') return;
          if (dirname(resolve(dirname(importer), path)) !== standard) return;
          const target = resolve(core, file) + (query.length ? '?' + query.join('?') : '');
          const redirected = await this.resolve(target, importer, { skipSelf: true });
          if (!redirected) throw new Error(`Cannot resolve diagnostic WASM input ${target}`);
          return redirected;
        },
      }],
    };
  },
} satisfies typeof base;
