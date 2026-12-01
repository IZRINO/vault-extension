import {
  initSync, WasmVaultEngine, wasm_create_prf_wrap, wasm_evaluate_password_strength,
  wasm_generate_passphrase, wasm_generate_password, wasm_hibp_match_range, wasm_hibp_prefix,
  wasm_unlock_with_prf_wrap,
} from '../../../crates/vault-core/pkg/vault_core.js';
import coreUrl from '../../../crates/vault-core/pkg/vault_core_bg.wasm?url&no-inline';

const core = { WasmVaultEngine, wasm_create_prf_wrap, wasm_evaluate_password_strength,
  wasm_generate_passphrase, wasm_generate_password, wasm_hibp_match_range, wasm_hibp_prefix, wasm_unlock_with_prf_wrap };
let initialized: Promise<typeof core> | undefined;

export function loadVaultCore(): Promise<typeof core> {
  if (!initialized) {
    if (import.meta.env.WXT_WAKE_PROFILE === '1') performance.mark('vault:wake:wasm-fetch-start');
    const response = fetch(coreUrl);
    if (import.meta.env.WXT_WAKE_PROFILE === '1') {
      void response.then(() => { performance.mark('vault:wake:wasm-headers'); }, () => undefined);
    }
    initialized = WebAssembly.compileStreaming(response).then(module => {
      if (import.meta.env.WXT_WAKE_PROFILE === '1') performance.mark('vault:wake:wasm-compiled');
      initSync({ module });
      performance.mark('vault:wasm-loaded');
      if (import.meta.env.WXT_WAKE_PROFILE === '1') {
        const url = new URL(coreUrl, globalThis.location.href).href;
        const resource = performance.getEntriesByName(url, 'resource').at(-1) as PerformanceResourceTiming | undefined;
        if (resource && resource.responseEnd > 0) {
          performance.mark('vault:wake:wasm-response-end', { startTime: resource.responseEnd });
        }
      }
      return core;
    }).catch(error => {
      initialized = undefined;
      throw error;
    });
  }
  return initialized;
}

export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function nowMs(): number {
  return Date.now();
}
