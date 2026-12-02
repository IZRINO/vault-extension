const fs = require('node:fs');
const assert = require('node:assert/strict');
const unusedCoreBindings = [
  'wasm_detect_card_brand',
  'wasm_infer_default_uri_rule',
  'wasm_blake3_digest_hex',
  'wasm_inspect_head_metadata',
  'wasm_import_vaultpack_into_vault',
  '__wbg_wasmimportvaultpackoutput_free',
  'wasmimportvaultpackoutput_head_bytes',
  'wasmimportvaultpackoutput_imported_count',
  'wasmimportvaultpackoutput_snap_bytes',
];

for (const name of ['vault-core', 'vault-importers', 'vault-ente-auth', 'vault-audit', 'vault-otp', 'vault-qr', 'vault-preferences', 'vault-sync', 'vault-passkeys']) {
  const file = 'crates/' + name + '/pkg/' + name.replaceAll('-', '_') + '_bg.wasm';
  const bytes = fs.readFileSync(file);
  assert(WebAssembly.validate(bytes), file + ' cannot load in the current JS runtime');
  if (name === 'vault-core') {
    const bindings = new Set(WebAssembly.Module.exports(new WebAssembly.Module(bytes)).map(entry => entry.name));
    const unused = unusedCoreBindings.filter(binding => bindings.has(binding));
    assert(unused.length === 0, 'vault-core still exports unused bindings: ' + unused.join(', '));
    assert(bytes.length <= 320 * 1024, 'vault-core exceeds the 320 KiB budget: ' + bytes.length);
  }
  console.log(name + ': valid WASM, ' + bytes.length + ' bytes');
}
