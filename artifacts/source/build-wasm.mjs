// Rebuild the bundled WebAssembly artifact from checksum.wat with WABT.
// Usage: install "wabt" (npm i wabt@1.0.39) then: node build-wasm.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const WABT = require(process.env.WABT_PATH || 'wabt');
const here = path.dirname(fileURLToPath(import.meta.url));
const wabt = await WABT();
const src = fs.readFileSync(path.join(here, 'checksum.wat'), 'utf8');
const mod = wabt.parseWat('checksum.wat', src, { mutable_globals: true });
const { buffer } = mod.toBinary({ log: false, write_debug_names: true });
fs.writeFileSync(path.join(here, '..', 'checksum.wasm'), Buffer.from(buffer));
console.log('wrote artifacts/checksum.wasm', buffer.length, 'bytes');
