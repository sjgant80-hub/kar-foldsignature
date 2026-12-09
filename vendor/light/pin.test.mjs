// pin.test.mjs — this folder is LIGHT as vendored (carried by house-standard/scripts/light-carry.mjs): the vendored codec is byte for byte what vendor/light/SOURCE.json pins,
// the store shim writes LIGHT and reads LIGHT or old plain JSON, and a damaged store is refused in words, never a throw.
// The shim is mutation-gated in sjgant80-hub/house-standard; the codec in sjgant80-hub/konomi-tongue (Konomi architecture, Thomas Frumkin).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeStore, readStore, loadStore, writeLines, appendLines, readLines, pack, unpack } from './light-store.mjs';

const here = (p) => new URL('./' + p, import.meta.url);
const sha = (p) => createHash('sha256').update(readFileSync(here(p))).digest('hex');

test('the vendored LIGHT is what SOURCE.json pins, and so is the shim', () => {
  const src = JSON.parse(readFileSync(here('SOURCE.json'), 'utf8'));
  for (const [f, h] of Object.entries(src.files)) assert.equal(sha(f), h, f + ' drifted from its pin');
  assert.equal(sha('light-store.mjs'), src.shim['light-store.mjs'], 'the shim drifted from house-standard\'s');
  assert.match(readFileSync(here('NOTICE'), 'utf8'), /Thomas Frumkin/);
});

test('a store is written as LIGHT and read back identical; old plain JSON still reads', () => {
  const d = mkdtempSync(join(tmpdir(), 'born-light-')), f = join(d, 'store.json');
  const value = { v: 'store/1', rows: Array.from({ length: 50 }, (_, i) => ({ id: i, ok: i % 2 === 0, note: 'passed its gate' })) };
  assert.equal(writeStore(f, value).ok, true);
  assert.deepEqual([...readFileSync(f).subarray(0, 4)], [0x4c, 0x56, 0x54, 0x31], 'a LIGHT vault on disk');
  assert.ok(readFileSync(f).length * 2 < JSON.stringify(value).length, 'and smaller than the JSON');
  assert.deepEqual(readStore(f, null), { ok: true, value, format: 'light' });
  writeFileSync(f, JSON.stringify(value, null, 1));
  assert.deepEqual(readStore(f, null), { ok: true, value, format: 'plain' });
  assert.deepEqual(loadStore(join(d, 'missing.json'), 'fallback'), 'fallback');
  const log = join(d, 'log.jsonl');
  appendLines(log, [{ n: 1 }]); appendLines(log, [{ n: 2 }]);
  assert.deepEqual(readLines(log).value, [{ n: 1 }, { n: 2 }]);
  writeLines(log, [{ n: 3 }]);
  assert.deepEqual(readLines(log).value, [{ n: 3 }]);
  rmSync(d, { recursive: true });
});

test('a damaged store is refused in words and never throws; a channel packs and unpacks', () => {
  const d = mkdtempSync(join(tmpdir(), 'born-light-')), f = join(d, 'store.json');
  writeStore(f, { keep: 'me' });
  const good = readFileSync(f);
  writeFileSync(f, good.subarray(0, good.length >> 1));
  const r = readStore(f, 'fallback');
  assert.deepEqual([r.ok, r.value], [false, 'fallback']);
  assert.equal(unpack(Uint8Array.of(1, 2, 3)).ok, false);
  assert.deepEqual(unpack(pack({ a: [1, 2] }).bytes).value, { a: [1, 2] });
  rmSync(d, { recursive: true });
});
