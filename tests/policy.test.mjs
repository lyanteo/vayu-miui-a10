import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { policyInputs } from '../scripts/policy-audit.mjs';

test('vendor mapping requirements cannot silently fall back to an older platform policy', () => {
  const root = fs.mkdtempSync(path.join(tmpdir(), 'policy-input-test-'));
  try {
    const platform = path.join(root, 'platform');
    const vendor = path.join(root, 'vendor');
    const product = path.join(root, 'product');
    fs.mkdirSync(path.join(platform, 'mapping'), { recursive: true });
    fs.mkdirSync(vendor);
    for (const filename of ['plat_pub_versioned.cil', 'vendor_sepolicy.cil']) fs.writeFileSync(path.join(vendor, filename), '');
    fs.writeFileSync(path.join(platform, 'plat_sepolicy.cil'), '');
    fs.writeFileSync(path.join(platform, 'mapping/29.0.cil'), '');
    fs.writeFileSync(path.join(vendor, 'plat_sepolicy_vers.txt'), '30.0\n');
    const result = policyInputs(platform, vendor, product);
    assert.deepEqual(result.missing, [path.join(platform, 'mapping/30.0.cil')]);
    assert.deepEqual(result.availablePlatformMappings, ['29.0.cil']);
    fs.writeFileSync(path.join(vendor, 'plat_sepolicy_vers.txt'), '../29.0');
    assert.throws(() => policyInputs(platform, vendor, product), /Invalid/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
