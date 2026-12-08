import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import test from 'node:test';
import { splitBootV2, rebuildBootV2, embeddedKernelConfig } from '../scripts/build-boot-candidate.mjs';

function image(withRecovery = false) {
  const header = Buffer.alloc(4096);
  header.write('ANDROID!');
  const parts = [Buffer.from('kernel'), Buffer.from('ramdisk'), Buffer.from('second'),
    Buffer.from(withRecovery ? 'recovery-dtbo' : ''), Buffer.from('dtb')];
  header.writeUInt32LE(parts[0].length, 8);
  header.writeUInt32LE(0x8000, 12);
  header.writeUInt32LE(parts[1].length, 16);
  header.writeUInt32LE(0x1000000, 20);
  header.writeUInt32LE(parts[2].length, 24);
  header.writeUInt32LE(0xf00000, 28);
  header.writeUInt32LE(0x100, 32);
  header.writeUInt32LE(4096, 36);
  header.writeUInt32LE(2, 40);
  header.writeUInt32LE(0x123456, 44);
  header.write('vayu', 48);
  header.write('androidboot.hardware=qcom', 64);
  header.writeUInt32LE(parts[3].length, 1632);
  header.writeBigUInt64LE(withRecovery ? 16384n : 0n, 1636);
  header.writeUInt32LE(1660, 1644);
  header.writeUInt32LE(parts[4].length, 1648);
  header.writeBigUInt64LE(0x1f00000n, 1652);
  const sha = createHash('sha1');
  for (const bytes of parts) {
    const size = Buffer.alloc(4);
    size.writeUInt32LE(bytes.length);
    sha.update(bytes).update(size);
  }
  sha.digest().copy(header, 576);
  return Buffer.concat([header, ...parts.flatMap(bytes => bytes.length
    ? [bytes, Buffer.alloc(4096 - bytes.length)] : [])]);
}

for (const recovery of [false, true]) test(`boot v2 rebuild preserves kernel/DTB/hardware fields ${recovery ? 'with' : 'without'} recovery DTBO`, () => {
  const stock = image(recovery);
  const cmdline = 'androidboot.hardware=qcom androidboot.selinux=permissive';
  const result = rebuildBootV2(stock, Buffer.alloc(5000, 3), cmdline);
  assert.equal(result.rebuilt.header.cmdline, cmdline);
  assert.equal(result.rebuilt.parts.ramdisk.length, 5000);
  assert.equal(result.rebuilt.parts.kernel.toString(), 'kernel');
  assert.equal(result.rebuilt.parts.dtb.toString(), 'dtb');
  assert.equal(result.rebuilt.imageIdMatches, true);
  assert.equal(result.bytes.readBigUInt64LE(1636), recovery ? 20480n : 0n);
  assert.equal(result.avbReady, false);
  assert.equal(result.safeBootPathValidated, false);
  assert.equal(result.deviceBootTested, false);
  assert.deepEqual(stock, image(recovery));
});

test('boot v2 parser rejects unexpected offsets, data, truncation and invalid source IDs', () => {
  const badOffset = image(true);
  badOffset.writeBigUInt64LE(4096n, 1636);
  assert.throws(() => splitBootV2(badOffset), /DTBO offset/);
  assert.throws(() => splitBootV2(Buffer.concat([image(), Buffer.from('unknown')])), /Unexpected data/);
  assert.throws(() => splitBootV2(image().subarray(0, 17000)), /Truncated|Unexpected data/);
  const badId = image();
  badId[576] ^= 1;
  assert.throws(() => rebuildBootV2(badId, Buffer.from('new'), ''), /Verified stock boot ID/);
  assert.throws(() => rebuildBootV2(image(), Buffer.from('new'), 'a\nb'), /Invalid/);
});

test('rebuild drops source AVB metadata instead of retaining a stale footer', () => {
  const payload = image();
  const footer = Buffer.alloc(64);
  footer.write('AVBf');
  footer.writeUInt32BE(1, 4);
  footer.writeBigUInt64BE(BigInt(payload.length), 12);
  const source = Buffer.concat([payload, Buffer.from('untrusted old vbmeta'), footer]);
  const result = rebuildBootV2(source, Buffer.from('new ramdisk'), 'androidboot.selinux=permissive');
  assert.equal(result.original.header.avbFooter, true);
  assert.equal(result.rebuilt.header.avbFooter, false);
  assert.equal(result.bytes.includes(Buffer.from('untrusted old vbmeta')), false);
});

test('embedded kernel config reports SELinux development support without claiming boot validation', () => {
  const config = Buffer.from('CONFIG_SECURITY_SELINUX=y\nCONFIG_SECURITY_SELINUX_DEVELOP=y\n# CONFIG_SECURITY_SELINUX_BOOTPARAM is not set\n');
  const kernel = Buffer.concat([Buffer.from('Image prefixIKCFG_ST'), gzipSync(config), Buffer.from('IKCFG_ED')]);
  for (const bytes of [kernel, gzipSync(kernel)]) {
    const result = embeddedKernelConfig(bytes);
    assert.equal(result.found, true);
    assert.equal(result.options.CONFIG_SECURITY_SELINUX_DEVELOP, 'y');
    assert.equal(result.options.CONFIG_SECURITY_SELINUX_BOOTPARAM, 'n');
    assert.equal(result.permissiveBootValidated, false);
  }
  assert.equal(embeddedKernelConfig(Buffer.from('unknown kernel')).found, false);
});
