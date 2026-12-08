import assert from 'node:assert/strict';
import test from 'node:test';
import { unencryptedFstab, permissiveCmdline, patchRamdiskFstabs } from '../scripts/experimental-profile.mjs';
import { cpioEntries } from '../scripts/layout-audit.mjs';

const fstab = '# original comment\r\n'
  + 'system /system ext4 ro wait,avb=vbmeta_system,logical,first_stage_mount\r\n'
  + '/dev/block/by-name/userdata  /data f2fs nosuid,inlinecrypt wait,check,formattable,fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0,metadata_encryption=aes-256-xts:wrappedkey_v0,keydirectory=/metadata/vold/metadata_encryption,quota,checkpoint=fs # data\r\n'
  + '/devices/soc/mmc* /storage/sdcard1 vfat nosuid wait,voldmanaged=sdcard1:auto,encryptable=footer\r\n';

test('unencrypted profile removes FBE/FDE/metadata and inlinecrypt options while preserving AVB, mount risks and formatting', () => {
  const result = unencryptedFstab(fstab);
  assert.equal(result.changes.length, 2);
  assert.match(result.text, /userdata  \/data f2fs nosuid wait,check,formattable,quota,checkpoint=fs # data\r\n/);
  assert.match(result.text, /avb=vbmeta_system,logical,first_stage_mount\r\n/);
  assert.doesNotMatch(result.text, /fileencryption=|metadata_encryption=|keydirectory=|encryptable=|inlinecrypt/);
  assert.equal(unencryptedFstab(result.text).text, result.text);
  assert.equal(result.existingEncryptedUserdataSupported, false);
  assert.equal(result.review.safeBootPathValidated, false);
  assert.ok(result.review.internalMutationRisks[0].risks.includes('format-fallback'));
});

test('unencrypted profile handles legacy forcing flags without inserting optional encryption', () => {
  const result = unencryptedFstab('/dev/block/data /data ext4 inlinecrypt forceencrypt=footer,forcefdeorfbe=footer,encryptable=footer');
  assert.equal(result.text, '/dev/block/data /data ext4 defaults defaults');
  assert.throws(() => unencryptedFstab('bad /data f2fs wait'), /Malformed/);
});

test('permissive cmdline replaces conflicting requests without changing AVB or hardware arguments', () => {
  const result = permissiveCmdline('androidboot.hardware=qcom androidboot.selinux=enforcing androidboot.verifiedbootstate=green');
  assert.equal(result, 'androidboot.hardware=qcom androidboot.verifiedbootstate=green androidboot.selinux=permissive');
  assert.equal(permissiveCmdline(result), result);
  assert.throws(() => permissiveCmdline('selinux=0'), /different/);
  assert.throws(() => permissiveCmdline('a\nb'), /Invalid/);
});

function entry(name, content, crc = false) {
  const bytes = Buffer.from(content);
  const sum = bytes.reduce((total, byte) => (total + byte) >>> 0, 0);
  const fields = [12, name === 'init' ? 0o100750 : 0o100640, 1000, 1001, 1, 12345678,
    bytes.length, 7, 8, 9, 10, Buffer.byteLength(name) + 1, crc ? sum : 0];
  const prefix = Buffer.from((crc ? '070702' : '070701') + fields.map(value => value.toString(16).padStart(8, '0')).join('') + name + '\0');
  return Buffer.concat([prefix, Buffer.alloc((4 - prefix.length % 4) % 4), bytes, Buffer.alloc((4 - bytes.length % 4) % 4)]);
}

for (const crc of [false, true]) test(`candidate CPIO preserves init, ownership, timestamps and modes with ${crc ? 'CRC' : 'newc'} records`, () => {
  const init = entry('init', 'unmodified init binary', crc);
  const bytes = Buffer.concat([init, entry('fstab.qcom', fstab, crc), entry('TRAILER!!!', '', crc), Buffer.alloc(20)]);
  const result = patchRamdiskFstabs(bytes);
  assert.equal(result.metadataPreserved, true);
  assert.equal(result.bytes.subarray(0, init.length).equals(init), true);
  assert.equal(cpioEntries(result.bytes)[1].bytes.toString(), unencryptedFstab(fstab).text);
  assert.equal(result.entries[1].uid, 1000);
  assert.equal(result.entries[1].gid, 1001);
  assert.equal(result.entries[1].mtime, 12345678);
  assert.equal(result.entries[1].mode, 0o100640);
  assert.doesNotThrow(() => patchRamdiskFstabs(result.bytes));
});

test('candidate CPIO rejects duplicated fstabs, unsafe names, invalid CRC and incomplete archives', () => {
  const record = entry('fstab.qcom', fstab);
  assert.throws(() => patchRamdiskFstabs(Buffer.concat([record, record, entry('TRAILER!!!', '')])), /duplicate/);
  assert.throws(() => patchRamdiskFstabs(entry('../fstab.qcom', fstab)), /Unsafe/);
  const crc = entry('fstab.qcom', fstab, true);
  crc[crc.length - 5] ^= 1;
  assert.throws(() => patchRamdiskFstabs(crc), /CRC/);
  assert.throws(() => patchRamdiskFstabs(record.subarray(0, 120)), /Truncated/);
  assert.throws(() => patchRamdiskFstabs(record), /trailer missing/);
});
