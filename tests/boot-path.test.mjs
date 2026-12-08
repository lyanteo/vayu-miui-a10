import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { parseFstab, reviewFstab, parseDynamicPartitions, validateDynamicPartitions,
  parseAvbInfo, verifyAvbHash } from '../scripts/boot-path-audit.mjs';

test('dynamic partition operations are parsed and compared with stock super and the proposed metadata reserve', () => {
  const text = `# stock-like list
remove_all_groups
add_group qti_dynamic_partitions 9126805504
add system qti_dynamic_partitions
add vendor qti_dynamic_partitions
add product qti_dynamic_partitions
add odm qti_dynamic_partitions
add system_ext qti_dynamic_partitions
resize system 2658725888
resize vendor 1610612736
resize product 1457647616
resize odm 1179648
resize system_ext 320176128`;
  const parsed = parseDynamicPartitions(text);
  const result = validateDynamicPartitions(parsed, { group: 'qti_dynamic_partitions', superBytes: 9126805504,
    proposedGroupLimitBytes: 9122611200, metadataReserveBytes: 4194304,
    logicalPartitions: ['system', 'vendor', 'product', 'odm', 'system_ext'] });
  assert.equal(result.status, 'stock-layout-matches');
  assert.equal(result.operationCount, 12);
  assert.equal(result.resizedLogicalBytes, 6048342016);
  assert.equal(result.resizedLogicalBytesFitProposedPortGroup, true);
  assert.deepEqual(result.logicalPartitions.map(item => item.name).sort(), ['odm', 'product', 'system', 'system_ext', 'vendor']);
  assert.throws(() => parseDynamicPartitions('add_group qti_dynamic_partitions 123'), /Invalid group size/);
  assert.throws(() => parseDynamicPartitions('remove_all_groups\nadd_group a 4096\nresize missing 4096'), /unknown partition/);
  const mismatch = validateDynamicPartitions(parsed, { group: 'wrong', superBytes: 9126805504,
    logicalPartitions: ['system'] });
  assert.equal(mismatch.status, 'stock-layout-mismatch');
  assert.ok(mismatch.issues.includes('expected-group-missing'));
});

test('stock fstab review separates first-stage AVB logical mounts from removable storage and mutation risks', () => {
  const text = `# synthetic stock-like fstab
system /system ext4 ro,discard wait,avb=vbmeta_system,logical,first_stage_mount
vendor /vendor ext4 ro wait,avb,logical,first_stage_mount
/dev/block/by-name/metadata /metadata ext4 nosuid wait,check,formattable,first_stage_mount
/dev/block/by-name/userdata /data f2fs inlinecrypt wait,check,formattable,fileencryption=aes-256-xts:v2,metadata_encryption=aes-256-xts,quota,checkpoint=fs
/devices/soc/mmc_host* /storage/sdcard1 vfat nosuid wait,voldmanaged=sdcard1:auto
/dev/block/by-name/persist /mnt/vendor/persist ext4 nosuid wait # comment
/dev/block/by-name/misc /misc emmc defaults defaults`;
  const result = reviewFstab(parseFstab(text));
  assert.equal(result.entries, 7);
  assert.deepEqual(result.firstStageMounts, ['/system', '/vendor', '/metadata']);
  assert.equal(result.logicalMounts.length, 2);
  assert.deepEqual(result.avbBindings.map(item => item.vbmeta), ['vbmeta_system', 'vbmeta']);
  assert.equal(result.sdCardFirstStageEntryFound, false);
  assert.equal(result.removableVolumes.length, 1);
  assert.deepEqual(result.internalMutationRisks.map(item => item.mountPoint), ['/metadata', '/data', '/mnt/vendor/persist']);
  assert.ok(result.internalMutationRisks[0].risks.includes('format-fallback'));
  assert.ok(result.internalMutationRisks[1].risks.includes('quota-metadata-maintenance'));
  assert.equal(result.encryption[0].mountPoint, '/data');
  assert.equal(result.safeBootPathValidated, false);
  assert.throws(() => parseFstab('system /system ext4 ro'), /Malformed/);
});

test('fstab without detected risks still does not validate boot safety', () => {
  const result = reviewFstab(parseFstab('system /system ext4 ro wait,logical,first_stage_mount'));
  assert.equal(result.internalMutationRisks.length, 0);
  assert.equal(result.safeBootPathValidated, false);
});

const info = `Minimum libavb version:   1.0
Algorithm:                SHA256_RSA4096
Rollback Index:           0
Flags:                    0
Descriptors:
    Chain Partition descriptor:
      Partition Name:          vbmeta_system
      Rollback Index Location: 1
      Public key (sha1):       ${'a'.repeat(40)}
    Hash descriptor:
      Image Size:            4 bytes
      Hash Algorithm:        sha256
      Partition Name:        boot
      Salt:                  aa
      Digest:                ${'b'.repeat(64)}
    Prop: test -> 'value'`;

test('AVB metadata parsing retains descriptor boundaries and never claims signature verification', () => {
  const parsed = parseAvbInfo(info);
  assert.equal(parsed.descriptors.length, 2);
  assert.equal(parsed.descriptors[0].fields['Partition Name'], 'vbmeta_system');
  assert.equal(parsed.descriptors[1].fields['Partition Name'], 'boot');
  assert.equal(parsed.verificationDisabledFlag, false);
  assert.equal(parsed.signatureVerified, false);
  assert.equal(parseAvbInfo(info.replace('Flags:                    0', 'Flags:                    3')).verificationDisabledFlag, true);
  assert.throws(() => parseAvbInfo(info.replace('Algorithm:', 'Missing:')), /Incomplete/);
});

test('selected stock AVB hashes bind salted payload bytes but not the trusted boot chain', () => {
  const bytes = Buffer.from('boot-image');
  const descriptor = parseAvbInfo(info).descriptors[1];
  descriptor.fields.Digest = createHash('sha256').update(Buffer.from('aa', 'hex')).update(bytes.subarray(0, 4)).digest('hex');
  const result = verifyAvbHash(descriptor, bytes);
  assert.equal(result.digestMatched, true);
  assert.equal(result.trustedBootChainValidated, false);
  assert.equal(result.signatureVerified, false);
  assert.throws(() => verifyAvbHash(descriptor, Buffer.from('fail')), /hash mismatch/);
  descriptor.fields['Image Size'] = '1000 bytes';
  assert.throws(() => verifyAvbHash(descriptor, bytes), /out-of-range/);
  descriptor.fields['Image Size'] = '4 bytes';
  descriptor.fields.Salt = 'not-hex';
  assert.throws(() => verifyAvbHash(descriptor, bytes), /out-of-range/);
});
