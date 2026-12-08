# Path to exact stock vayu liblp geometry

Status on **2026-12-08: exact stock geometry remains unavailable in the verified
reports**. There is a concrete, reachable same-version fastboot source for a
future GitHub-only audit. Its archive contents and liblp metadata have **not**
been inspected. This document proposes that audit for parent review; it adds no
workflow, dispatch, source selection or device operation.

The selected pair in [`roms.json`](../roms.json) stays raphael
`V12.0.6.0.QFKMIXM` / vayu `V12.0.6.0.RJUMIXM`. The proposed fastboot archive is
independent evidence about the vayu build, not a replacement base ROM. A native
allocation using assumed geometry, even if successful, cannot supply the
missing stock measurements. See [the existing liblp audit](logical-liblp-audit.md)
and [boot boundaries](boot-safety.md).

## What the selected recovery OTA actually establishes

Run [47996562939](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47996562939)
at commit `36b4ee7fc6da27c877587dcae014efec6fb8e2de` read the checksum-verified
selected vayu ZIP. Its `boot-path.json` was rehashed locally and matches
`32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91`.
The ZIP identity recorded there is:

```text
miui_VAYUGlobal_V12.0.6.0.RJUMIXM_eccd7da42b_11.0.zip
MD5    eccd7da42b35f027c314b508d4675e31
SHA256 f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339
```

The reviewed small text evidence is available in that run's layout report:

| Member/report | Bytes | SHA-256 |
| --- | ---: | --- |
| `base-vayu/dynamic-partitions.txt` | 998 | `ccf5320218c300bdfdcd8e57114a7b0df8ecad7e294bc0760f1ad8adb096b425` |
| `base-vayu/updater-script.txt` | 5283 | `39ada579c86b9e5c9edbbcbb68f620c7806563f02cecda333ec755a0fe3088a9` |
| `base-vayu/layout.json` | 4284 | `58a3ef94fd2acb0be0aee20db10ada92c13bcdf7d3cd8788cbb6947d1ddd9c2d` |

The operation list removes existing groups, creates `qti_dynamic_partitions`
with maximum `9126805504`, adds five partitions and requests these sizes:

| Partition | Requested bytes |
| --- | ---: |
| system | 2658725888 |
| vendor | 1610612736 |
| product | 1457647616 |
| odm | 1179648 |
| system_ext | 320176128 |

Total: `6048342016` bytes. The group maximum and these requests contain no slot
count, metadata maximum, backing-device alignment/offset or extent allocation.
`stockSuperBytes` in the report is checked against the reviewed plan; it is not
a decoded liblp geometry field. Likewise, the proposed `4194304`-byte reserve
and `9122611200` port group limit are project choices, not stock metadata.

The updater text calls `update_dynamic_partitions` and then applies transfer
lists to logical partition names. `layout.json` catalogs five transfer lists
and firmware members, but **does not retain the complete ZIP member directory**.
No super metadata image appears in those reviewed lists. This supports "no
serialized super metadata verified", not "the complete OTA was proven to lack
every possible metadata member".

For source context, unchanged AOSP recovery `android-11.0.0_r1` resolves to
commit `1ed404b31fa668bdb6569fc7ba4e8009a0938ee6`, tree
`b17101211153d9af76b6c8e49c05cb573936c142`. Its
[`updater_runtime_dynamic_partitions.cpp`](https://android.googlesource.com/platform/bootable/recovery/+/1ed404b31fa668bdb6569fc7ba4e8009a0938ee6/updater/updater_runtime_dynamic_partitions.cpp#301)
has SHA-256 `1e8ce68357b37dc4f184730ef52fbdcc1e8b9c0a1e7883de7a5442d470171536`.
`UpdateDynamicPartitions` imports existing super metadata before applying the
operations; `remove_all_groups` removes partitions/groups, not the geometry or
block-device records. This explains why the operation list is insufficient.
It is AOSP source evidence, not proof that Xiaomi's selected updater binary is
identical, and is not a proposal to execute that updater.

## Same-version fastboot source found

The [selected version's XM Firmware Updater catalog](https://xmfirmwareupdater.com/miui/vayu/stable/V12.0.6.0.RJUMIXM/)
lists the following separate fastboot release. Its public
[download metadata endpoint](https://xmfirmwareupdater.com/go/r30778-qlNLmSLlUD/)
returned HTTP 302 on 2026-12-08; decoding only the public metadata supplied the
exact filename, size, checksum and CDN URLs below. The transient redirect
fragment is not needed as a download pin.

| Field | Observed catalog value |
| --- | --- |
| Device / region / Android | `vayu_global` / Global / 11.0 |
| Version | `V12.0.6.0.RJUMIXM` |
| Release date | `2021-04-16` |
| Filename | `vayu_global_images_V12.0.6.0.RJUMIXM_20210416.0000.00_11.0_global_b91dae13bb.tgz` |
| Exact compressed bytes | `4886405744` |
| Published MD5 | `b91dae13bb4cebbfd04b25a38a80556f` |
| Whole-archive SHA-256 | Unknown; no archive body fetched |

Primary catalog-provided Xiaomi endpoint:

```text
https://cdnorg.d.miui.com/V12.0.6.0.RJUMIXM/vayu_global_images_V12.0.6.0.RJUMIXM_20210416.0000.00_11.0_global_b91dae13bb.tgz
```

A **HEAD-only** request at `2026-12-08 13:33:51 UTC` returned HTTP 200,
`Content-Type: application/x-gzip`, `Content-Length: 4886405744`,
`Accept-Ranges: bytes`, and `Last-Modified: Thu, 29 Apr 2021 08:21:47 GMT`.
The multipart ETag is not the published archive MD5 and is not a SHA-256.
HEAD confirms a reachable object with matching declared length, not its digest,
members or OEM signature. The catalog also names `bn.d.miui.com` and an Alibaba
OSS endpoint for the same path; they were not probed or accepted as fallbacks.

[XiaomiROM's same-version page](https://xiaomirom.com/en/download/poco-x3-pro-vayu-stable-V12.0.6.0.RJUMIXM/)
independently lists that exact fastboot filename/date and the selected recovery
filename/date (`2021-04-23`). It lists fastboot MD5 as `N/A`, so it is not a
second checksum authority. Both sites are third-party catalogs. The matching
version string and filename alone do not establish byte identity with the OTA.

No archive GET, archive index, image extraction or stock geometry read occurred
in this investigation. In particular, `images/super.img`, `super_empty.img`,
split super members and GPT/rawprogram files are **candidate member names, not
observed contents of this archive**. A gzip-compressed tar has no ZIP-like end
directory: HTTP range support does not provide an authenticated random-access
tar index. A future full runner download is the straightforward bounded path.

## Where the exact fields must come from

The existing liblp source pin is system/core commit
`6072de17cd812daf238092695f26a552d3122f8c`, tree
`a8c5c6b5144cb27cd55cb602c231840dd3d1905e`. Small unchanged source files were
fetched and checked against [`pins.json`](../compat/logical-liblp-audit/pins.json).
These are format definitions, not stock values:

| Required evidence | Serialized source |
| --- | --- |
| Metadata maximum, slot count, logical block size | `LpMetadataGeometry.metadata_max_size`, `metadata_slot_count`, `logical_block_size` |
| Number/names of backing partitions, their sizes and first usable sectors | Every entry of `LpMetadata.block_devices` |
| Alignment and alignment offset | Each `LpMetadataBlockDevice.alignment` / `alignment_offset` |
| Logical-to-physical topology | Partition extent indices, every extent's `target_type`, `target_source`, `target_data`, `num_sectors`, and the indexed block-device record |
| Slot/virtual-A/B interpretation | Raw header, partition/group/device flags, plus slot-specific tables; no inference from the phone's historical empty slot suffix |
| Whole-storage placement | Matching archive GPT/rawprogram evidence, if present; liblp does not contain UFS LUN numbers or absolute GPT start LBAs |

The critical source anchors are:

| Source | SHA-256 |
| --- | --- |
| [`metadata_format.h`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/liblp/include/liblp/metadata_format.h) | `5214bd291f5a7ea14b7ff110195e884d377fbbae87ba44d9e1513a1e7481c470` |
| [`utility.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/liblp/utility.cpp) | `776f5c2436596b21d49a187f5683cc88f08bd0cba14cdf5d39fd32e790c49ee3` |
| [`reader.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/liblp/reader.cpp) | `1fcf3a40e963b23229bdfb3a80aa7a1ea0f62e13d11451ef7f5cc393204dd935` |
| [`images.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/liblp/images.cpp) | `a660617ddd8f2c689158339ad2a3380be94762194d1ae740d45ae45ad9e6fecf` |
| [`builder.cpp`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/liblp/builder.cpp) | `76fa481eadb5f0348f0cf6dabc032c5caad5ef2c42b201cdcae05dc8b2353b90` |

On a raw full super image, pinned offset helpers place primary and backup
geometry at `4096` and `8192`. For **decoded** maximum `M`, slot count `S`, and
slot `i`, primary metadata starts at `12288 + M*i`; backup starts at
`12288 + M*S + M*i`. The metadata region ends at `12288 + 2*M*S`.
These are source-defined formulas. Neither `M` nor `S` can be recovered by
subtracting partition sizes or the proposed 4 MiB reserve from super size.
Backups are in the front metadata area, not presumed to be at image end.

Stored alignment is build/archive evidence. The format explicitly permits
runtime alignment/offset discovery, and `MetadataBuilder::New(metadata, opener)`
can update device information through `opener->GetInfo`. A runner must retain
the parsed records before importing them and use `New(metadata, nullptr)` for
any diagnostic import/export. Substituting runner disk geometry, default 1 MiB
alignment, zero offset or a guessed single backing device would lose the proof.

## Proposed runner audit, in dependency order

### 1. Exhaust the selected OTA evidence first

Restore the existing selected vayu ZIP cache read-only and verify the MD5 and
SHA-256 above before and after inspection. Record a complete ZIP member
directory with sizes, CRCs and its own SHA-256 on GitHub. Reject duplicate or
unsafe names. Search it for full/empty/split super images and target-files-style
metadata without opening unrelated image payloads. Read bounded text members
such as `META-INF/com/android/metadata`, any `dynamic_partitions_info.txt` or
`misc_info.txt`, plus the already verified op list/updater text.

Actual serialized super metadata, if present, takes priority and follows the
format-aware checks below. Build configuration text can corroborate declarations
but does not become decoded stock metadata. Transfer lists, care maps, AVB
descriptors, payload group metadata and updater defaults do not supply the
missing complete geometry. If the full member inventory contains none, report
that precise negative result and use the separate fastboot evidence path.

### 2. Pin and authenticate the independent archive

The parent first reviews implementation and the source tuple above. A future
job must enforce the exact repository `lyanteo/vayu-miui-a10`, GitHub-hosted
Linux and a canonical exclusive `RUNNER_TEMP` directory before download/build.
Keep permissions at read-only repository access. Keep `roms.json` and existing
ROM caches unchanged; give this evidence input its own immutable identity.

Download the exact 4,886,405,744-byte archive only on GitHub. Require the
published MD5, check gzip integrity, compute the complete SHA-256, and record
final public origin/path, byte count and retrieval time. Reject changed length,
checksum mismatch, unexpected redirect hosts and partial downloads. Archive
SHA-256 is initially a new observation for parent review, not a preexisting
independent authenticity anchor. A later audit can require that reviewed hash.
Do not describe MD5, TLS transport or an embedded AVB key as OEM signature proof.

### 3. Inventory and safely extract ordinary files

Read the full tar directory on the runner before choosing members. Record raw
names, resolved PAX names, types, sizes and hashes of extracted evidence.
Reject traversal, absolute/duplicate normalized names, links and special-file
entries. Extract only an explicit reviewed member allowlist to new ordinary
files beneath the exclusive directory, using no-follow/exclusive creation and
regular-file checks. Treat any bundled shell/batch scripts only as bounded text
for membership/order references; never run them.

Use declared resource ceilings, for example 16 GiB per image, 32 GiB aggregate
extraction and 16 MiB metadata evidence. Exceeding a ceiling is a resource
blocker, not evidence of invalid stock geometry. Preflight runner disk space.
Do not reconstruct super by running `lpmake` from OTA sizes or build defaults.
If no genuine metadata-bearing input exists, stop with its recorded inventory.

### 4. Detect the actual super format

Classify by bytes, retaining the original archive/member hashes. A compact
empty-super metadata image begins with geometry and is read with pinned
`ReadFromImageFile(fd)`. It can prove its stored geometry/block-device records,
but cannot supply absent allocated extents or demonstrate all raw image slot
copies. A full raw super has the reserved prefix and uses geometry/metadata
offset helpers. A sparse super must first be decoded into a runner-only
ordinary file using the unchanged pinned libsparse provider; sparse headers and
chunk boundaries must be checked against expansion/resource bounds.

For split Android sparse images, preserve the archive-declared ordering and
verify their raw address coverage/overlaps; do not concatenate compressed image
bytes. The same pinned core revision's `libsparse/simg2img.cpp` supports multiple
inputs with a seek to raw offset zero for each. Its independently read SHA-256
is `5065e89f078949924034d05bb3aa285697e5d6509eafb3a7bd07e862b242cfc1`.
Use that only when the actual member format/order supports it; unresolved split
semantics are a blocker. Hash both extracted sparse members and normalized raw
output. A renamed image is not format evidence.

### 5. Bind the archive to the selected recovery build

Compare available common stock components to the selected OTA evidence before
accepting its geometry as evidence for this build:

| Selected OTA member | Bytes | SHA-256 |
| --- | ---: | --- |
| `boot.img` | 134217728 | `ca5e7e89cdb931cad85cc6d7e1fee4cd488f0ccd75e1c029d959b203750ecdd7` |
| `firmware-update/dtbo.img` | 33554432 | `ce17e7c5170b50936760ec38fc8237b30e84426400c5ce379fe24160cfb3b8e2` |
| `firmware-update/vbmeta.img` | 4096 | `31b2bb821cfcd6801a97d9ac7df1edc44afa1883e20e5bae8316ae09026c3456` |
| `firmware-update/vbmeta_system.img` | 4096 | `1e46ba094c0dc76ca935fbd51707f730671237189852bc1c2e25dd96bca5b7ba` |

Record actual fastboot paths and compare whole member bytes, build identity and
available logical partition sizes/AVB descriptors. Differences in padding or
component bytes must be explicit and reviewed, not silently normalized into a
whole-file match. A missing comparison or substantive mismatch leaves the
cross-source binding unresolved. Geometry can still be reported for the exact
fastboot archive, with that narrower provenance, but not attributed to the
selected recovery OTA merely because their version strings agree.

### 6. Read original geometry/tables and exercise controls

Reuse the exact source/provider pins of the existing liblp audit after its real
native build succeeds. Record source trees, anchors and compiled inputs. For a
full raw super, read both original geometry copies and every primary/backup
metadata slot separately. Validate structure/version and SHA-256 checksums with
actual liblp. Preserve raw flags/names before `ReadMetadata` applies slot suffix
adjustments. Valid slot tables need not be identical: report all differences,
invalid copies and actual fallback behavior without repairing the source.

Use only retained read-only file descriptors or an `IPartitionOpener` that
allows explicitly mapped ordinary runner files and denies device resolution
and write flags. The default `PartitionOpener` resolves `/dev/block/by-name`
and probes device geometry, so it is unsuitable. No mount, loop device, device
mapper, updater, flash/write-to-device API or phone connection is required.

Report every geometry field, device record, group, partition and extent.
Independently validate indices, arithmetic overflow, per-device bounds,
nonoverlap within each slot, first usable sectors, metadata separation and
partition extent sums. Preserve units: liblp extent sectors are 512 bytes;
logical block size and device alignment are separate fields. Retain the exact
observed topology, including multiple backing devices if present. Compare the
result to OTA requests and the reviewed super size without overwriting it.

Run native corruption/truncation controls on separate bounded ordinary-file
copies: reject invalid geometry/header/table checksums, reject an out-of-range
slot, demonstrate primary-to-backup recovery where copies exist, then reject
when both relevant copies are corrupt. Record the original positive read and
each real native result separately. Audit-side extent/index checks also need
negative fixtures; they must not be mislabeled native liblp rejections. Rehash
all original inputs afterward. Allocation on this recovered geometry, if later
requested, is a separate candidate control, not part of discovering stock data.

### 7. State the scope of physical evidence and retain a small report

If matching GPT/rawprogram members exist, parse only those ordinary files and
retain their hashes, GPT CRC checks, storage variant, logical sector units,
partition names/start LBAs/sizes and any explicit physical-partition/LUN mapping.
Require internal agreement with liblp backing records. Do not derive a UFS LUN
or absolute start LBA from `alignment_offset`. Missing or ambiguous GPT/LUN
evidence remains a separate whole-storage-topology blocker.

Publish a bounded JSON/Markdown report on GitHub with the exact archive/member
identities, selected OTA binding results, tool pins, format, per-copy/slot
validity, decoded geometry/topology, controls and explicit blockers. Full
inventories, metadata byte evidence and logs stay in a separate GitHub artifact;
all ROM archives and full images stay on GitHub runners. Only the small report
is eligible for local review. Missing fields remain unknown, not defaults.

## Remaining blockers and acceptance boundary

The immediate blocker is **no authenticated serialized stock metadata has been
read**. The first low-cost next step is the cached OTA member-directory audit;
the verified same-version fastboot URL makes a second source available if
needed. Its complete digest, member inventory, metadata format/content and
component agreement remain unverified. No stock slot count, metadata maximum,
alignment, offset or backing topology is asserted here.

A future successful read can establish **archive-defined stock geometry** and,
after comparisons, its relationship to the selected OTA. It cannot establish
the current phone's metadata, runtime I/O alignment, storage variant or physical
state without separate permitted evidence. Even an exact archive read does not
automatically validate final candidate allocation, the current device's hardware
geometry, first-stage behavior or boot.

`stockMetadataGeometryKnown`, `hardwareGeometryValidated`,
`liblpGeometryValidated`, `finalPartitionAllocationValidated`, `readyToPackage`,
`readyToFlash` and `deviceBootTested` remain false in the current project.
No source-pair replacement, native execution, ROM/ELF/init analysis, device
partition access, SELinux change, reboot, job or dispatch occurred in this task.
Only this new document and bounded small provenance/source text under the
approved `vayu-stock-liblp-path-*` temporary prefix were created. The historical
neverallow failures and all other ROM gates remain unchanged.
