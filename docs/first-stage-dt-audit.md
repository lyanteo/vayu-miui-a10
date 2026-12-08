# Bounded offline first-stage DT audit

This is the first implementation of the reviewed
[first-stage source design](first-stage-source-path.md). It prepares a host-only
GitHub Actions audit, not an Android mount or boot experiment. The current parent
session `ses_da97c395cffeQVlnI6Ehb3P5qX` owns integration, publication and dispatch;
the actual completed hosted result is recorded below.

The owned entry point is [`scripts/first-stage-dt-audit.mjs`](../scripts/first-stage-dt-audit.mjs),
with a [host libfdt reader](../compat/first-stage-dt-audit/inventory.c),
[immutable input pins](../compat/first-stage-dt-audit/pins.json),
[tests](../tests/first-stage-dt-audit.test.mjs) and
[workflow](../.github/workflows/first-stage-dt-audit.yml). Existing boot/init
analyzers, project gates and shared assembly documents are read only.

## Actual first hosted attempt and package identity correction

Run [`48092842374`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48092842374)
on `4d08ce1d5d1cc971e670590ae6a87c4c59548e63` failed before reader build,
native controls, stock image extraction or DT inventory. Its complete small
report is 33845 bytes, SHA-256
`4f1a3ab3437dcac74d7f5ed0a680c4f27a1b1e7cc7a51b14fb21b71a864d5a12`.
The six reports, archive and 15 source texts authenticated; 21 source
observations were recorded. All 34 tracked inputs remained unchanged and
temporary cleanup succeeded. This is source/provenance evidence only.

The tool loop recorded `/usr/bin/dtc` and canonical
`/usr/bin/x86_64-linux-gnu-gcc-13`, then reported only
`Bounded independent ordinary input required`. `/usr/bin/unzip` is next in the
loop, but the failed report contains neither the rejected path nor its link
count. The exact triggering file/condition remains unproved. The original
freeze and failed-run report remain historical evidence.

The correction separates independent inputs from installed host package files.
Independent project, source, archive, evidence and reader files still require
`nlink=1`; exclusive outputs retain their existing protections. Only the four
fixed host tool requests can use package tracking. Their permitted leaf alias
chains and final canonical `/usr` filenames are checked before access. Directory
symlinks and unlisted targets are rejected; general `realpath` traversal is not
used for this tool lookup. The compiler stays limited to the observed GCC 13
canonical filename. The libfdt canonical pattern covers the versioned library
name listed by the [Noble libfdt1 package](https://packages.ubuntu.com/noble/amd64/libfdt1/filelist).

Each final tool path must have one exact `dpkg-query -S` owner from its
allowlist and an installed amd64 package identity. Accepted package tools may
have multiple hardlinks. They are opened read only with `O_NOFOLLOW`; the same
64 MiB cap and regular-file checks apply. Device/inode, mode, owner/group, link
count, size and mtime/ctime must remain stable across lstat, open, hashing and
cleanup. Cleanup also repeats alias resolution and package ownership/status
checks. Package hashes are measured on the runner; these checks do not claim
that a future hosted retry succeeded.

Identity rejections now save bounded path, requested tool, input kind, file
type, nlink, size, maximum and reason. `tools.pendingIdentity` identifies the
active tool even if package verification fails. Structured rejection details
survive integrity finalization and a report/summary retry. Nonregular and
over-cap inputs are rejected before opening them.

Regression tests call the same `DtAuditInputs.trackPackageTool` and cleanup
methods used by the workflow, mapping only filesystem/package-query I/O to
small text fixtures. They create a real hardlink pair for the unzip/zipinfo
scenario, verify the read-only identity and rehash, and retain rejection of
linked untrusted inputs, existing linked outputs, caps, unlisted paths,
directory symlinks, wrong package membership, mutation and ownership changes.
They do not read or execute any local native package binary. The hardlink
scenario reproduces a possible guard failure, not the unrecorded Ubuntu file
metadata from the failed run. Actual reader build, native controls, DT data and
Xiaomi mount-source behavior remain unknown pending a hosted retry by the parent.

Run [`48100685005`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48100685005)
on `2d2499ed5100a9fc521801f4b3a7241df140d963` passed all four package-tool
identities and repeated their ownership/hash checks. It observed the current
runner's `/usr/bin/unzip` with two hardlinks; this does not recover the unknown
metadata of the earlier failed run. All 36 tracked inputs remained unchanged and
temporary cleanup passed. The reader then failed compilation: its `MAX_INPUT`
macro collided with Linux `limits.h`'s existing macro under `-Werror`. Report
49,966 bytes has SHA-256
`7db2de7dfb7f04d191ab9f3a990d8617d53c718c61a5090fa75e9724dbbc0247`.

The parent correction renames only that local definition and use to
`DT_AUDIT_MAX_INPUT`. The 16 MiB bound, native reader logic, compiler flags and
all warnings remain unchanged. The failed run extracted no stock DT and ran no
native control; the corrected hosted result is separate evidence.

Run [`48108421719`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48108421719)
on `66b7e5c54415fa0f2871668c385025e7633e2645` completed successfully as
`completed-offline-inventory-source-contract-only-selection-unknown`. The report
is 143,942 bytes, SHA-256
`6531d9406beb9bc0f037dad6eda75e4df5ed8ac133293c9c6116c183fa6e35aa`.
The host reader built and accepted the valid fixture while rejecting all four
bad-magic/structure/token/root controls. It inventoried five boot DTBs and twenty
DTBO entries. All 69 tracked inputs remained unchanged and cleanup passed. The
complete property inventories remain in the separate GitHub evidence artifact.

Boot DTBs 0–3 contain default-directory Android firmware/fstab text with a vendor
entry alone, pointing to `/dev/block/platform/soc/8804000.sdhci/by-name/vendor`.
That observation assumes an unmodified tree exposed at the default directory;
neither those assumptions nor native AOSP parser acceptance have been proved.
The fifth boot tree has no matching Android firmware node. DTBO entries were
inventoried without applying them. Conditional initial-ramdisk fallback has five
logical entries plus metadata, while its measured force-normal-boot view is
empty. Bootloader selection/overrides, effective overlays, Xiaomi DT-versus-file
behavior and post-root-switch visibility remain unknown. Authenticated source
observations retain the R-first/Q-next `/apex` creation gap; they do not execute
source functions or prove a device boot failure. All first-stage/boot gates stay
false.

## Authenticated inputs and ordering

Before checkout, the workflow rejects another repository, runner environment,
OS, architecture or noncanonical workspace. The script additionally requires
the exact workspace, GitHub run/attempt/commit context and a GitHub-hosted Linux
x86_64 runner. Its preflight checks the exact selected Q/R pair and the closed
project gates. These guards precede output, package, cache and source operations.
There is no local ROM audit bypass or arbitrary CLI input path.

The audit restores only the existing selected vayu recovery ZIP cache. It never
downloads a replacement ROM, chooses another version or updates that cache.
Both published MD5 `eccd7da42b35f027c314b508d4675e31` and previously measured
SHA-256 `f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339`
must match before extraction. The stock payload pins are:

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `boot.img` | 134217728 | `ca5e7e89cdb931cad85cc6d7e1fee4cd488f0ccd75e1c029d959b203750ecdd7` |
| `firmware-update/dtbo.img` | 33554432 | `ce17e7c5170b50936760ec38fc8237b30e84426400c5ce379fe24160cfb3b8e2` |
| boot kernel | from boot-v2 header | `37103ae32cb310cf16144bdaea5a2dada5f0647a5bea784dfdd5990d246b8c08` |
| boot DTB container | from boot-v2 header | `97a1c43fec98eebfe31f13add8ea03b1ca3cf86b0b150cafe4f50ce7d55f4238` |
| ramdisk `/init` | 1778624 | `8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f` |
| ramdisk `/fstab.qcom` | measured on runner | `fc0bcdf3d5b3dca5a9c89aea73782e4b0093ce7ccf4b6235ebcc0b49e08ad12f` |

The six small reports are authenticated by complete byte length, SHA-256 and
run ID before source/native/ROM analysis:

| Report | Run | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| `boot-path.json` | `47996562939` | 28228 | `32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91` |
| `experimental-profile.json` | `47998854348` | 20353 | `0599a170a15a4dac71bad2432a53a6caa394b6fdac4a0b13706e790fb3f32ecd` |
| `boot-candidate.json` | `48000222985` | 4971 | `4a780168acb42efcbc9cde6c2cddab08ff59a5b67b2a8f1c073d25a5a5410ae9` |
| `partition-assembly.json` | `48017428758` | 28399 | `45ec0e49016b02d9da1b02875d903b5ebf08ccfb5f475c14f29ee0b79fd78c84` |
| `system-ext-runtime-relocation.json` | `48037592728` | 28976 | `aa8387f0881237d77eb8802d4a229d7e8f9d262f65cc55986ad6aa6d81be153a` |
| `init-permissive.json` | `48082060990` | 473509 | `734221083c27de7263ce13dd8efb3e78cbce259f268b64106be80697326e8d9e` |

The last report supersedes the design's historical init snapshot for this
audit's input binding. Its four proof obligations remain false. Partition and
relocation images are represented by their distinct reports only; their image
payloads are not downloaded or combined. Missing/expired artifacts or cache
produce a blocked result; no alternative input is selected.

## DT validation and inventory

The existing `splitBootV2` reader is reused read only. Boot header, component
bounds, boot ID and kernel/DTB/init/fstab hashes must match. Raw source boot,
DTBO and framed trees exist only in a private runner temporary directory.

Boot DTBs are enumerated from declared boundaries, using each `totalsize`;
there is no magic/string search for a convenient tree. Header version 17,
reserve-map termination, alignment, block ranges and nonoverlap are checked
before native validation. A small zero alignment/tail is supported. An unknown
container, version or unexplained byte blocks the audit.

DTBO framing follows the checksum-pinned `dt_table.h` from
[`platform/system/libufdt@7d75bac72f683156c38afeb293567c9e2fcd06a9`](https://android.googlesource.com/platform/system/libufdt/+/7d75bac72f683156c38afeb293567c9e2fcd06a9/utils/src/dt_table.h),
SHA-256 `8e0a30dee64fc6fc968ec4244711585e21ab54a130fd1cbe0ffed9e7e74e59e5`.
The parser validates table header/version/count, entry offsets and sizes,
table/payload separation, exact FDT sizes and payload overlap. Exact shared
payloads are reported at each index. Unreferenced nonzero data blocks the audit.
The AVB footer bounds the source payload and metadata; this is not AVB signature
or trusted-chain verification. Versions 0 and 1 without compression are
supported; compressed entries fail explicitly rather than being omitted.
An additional declared DT/vendor-boot archive member requires a reviewed parser
and blocks the bounded implementation.

Every framed tree must then pass real host `libfdt:fdt_check_full` before its
properties are traversed. The host reader checks ordinary-file type, size,
stability and complete traversal. It exports every node/property as a path,
offset, length and exact raw hex. Firmware/fstab/status, root selection metadata,
overlay fragments and fixup/symbol properties therefore remain available in
the full runner inventory. No overlay is applied, and table `id`, `rev`, custom
fields, board IDs or chosen properties are never interpreted as a selected
bootloader configuration. An unapplied overlay is not an effective boot DT.

The report records installed package versions plus hashes of the actual host
compiler, dtc, libfdt library, unzip and built reader. Mandatory host controls
use a dtc-generated synthetic tree and require libfdt to reject bad magic,
out-of-bounds structure size, an invalid token and an unclosed root. They test
the host reader, not Xiaomi init or Android mount behavior. No local native
control executable is built or run by this worker.

## Source observations and visibility

Small source text is fetched from the exact Q/R commits
`5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7` and
`6072de17cd812daf238092695f26a552d3122f8c`. Each file has a fixed checksum.
Line-bounded observations and excerpt hashes preserve these distinctions:

- `ReadFirstStageFstab` uses successful DT alone. Its fallback calls
  `ReadDefaultFstab`, then filters `first_stage_mount`. `ReadDefaultFstab` itself
  retries DT and appends the selected file, which is a different entry point.
- Exact compatible values, absent/ok/okay status, disabled children, required
  properties, optional mountpoint and lexicographic DT ordering are inventoried.
  JavaScript identifies source text prerequisites only. It never reports that
  AOSP `ReadFstabFile` accepted the data. A DT subset does not acquire entries
  from the ramdisk on the successful-DT source branch.
- Suffix order is `fstab_suffix`, `hardware`, `hardware.platform`; each tries
  ODM, vendor, then root. Configuration precedence is DT, existing `ro.boot.*`,
  then cmdline. The header's `androidboot.hardware=qcom` permits a conditional
  `/fstab.qcom` scenario, not a conclusion about bootloader overrides.
- File visibility comes from the measured ramdisk entries. Unmounted vendor
  and ODM images do not supply pre-mount files. Initial and
  `/first_stage_ramdisk` root views are separate. Symlinks stay metadata; any
  unresolved ramdisk symlink suppresses exact-file-only selection conclusions.
- The exact skip path is
  `/system/system_ext/etc/init/config/skip_mount.cfg`. Early exact-file
  visibility is recorded. Post-system-switch visibility/content and the Xiaomi
  `NO_SKIP_MOUNT` build variant remain unknown. The parser's conditional call
  and mount loop's call after root switch are recorded separately.
- Q first stage creates tmpfs `/apex`; R creates it during second stage.
  The pinned R-first/Q-next combination does not supply that tmpfs through those
  two AOSP creation locations. Q's namespace setup expects a private `/apex`
  mountpoint. This is a source contract gap, not an observed boot failure.
- R SELinux setup's `MountMissingSystemPartitions` fallback for
  `system_ext`/`product` is absent in Q setup. R/Q timing key names and units
  differ. Source text similarity does not establish MIUI binary equivalence.

This implementation does **not** compile/replay extracted AOSP functions with
mock I/O. Its fields explicitly say `sourceFunctionsExecuted=false` and
`nativeSourceReplayImplemented=false`. Only the independent host libfdt controls
execute native code. Actual AOSP source replay, binary selection/mount proof,
post-switch candidate alias reconciliation and cross-version bootstrap/runtime
requirements remain later obligations.

## Bounds, finalization and outputs

Bounds include 256 total trees, 16 MiB per FDT, 32 MiB per DT container, 16 MiB
decoded ramdisk, 1 MiB per source, 2 MiB per source response, 48 MiB per native
output, 160 MiB total evidence and 512 KiB per review-report file. The native
reader limits paths, nodes and properties; package tool identities have a
64 MiB file cap. No partial inventory becomes a
successful audit after a budget failure.

All consumed small inputs, source text, existing archive cache, native reader,
host tools and extracted source files are hashed again even after an analysis
failure. This happens before the private temporary directory is removed.
Cleanup failures become blocked results. Final status is computed after these
checks. A report/summary write failure retries both as blocked; an oversized
report retains per-tree detail in evidence. A second output failure removes
this invocation's own stale final outputs and exits nonzero.

`vayu-a10-first-stage-dt-audit-reports` contains only bounded JSON and summary.
`vayu-a10-first-stage-dt-audit-evidence` separately retains complete property
inventories and authenticated small source text on GitHub. Neither artifact
contains raw boot/DTBO/image files or an installer. Restored input artifacts
and large ROM archives stay on the runner. The cache is never saved or edited.

`auditCompleted` may become true for this offline inventory even while actual
DT/fstab selection and Xiaomi behavior remain unknown. `actualDtSelectionKnown`,
`actualFstabSelectionKnown`, `xiaomiBinaryEquivalenceProven`, the four init proof
obligations, first-stage mounts, Binder/VINTF/SELinux/AVB, package, flash and
device-test gates remain false. Historical neverallow 5350/16/8 stays visible.
There are no Android mount/exec/reboot/policy backends or ROM init execution,
no device/driver access and no candidate image construction.

Focused tests run with `node --test tests/first-stage-dt-audit.test.mjs`.
Optional `FIRST_STAGE_DT_AUDIT_REPORT_ROOT` and
`FIRST_STAGE_DT_AUDIT_SOURCE_TEXT` supply existing small text/report fixtures;
`FIRST_STAGE_DT_AUDIT_FAILED_REPORT` optionally authenticates the historical
small failed-run report. They do not enable the guarded ROM/native audit. The required full suite is
`node --test tests/*.test.mjs`, using the parent's supplied small relocation and
allocation fixture directories when available. Actual DT inventory and native
host controls require the hosted workflow and are not claimed from local tests.
