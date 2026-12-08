# Native liblp audit of the five measured numeric allocations

Status: **run `48094778323` built the native executable, then the controls aborted
with `SIGABRT` in the public reader's A/B suffix helper when given metadata slot
2. A correction separates all raw metadata copies from the two supported public
reader slots and preserves signal/fatal diagnostics.** No completed native
allocator/readback result exists.
Only the parent session publishes or dispatches this workflow. The allocation
producer already succeeded once; this work neither repeats that run nor starts
another AVB workflow.

The control builds unchanged AOSP R liblp and its actual host dependencies,
allocates the five authenticated numeric sizes, exports and serializes metadata,
then reads it back with liblp. No logical image payload is downloaded, opened or
passed to the native program. No flashable super ROM, installer, relocation
decision or device operation is produced.

## Authenticated producer contract

Both workflow inputs are required, with no defaults:

- `allocation_run`: `48045738217`.
- `allocation_report_sha256`:
  `70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b`.

The run must be `completed/success` in `lyanteo/vayu-miui-a10`, from
`.github/workflows/logical-avb-allocation.yml` at commit
`d85a2020329f762dea4c800ea932ad9ec13849d4`. The report artifact ID is
`16160034192`; the component artifact ID is `16160234119`. The report's
`source-integrity.json` SHA-256 is
`c6ef7414b33e924ba0eb8b5428ac4d9342e7d1cd7f03adc67ac747f11f4a65ec`.
It must prove all eleven inputs unchanged after a successful run.

The independent `partition-manifest.json` is read from the component artifact
and must match the exact report bytes and hash. Validation calls the existing
`validatePartitionInput` without modifying the AVB or allocation builders. It
also checks the exact selected ROM pair, parent/relocation pins, each image
hash, preserved-prefix proof, measured sizes, numeric reserves and closed gates.

| Partition | Unchanged source bytes | Preserved data bytes | Numeric partition bytes | AVB reserve bytes |
| --- | ---: | ---: | ---: | ---: |
| system | 4429185024 | 4429185024 | 4464414720 | 35229696 |
| system_ext | 185597952 | 185597952 | 187146240 | 1548288 |
| product | 1215299584 | 1215299584 | 1225023488 | 9723904 |
| vendor | 1610612736 | 1585115136 | 1610612736 | 25497600 |
| odm | 1179648 | 1073152 | 1179648 | 106496 |

Total numeric partition bytes: **7488376832**. Proposed group limit:
**9122611200**. Numeric group slack: **1634234368**. These are successful
producer measurements, not native allocator results or physical geometry.
The images remain in GitHub. Image identity is inherited from this exact
producer evidence, rather than rehashed in this audit.

Artifact reads use absolute HTTPS `bytes=start-end` ranges for the comment-free ZIP end record, optional
ZIP64 locator/end, bounded central directory, local metadata-member header and
compressed metadata-member bytes. No image member is requested. Ignored ranges,
encrypted/split archives, unsafe or duplicate members, unexpected inventories,
unbounded sizes, CRC failures and report/manifest hash mismatches stop preparation.
There is no full-archive fallback. Because the complete archive is not fetched,
its transport digest is explicitly not claimed verified; exact metadata hashes
remain mandatory. Signed redirect URLs and tokens are never reported.

Every archive size is checked against authenticated GitHub metadata before its
first span, and every response must report that same total. The fixed archive
sizes are 12446 bytes for report artifact `16160034192`, 3376576991 bytes for
component artifact `16160234119`, and 16897 bytes for stock-layout artifact
`16140065911`. The stock artifact is additionally bound to run `47996562939`
and commit `36b4ee7fc6da27c877587dcae014efec6fb8e2de`.

The first request is the exact absolute interval
`bytes=size_in_bytes-22..size_in_bytes-1`. Every span must return HTTP 206,
an exact `Content-Range` interval and total, matching `Content-Length`, no
content encoding, and exactly the requested streamed body length. Mismatched
headers trigger cancellation before reading the body. An ignored absolute
range remains a blocker; no whole-archive fallback is permitted. Failures
record only the stage, artifact ID, HTTP status, requested span, expected total
and a fixed reason code. Server header text, signed URLs and tokens cannot be
included in that diagnostic. Successful range spans are retained in provenance.

The report and integrity hashes must pass before opening the separate
component archive; its metadata-only accessor permits only the named JSON
reports/manifest, and explicitly refuses image member requests.

## Historical range failure and concrete retry evidence

Run [48051350989](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48051350989)
at commit `85e3dfabe086b38eba3eb4699c01f5e1299dff29` remains **failed**. Its
suffix-tail request `Range: bytes=-22` did not satisfy the strict range
requirement, so source provenance was not authenticated and native tools were
not built or executed. Its error omitted the response status, so that old
response must not be retrospectively described as a specific HTTP status.

[Azure's range-header specification](https://learn.microsoft.com/en-us/rest/api/storageservices/specifying-the-range-header-for-blob-service-operations)
documents `bytes=startByte-endByte` for all versions, and
`bytes=startByte-` for newer versions. It does not list suffix ranges.
[GitHub's artifact API](https://docs.github.com/en/rest/actions/artifacts?apiVersion=2022-11-28#get-an-artifact)
provides `size_in_bytes`, artifact ID and source-run identity. The revised
reader combines those exact metadata constraints with Azure's documented
absolute form.

The parent performed one bounded **report-only** probe using the existing
private orchestration credential; the token and signed redirect were never
exposed. Exact report artifact `16160034192` returned redirect 302, then:

| Field | Actual parent observation |
| --- | --- |
| Request | `Range: bytes=12424-12445` |
| HTTP status | `206` |
| Content-Range | `bytes 12424-12445/12446` |
| Content-Length / received body | `22` / `22` |
| Tail hexadecimal | `504b05060000000004000400090100007f2f00000000` |

The actual tail parses as four ZIP members, 265 central-directory bytes at
offset 12159, ending at 12424. It supports the proposed absolute range fix on
this source endpoint. No component archive or image body was fetched during
that probe. Independent component-manifest authentication and native results
still require the parent's reviewed Actions retry. If absolute ranges are
also ignored by a later endpoint, preserve that precise blocker and prepare a
small independent manifest-evidence companion workflow for review; never
silently fetch the complete archive.

## Exact native providers

[`pins.json`](../compat/logical-liblp-audit/pins.json) records commit, complete
Git tree and independently read SHA-256 anchors. All seven liblp translation
units and the critical public/private builder, metadata, writer and reader
headers are anchored. The dependency build definitions and important provider
sources have additional SHA-256 anchors.

| Provider | Exact revision | Exact tree |
| --- | --- | --- |
| `platform/system/core` | `6072de17cd812daf238092695f26a552d3122f8c` | `a8c5c6b5144cb27cd55cb602c231840dd3d1905e` |
| `platform/system/extras` | `8524862f32a1a7d6023659fb38e9e51d4a8c6dea` | `0b035ddca802cb37fd548a6d3d7c55e7a621aac5` |
| `platform/external/fmtlib` | `a46ac709e714389344613e6df54e60d7656a2804` | `e1fd7ad0e6a928ed5514b4571494e7a9fb924d88` |
| `platform/external/boringssl` | `0b4ad5e5d41c6ad91df11cdd414d2040644380b8` | `114480b59ffab1949f4e86e057fc54b35d047282` |

The extras, fmtlib and BoringSSL commits were resolved and verified from
`android-11.0.0_r1`; runtime fetching uses only exact commits. Source definitions
came from those revisions, not moving branches. `CMakeLists.txt` compiles the
Linux host translation units named by the pinned `Android.bp` files for liblp,
libbase, liblog, libsparse, libcrypto_utils, ext4_utils and fmtlib. It also uses
the unchanged BoringSSL `android-sources.cmake` lists for the complete Android R
crypto source and Linux x86_64 assembly sets. That provider backs both the AOSP
crypto utility and liblp; Ubuntu OpenSSL is not used. Ubuntu zlib remains the
real compression provider.

### Historical crypto provider failure and scoped fix

Run `48054672050` at commit `70bf155352fc98d29e24ece4a4a1483fa48ae4e1`
(failure report SHA-256
`e238834dc152c1f6757ae497dcbb72f987a3f4ff252180b2c4b9fed1771d9668`)
authenticated the allocation report, independent component manifest and stock
report with absolute HTTP 206 ranges. It recorded zero logical-image bytes
downloaded. The native build then failed compiling the exact AOSP
`system/core/libcrypto_utils/android_pubkey.c`: Ubuntu OpenSSL 3 headers hid
`struct rsa_st` fields and lacked `BN_bn2bin_padded`. This is a crypto provider
mismatch, not a liblp allocator result. The run remains failed; native execution
and geometry gates remain false.

The scoped provider fix pins Android R BoringSSL commit
`0b4ad5e5d41c6ad91df11cdd414d2040644380b8`, tree
`114480b59ffab1949f4e86e057fc54b35d047282`. Its `Android.bp`, generated
`android-sources.cmake`, complete generated `sources.bp`, RSA header, error data
and critical crypto sources have SHA-256 anchors. The host build uses the pinned
`crypto_sources` plus `crypto_sources_linux_x86_64` lists from that unchanged
manifest and links the unchanged AOSP crypto utility and liblp to the resulting
real provider. It does not remove or stub crypto calls, alter AOSP code or
suppress API errors. The complete provider source set matches the declared
Android crypto module; a reduced incomplete provider is not claimed. This
provider fix does not rewrite the failed run as success.

### Historical compiler warning and scoped handling

Run [48071528930](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071528930)
at commit `9ced87705ea2a0d5c3d981b1f0ef6604cb9174f8` remains **failed**. Its
report SHA-256 is
`547c368c62001cbde970de3655107bd5b05230adc4743c559ffe5a1d309b930b`. Absolute
ranges authenticated the allocation, independent component manifest and stock
report; no logical-image payload bytes were downloaded. The native build failed
in pinned `bcm.c` while including `bn/asm/x86_64-gcc.c:427` because Clang treated
`-Warray-parameter` as an error.

The exact BoringSSL source anchors are in `pins.json`. The private declaration
`bn/internal.h:292` says `bn_sqr_comba8(..., const BN_ULONG a[4])`; both the x86_64
implementation `bn/asm/x86_64-gcc.c:427` and generic implementation
`bn/generic.c:597` say `a[8]`. The implementation reads `a[0]` through `a[7]`.
Pinned callers in `bn/mul.c:724-726`, `814-818` and `864-868` select this
function only for eight-word inputs. Under [C11 6.7.6.3p7](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf), these non-`static` array
parameters adjust to the same `const BN_ULONG*` parameter type: their extent
annotation does not change the C function ABI or perform a runtime bounds check.
This is an upstream declaration-bound mismatch worth keeping visible; the
review did not patch or rewrite any provider source.

Android 11.0.0_r1 Soong source at commit
`02d76b9cd64d752d7a8cdd74afaad55db0d67040` ([`cc/config/global.go`](https://android.googlesource.com/platform/build/soong/+/02d76b9cd64d752d7a8cdd74afaad55db0d67040/cc/config/global.go))
selects Clang `clang-r383902b` / 11.0.2 and uses `-Wall`. Clang's [15.0 release
notes](https://releases.llvm.org/15.0.0/tools/clang/docs/ReleaseNotes.html#new-compiler-flags)
introduce `-Warray-parameter`, after Android R's pinned compiler. The prepared
host fix adds `-Wno-error=array-parameter` only to the
BoringSSL C sources when the compiler is Clang 15 or newer. The diagnostic remains
a warning, that target retains `-Werror` for other diagnostics, and no upstream
source/API check is suppressed. The version guard avoids passing the newer flag
to Android R's Clang 11. This bounded source review does not establish
that the new native build or allocator executes; those results require a parent
reviewed Actions run. Run `48071528930` remains failed.

### Historical unused-but-set failure and translation-unit scope

Run [48082084590](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48082084590)
at commit `343041294dfae8939e2269fcff291c3ce51e4b9b` remains **failed**. Its
report SHA-256 is
`5776b99c541c8c8266bc6d641484e0a45f3efdc37a2c307175fc60608a192ed0`.
The source report, independent component manifest and stock report authenticated
with HTTP 206 ranges, with zero logical-image bytes downloaded. The native build
stopped at `src/crypto/x509/t_x509.c:500:18`, where Clang promoted
`-Wunused-but-set-variable` to an error. The report records native build,
execution and assumed allocation validation as false; source integrity passed.

The [exact pinned source](https://android.googlesource.com/platform/external/boringssl/+/0b4ad5e5d41c6ad91df11cdd414d2040644380b8/src/crypto/x509/t_x509.c#497)
has SHA-256 `4bf058acf71d35da8b6b2ba5b1d82b7543233293ad465ebfd7d6346870d5cfb5`,
now checked by the runner before and after the build. `X509_NAME_print` declares
`l` at line 500, sets it to `80 - 2 - obase` at line 502 and decrements it at
lines 529 and 534. Its value never controls output, a branch or the return value.
The diagnostic identifies unused bookkeeping in the unchanged source; this
review does not establish the correctness of the crypto provider as a whole.

[Clang 13 release notes](https://releases.llvm.org/13.0.0/tools/clang/docs/ReleaseNotes.html#new-compiler-flags)
introduce `-Wunused-but-set-variable`, after Android R's Clang 11.0.2. The exact
BoringSSL `Android.bp:17-32` uses `-Werror`, `-Wno-unused-parameter` and C99;
Soong's pinned `cc/config/global.go:31-32` contains both `-Wall` and `-Wno-unused`.
The host control keeps unused diagnostics enabled. It adds only
`-Wno-error=unused-but-set-variable` as a source property for **that one C
translation unit**, guarded by Clang version **13 or newer**. The warning remains
visible, and other sources and other diagnostics retain their existing policy.
The earlier array-parameter exception keeps its separate Clang >=15 guard.
There is no provider source edit, omitted source or replacement implementation.

The workflow retains Ubuntu's installed Clang. Matching Android R's complete
compiler instead would introduce a separate compiler input and host-dependency
validation; this bounded correction changes neither the workflow nor its source
set. Neither historical warning failure is rewritten as success. Native compile,
link, readback and allocator controls still require the parent's reviewed Actions
run, and no readiness gate changes.

### Historical liblp standard-header failure and host inclusion correction

Run [48084868141](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48084868141)
at commit `ac3976b3ccdc846fee55abd9437a28dc328d958b` remains **failed**. Report
SHA-256 `8b82579190ba4cc4b968a599b224fdd2b37eb7bb03a6dafb34ef74055a0ceec6`
records `utility.cpp:266:19: error: no matching function for call to 'find'`.
Inputs authenticated by bounded HTTP 206 ranges, zero logical-image bytes were
downloaded, and source/report integrity passed. Native build, execution and
assumed allocation validation remain false.

At the exact pinned core revision, `utility.cpp:266-267` calls `std::find` with
iterators into `std::vector<LpMetadataPartitionGroup*>` and a pointer to an element
of `metadata->groups`. Those arguments match the standard generic algorithm.
The source includes `<map>`, `<string>` and `<vector>` at lines 28-30 but omits
`<algorithm>`; its private `utility.h` also omits it. Their existing SHA-256 anchors
are respectively `776f5c2436596b21d49a187f5683cc88f08bd0cba14cdf5d39fd32e790c49ee3`
and `c1fe7b3805e3c5e6d4a2672bb562f5dd04dfa3bac9e1676b8c2f9e7dc62778cc`.
The snapshot-update function containing the call is compiled on hosts as well.

Pinned `fs_mgr/liblp/Android.bp:26-42` declares `host_supported: true`, includes
all seven liblp translation units and uses `fs_mgr_defaults`. The parent
`fs_mgr/Android.bp:17-27`, now anchored as
`5d996c15a7d39c0e5f778c7d47d97a07020001931d6253450b4558c9f9ef3d35`, supplies
`-Wall` and `-Werror` without forcing a standard header. Android R's pinned
[Soong STL selection](https://android.googlesource.com/platform/build/soong/+/02d76b9cd64d752d7a8cdd74afaad55db0d67040/cc/stl.go#114)
defaults to libc++ for this host module. Its
[Android R `<vector>`](https://android.googlesource.com/platform/external/libcxx/+/5079702d8612d82256c17d59776d76246b99347a/include/vector#282)
includes `<algorithm>` at line 282 (header SHA-256
`478cae6126d9390c876610f8084a0679224a5f157c8fdea2a9e32b55c7ff0857`).
This establishes the transitive include in the original STL. The standalone
control selects Ubuntu `clang++` without selecting Android's libc++; that
transitive dependency is not portable. The small failure report retains the
compiler diagnostic, but not the exact Clang/STL package versions or overload
notes. No local compiler reproduction is claimed.

The correction appends `-include algorithm` only to the source property of
`fs_mgr/liblp/utility.cpp`. The real standard library supplies `std::find` before
the unchanged source is parsed. No source, function or translation unit is
replaced or excluded; no diagnostic is disabled or demoted by this correction.
All seven source units, crypto warning scopes, integrity checks and closed gates
remain intact. Actual compile/link and allocator controls still require Actions.

### Historical harness C typedef qualification failure

Run [48089676135](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48089676135)
at commit `d07764e87bb45977ea8423d0207dfe321aa674c8` remains **failed**. Report
SHA-256 `ec43f1be23c19fd1a69a06c833a5fc5a1400071ce3896fb00a33ea5743556736`
records `harness.cpp:337:5`: no `LpMetadataGeometry` type exists in
`android::fs_mgr`. Core source, report and manifest integrity passed; no native
binary, execution, assumed allocation result or logical-image payload read exists.

The unchanged, already anchored
[`metadata_format.h`](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/fs_mgr/liblp/include/liblp/metadata_format.h#116)
declares `LpMetadataGeometry` globally under `extern "C"` (lines 27-29 and
116-144). The C++ `android::fs_mgr::LpMetadata` aggregate includes that header
before entering its namespace and stores this global type in `geometry`.
The correction changes only the local declaration to
`::LpMetadataGeometry read_geometry {}`; it adds no alias to upstream headers.

Seven small pinned format, aggregate, builder, opener, reader, writer and utility
headers were independently fetched and matched their existing SHA-256 anchors.
The full harness review found no further namespace/signature mismatch in its
calls to these interfaces. Geometry readers take `(int, ::LpMetadataGeometry*)`;
the parser takes `(const void*, ::LpMetadataGeometry*)`, and the serializer takes
`const ::LpMetadataGeometry&`. The selected core `unique_fd.h` supplies the implicit
integer and borrowed-fd conversions used by the real reader and compact writer.

The harness now checks the aggregate member type and four geometry API signatures
with `static_assert` against the genuine headers in its normal Actions build.
Local tests bind those exact header identities and optionally hash supplied small
header texts through `LIBLP_AUDIT_HEADER_ROOT`. They use no stub declarations or
text match for the corrected local variable. Clang/CMake are unavailable locally,
so these checks do not establish a successful native build. Upstream pins,
warning/header corrections, allocator/readback/corruption controls, source
integrity and all closed gates remain unchanged.

### Latest native-control abort and metadata-slot correction

Run [48094778323](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48094778323)
at commit `7de8e56cb3366a6eb15546f8ebfa02771ee55c96` remains **failed**. Report
SHA-256 `ec2865661add84d872ad162daffb512ef98558f26ebb54fe37dc2efe63562779`
records `nativeLiblpControlBuilt=true`, binary SHA-256
`0a8a29e1f72ce0321b9b780dc090cb5409947add3df55e4cc897fd5d451dbfd2`, and
`blockedAtStage=native-controls`. The native process did not complete; the report's
execution and assumed-allocation gates remain false, with `native=null`.
Source/report/manifest integrity passed and zero logical-image bytes were read.

The small report's `exit null` alone did not identify a cause. A read-only bounded
review of exact evidence artifact `16184700028` (1779823 bytes) read only the ZIP
directory, headers and two named small members, using **8000 total HTTP range
bytes**. The complete artifact, binary, inventories and images stayed in GitHub.
Member CRCs and sizes passed; the complete archive digest was not verified.

| Actual member | Bytes | SHA-256 |
| --- | ---: | --- |
| `native-controls.command.json` | 170 | `c8b2e4c69da31859391b0e419ff797f7b8893066bf698962bf3ffe464e1636d4` |
| `native-controls.log` | 3519 | `7fe915a463481f7b13f580ce0390be0edf7a415ca908e7165786dd1e1a8badce` |

The command record says `exit=null`, `signal=SIGABRT`, `error=null`. The final
native log line is `utility.cpp:171] Check failed: slot_number == 0 || slot_number
== 1`. This is an observed assertion abort, not evidence of a timeout. The old
log combined stdout/stderr, so the historical channel split is unknown.

Independently fetched pinned source files matched their existing anchors.
`reader.cpp:398-399` unconditionally calls `SlotSuffixForSlotNumber(slot_number)`
inside `AdjustMetadataForSlot`, even when no table has slot-suffixed flags;
`ReadMetadata:471` calls that adjustment after parsing. `utility.cpp:170-172`
accepts only slots 0 and 1 and returns `_a` or `_b`. In contrast, the geometry
format declares the metadata copy count separately, the builder accepts nonzero
counts, and raw `ReadPrimaryMetadata`/`ReadBackupMetadata` use offsets bounded by
that count. A three-copy layout therefore does not establish a third public A/B
reader slot. The harness had passed slot 2 to the public reader in its second
scenario, which reaches the exact fatal source path retained in the log.

All four geometry assumptions remain. The corrected harness reads, validates,
imports and re-exports **both raw copies of every metadata slot**, including slot
2 in the three-slot scenarios. It separately checks `ReadMetadata` for supported
slots 0 and 1, preserving all overflow, invalid-index, corruption and backup
fallback controls. Native output must identify `rawMetadataReadbackSlots`,
`publicReadMetadataSlots`, `publicReadMetadataUnsupportedSlots` and the pinned
public limit of two; the verifier rejects missing raw coverage or claimed public
slot-2 support. No source CHECK is disabled and no upstream source/pin changes.

The runner now includes exit code, signal, spawn error, configured timeout and
explicit timeout-error classification in command evidence and the small failure
report. It retains fatal `Check failed:` text as a bounded diagnostic, stdout and
stderr byte counts/hashes, and separate GitHub-only native-control stream logs.
A null exit code is never classified as a timeout without `ETIMEDOUT`. This
corrects the lost diagnostic without treating a partial run as successful.
New local checks cover the slot coverage contract and abort/timeout/other exit
classification; actual native rerun success still requires Actions.

All source trees must have exact HEAD/tree, clean working trees and matching
anchors before build and after execution or a build failure. The compilation
database records every compiled source SHA-256. No AOSP source patch,
generated provider, mock allocator or fallback implementation is permitted.
If native configure/compile/link fails, the report retains its exact stage and
bounded compiler/provider errors, with complete logs in GitHub. A failed native
build never becomes a successful arithmetic-only audit.

## Known constraints and explicit geometry assumptions

The checksum-pinned stock report is `boot-path.json`, run `47996562939`, SHA-256
`32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91`.
Its stock cached operation list and reviewed plan constrain the super size to
`9126805504` and group name to `qti_dynamic_partitions`. The proposed port group
limit reserves `4194304` bytes. That evidence is distinct from physical device
geometry: **no stock lpdump, actual metadata slot count, metadata maximum size,
alignment, alignment offset or complete physical topology is known**.

Four diagnostic scenarios deliberately assume one backing `super` device,
4096-byte logical blocks, 1048576-byte alignment and zero alignment offset:

| Metadata maximum bytes | Metadata slots |
| ---: | ---: |
| 65536 | 2 |
| 65536 | 3 |
| 262144 | 2 |
| 262144 | 3 |

The program calls actual `MetadataBuilder::New`, `AddGroup`, `AddPartition`,
`ResizePartition`, `Export`, `GetFreeRegions`, `UsedSpace` and
`AllocatableSpace`. Exported extents determine geometry; JavaScript does not
construct or allocate extents. The native checks verify the actual group
membership/limit, exact partition sizes, linear target/device indices, bounded
extent indices, alignment, nonoverlap, metadata reserve, per-partition extent
sums, physical slack and the allocator's aligned free-region sum. Group slack,
raw physical slack and unavailable alignment gaps are reported separately.

## Serialization, independent readback and native negative controls

For each scenario the program creates a new ordinary file with `O_EXCL` and
`O_NOFOLLOW`, verifies `S_ISREG`/one link, and `ftruncate`s its logical length to
9126805504. The disk blocks used must stay below 16 MiB. No logical payload is
copied. The program uses real liblp `SerializeGeometry`, `SerializeMetadata`
and offset helpers to place primary/backup geometry and every primary/backup
metadata slot within that file. It checks metadata ranges for overlap and for
separation from logical extents, then fsyncs the writes.

Real `ReadPrimaryGeometry` and `ReadBackupGeometry` must recover matching geometry.
`ReadPrimaryMetadata` and `ReadBackupMetadata` must recover matching tables for
every raw metadata slot. The public `ReadMetadata` reader is checked separately
for slots 0 and 1: its pinned A/B suffix helper does not support slot 2. It receives
a read-only `IPartitionOpener` adapter that can open only that fixed ordinary
fixture; it cannot resolve physical device paths. Every recovered raw/public
table is imported into the actual builder, re-exported and compared. The
supported metadata-only `WriteToImageFile(borrowed_fd, metadata)`
API writes a second independent compact file, checked again by
`ReadFromImageFile`. This compact format carries diagnostic metadata, not a
complete ROM or installer. The liblp flash/write-to-device APIs are not called.

Required native controls cover:

- Group-capacity overflow and physical-capacity overflow rejected by real
  `ResizePartition`, with the failed partition still empty.
- An out-of-range metadata slot rejected by real `ReadMetadata`.
- Corrupt and truncated metadata rejected by real `ParseMetadata`.
- Corrupt geometry rejected by real `ParseGeometry`.
- Corrupt primary metadata rejected, then valid backup fallback accepted;
  corrupting both copies must make `ReadMetadata` fail.
- Corrupt primary geometry rejected, then valid backup fallback accepted;
  corrupting both copies must make `ReadMetadata` fail.

These are controls in the same native executable as the positive allocation;
local JavaScript fixtures do not satisfy them.

## Runner scope, outputs and closed gates

The workflow shell guard runs before checkout, setup, writes or build tools.
Both orchestration and native executable enforce GitHub-hosted Linux, the
selected repository and both required source inputs. Native execution also
requires its exclusive canonical `RUNNER_TEMP` fixture directory. There is no
local native execution mode, root requirement, mount, device initialization,
driver control, reboot, partition access or SELinux change.

The small artifact `vayu-a10-logical-liblp-audit-reports` contains the bounded
JSON report and summary. The separate GitHub-only artifact
`vayu-a10-logical-liblp-audit-native-evidence` retains the executable, link map,
compile inputs, package/provider listings, complete build/control logs, numeric
contract, metadata-only prefixes and compact diagnostic metadata files. The
9.1 GB sparse fixture files stay on the runner and are not uploaded. Full AOSP
source checkouts also stay on the runner.

Only complete actual native success can set
`assumedGeometryAllocationValidated=true`. `liblpGeometryValidated`,
`hardwareGeometryValidated`, `stockMetadataGeometryKnown` and
`finalPartitionAllocationValidated` remain **false** because the stock
geometry evidence is missing. `optionSelected`, AVB-ready/trust/rollback,
namespace, SELinux, first-stage, VINTF/HAL, Binder, permissive/plaintext boot,
packaging/flashing and device-test gates remain **false**. The historical 16
neverallow failures across eight allows remain visible.

Local checks use only small source/provenance/parser fixtures:

```text
node --test tests/*.test.mjs
```

To include the already reviewed small real producer reports in local tests,
set `LIBLP_AUDIT_SOURCE_REPORTS` to their directory. The test labels its duplicate
manifest bytes as a fixture only; production still reads the independent
component manifest on the runner. Local tests do not compile or execute liblp,
make a sparse 9.1 GB file or validate actual hardware geometry.
`LIBLP_AUDIT_CONTROL_EVIDENCE` may point to the two small real control members
above to verify their hashes and replay diagnostic classification. This does not
execute the historical binary or establish completion of its native controls.

Initial local source verification with the actual small producer reports:
**353 tests, 348 passed, zero failed, five existing integration skips**.
All initial 15 liblp source/provenance/parser tests passed. The absolute-range
revision adds mocked suffix rejection versus absolute success, ignored absolute
range cancellation, pinned metadata sizes, total-size consistency across spans,
exact response/body bounds, sanitized diagnostics and the actual parent tail
fixture. Native compilation, linking, ordinary-file metadata readback and native
negative controls remain unexecuted pending the parent's reviewed retry.

Absolute-range revision verification with the supplied real small reports:
**21/21 liblp tests passed** in the full workspace suite. The full suite found
374 tests: 368 passed, one failed and five skipped. Its only failure was in
another owner's `tests/vintf-consumer-closure.test.mjs:119`: the local `readelf`
rejects `--wide`. That file and host tool were not changed by this task; the
failure remains historical. A later full-suite run found 393 tests, 387 passed,
zero failed and six skipped; the `readelf` integration was skipped because GNU
readelf is unavailable in that shell. The current array-parameter source pins
and provider-scoped warning policy are covered by the focused liblp test. Native
BoringSSL compilation, link, readback and allocator controls remain unexecuted
pending the parent's reviewed Actions retry.

Array-parameter revision verification: **21 liblp tests, 20 passed, one
existing optional real-report integration skipped; full suite 422 tests, 414
passed, zero failed and eight environment/tool integrations skipped**. This
checks source pins and the compiler-policy scope only; the native BoringSSL
build, link, readback and allocator controls remain unexecuted.

Unused-but-set correction verification with the supplied small real reports:
**21/21 liblp tests passed; full workspace 451 tests, 445 passed, zero failed
and six existing environment/tool integrations skipped**. Both
`LIBLP_AUDIT_SOURCE_REPORTS` and `RELOCATED_NAMESPACE_AUDIT_INPUT` were supplied.
That full workspace includes other workers' current drafts and is not a frozen
publication snapshot. Local Clang and CMake are unavailable; these checks cover
source pins, warning-policy scope and provenance rejection. Native BoringSSL/liblp
compile, link, readback and allocator controls remain pending Actions.

Standard-header correction verification with both supplied small-report fixture
roots: **22/22 liblp tests passed; full workspace 468 tests, 462 passed, zero
failed and six existing environment/tool integrations skipped**. The regression
checks exact source/default anchors, source-only header scope and the unchanged
seven-unit liblp list. The full workspace includes other workers' current drafts;
it is not a frozen publication snapshot. Clang and CMake remain unavailable
locally, so this result does not establish native compile, link or execution.
