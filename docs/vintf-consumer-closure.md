# Actual VINTF consumer closure supplement

Status: **actual audit rejected; row-1 mismatch cause unproved; bounded
rejection-only evidence projection corrected; fresh independent review pending**.

Latest actual run
[48129366223](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48129366223)
at `cb97b5552d66584f0f3f51523113484cecf592be` returned
`blocked-incomplete-consumer-audit`. It stopped at
`donorSystem:/system/lib64/libdoc_photo.so`, ELF SHA-256
`bf2bf4773c586843c63508218b9b72d18931837defc008bb22db480a7351f1a0`. The
54,202-byte report SHA-256 is
`caa90791d107bfbdcfb419a9eb8149f51c6294aa151a002b3fda6e4a8a29e6cb`.
Its strict decoder reports `GNU dynsym row 1 fields differ from raw
observation`; the report does not retain either side's row-1 fields, so the
actual row-1 discrepancy and overall cause remain unproved.

The candidate and the first reported mismatch are different rows. The parser
finds the candidate from raw dynsym ordinal 280, then validates GNU dynsym rows
in ascending ordinal order. It stops at row 1 before it reaches row 280. Thus
the candidate report does not mean row 280 caused the earlier decoder error.
The report separately records a 13-versus-13 export comparison with one key on
each difference side. Candidate 280 is a GLOBAL OBJECT of size zero,
DEFAULT/SHN_ABS, named `DOCDET_1.0`; its raw versym is 2 and its raw VERDEF name
has the same string-table section and offset (section 5, offset 5565). GNU
prints row 280 unsuffixed as `OBJECT GLOBAL DEFAULT ABS DOCDET_1.0`; the
independent GNU versym row at hexadecimal offset `0x118` shows index 2 and the
VERDEF row names index 2 `DOCDET_1.0`.

The pinned GNU binutils 2.42 implementation explains that candidate
presentation: `get_symbol_version_string` adds a VERDEF suffix only when
`psym->st_name != ivda.vda_name`. Equal offsets leave the version label
unsuffixed without removing its binary version association. The source is pinned
at commit `c7f28aad0c99d1d2fec4e52ebfa3735d90ceb8e9`, tree
`f966233e7c20da536dd316bf8f5ae0ca77a57613`, source SHA-256
`06087ee74c0513a174f45205e9b199ac2a9ff574865de891abc9a66662d4ed15`; the
bounded excerpt evidence SHA-256 is
`c83a3bed8aa1fbe4a5f973af522482e828e3cc1a7b81a788bea828caee0998ad`. This
accounts for row 280's unsuffixed display only; it does not explain the row-1
mismatch.

The hosted, rejection-only projection is gated to this exact path and ELF
SHA-256. It records row 1, its neighboring raw/GNU dynsym and versym rows,
candidate 280 and its neighbors, raw table section offsets and hashes, complete
raw VERDEF/VERNEED records, GNU table links and relevant rows, and string-offset
associations. Each selected GNU header, table link, VERDEF/VERNEED row, and
selected failure line retains the original full-line byte length and SHA-256
before its at-most-512-byte preview is made. Truncation and byte-cap flags are
derived from the original line. Missing selected rows remain explicit rejected
evidence and make the projection incomplete; they never satisfy the strict
audit. The 48 KiB total cap reports omitted evidence as incomplete, and
`accepted=false` never alters comparison or inventory. This projection was not
present in report 48129366223 and has not yet been run on the actual file. The separate
uncatalogued weak `pthread_once@LIBC` row at index 52 remains visible and has no
exemption. No inventory entry or strict key/type/size/provider/weak/missing
obligation was changed. No full ELF, native inventory or full GNU output was
downloaded locally. All 15 tracked inputs remained intact and mount cleanup
passed; the file was rejected and no full consumer-coverage result was produced.

The evidence projection's actual-file output needs fresh independent source
review before any hosted retry. These corrected files have not been selected for publication
or dispatched. All readiness and device-test gates remain false.

Focused local validation of this exact three-file draft: `node --test
tests/vintf-consumer-closure.test.mjs` ran 51 tests, 50 passed, zero failed,
and one hosted-only actual GNU `readelf` fixture skipped because GNU `readelf`
is unavailable in this Termux environment. Synthetic regressions check that
missing selected versym rows preserve the original strict failure and are
reported as incomplete, that >512-byte selected lines retain their original
full-line digest and byte length with truthful preview/cap flags, that row 1
and candidate 280 remain independently bound, and that selected-row capture
overflow is marked incomplete. They also independently count missing
VERDEF/VERNEED headers, links and grouped auxiliary rows, and mark ordinal,
candidate and string capture caps incomplete without weakening strict GNU
equality.
This does not establish the actual ELF's row-1 cause or validate real GNU output.

After the consumer script change, the shared-workspace command `node --test
tests/*.test.mjs` ran 1,078 tests: 1,016 passed, 62 skipped, zero failed. That
run included other live drafts and is not validation of a selected publication
snapshot or native/ROM result. The focused consumer result above is the exact
three-file lane's test record.

Independent review of predecessor module SHA-256
`1abb5606839d935c750ca1a596ae9f3870b5ae73025c8cfef6fbfb5e61aea60e`
requested changes R1–R3. Its exact review record SHA-256 is
`b62769cdd41cd10ab5c38d861ac222c4d06be80aa92ecf3b8f736e0f62dc234d`.
The review found 12 incorrect acceptances in 24 synthetic calls across both
ARM ABIs: missing base/unused version records, a contradictory VERNEED provider,
and malformed or inconsistent noncandidate dynsym/versym rows. The pinned GNU
source rule was independently verified, but that did not approve the decoder.
The current correction requires complete independent records and all row
associations before any comparison projection. Fresh exact-byte independent
review is still required; local regression success is not that review.

The preceding retry
[48087991382](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48087991382)
at `2fad4a3b43574a4be7cefc444f327da595786fe2` failed during the independent
GNU export cross-check for `donorSystem:/system/lib64/libdoc_photo.so`:
`Binary ELF and corrected readelf exports differ`. The actual ELF is 9430960
bytes, SHA-256 `bf2bf4773c586843c63508218b9b72d18931837defc008bb22db480a7351f1a0`.
Its ELF64 little-endian `EM_AARCH64` `ET_DYN` header and binary tables passed
their parser stages; the GNU comparison rejected the file, so it did not enter
the accepted ARM inventory. No differing export keys were retained by that
source. Its exact differing rows were unproved until diagnostic run
`48097646131`; that historical failure is preserved.

The scope correction was exercised on actual ROM files: seven validated ELF32
little-endian `EM_HEXAGON` `ET_DYN` files were excluded separately, including
`libdsp_streamer_qvrcam_receiver.so` (16948 bytes, SHA-256
`d3b4ab3befd2f5459e33345bc64d0d9cfde65af29bca97416f3633906b07d920`). The
partial inventory retained 1299 accepted ARM records: four candidate records
plus donor `bin` 179, `xbin` 8, `lib` 780 and partial `lib64` 328. Donor `sbin`
was absent; `lib64` failed with one rejected file. All 15 inputs were unchanged,
mount cleanup passed, and no ROM executable ran. The small report SHA-256 is
`0c2f55ccc68ff2baea0d2ba620b4d2f66301a88cf9bbdba768214be666f07a1a`.
This is actual scope/partial-scan evidence, not completed consumer coverage or
proof of framework compatibility.

Bounded read-only API ranges from evidence artifact `16180143239` obtained only
the exact header/failure JSON members plus 2048 bytes of the 5321-byte gzip GNU
member. The 9712-byte filtered evidence SHA-256 is
`e57077f99359223c0256e81f3d1e5c33a2d582fc3faac1a107b3e9c4c8870816`.
The JSON members passed ZIP size/CRC and failure identity checks; the strict
partial GNU prefix has no whole-member gzip/CRC verification. Its selected
early rows are imports and do not establish the export mismatch. No full ELF,
readelf output, native inventory, archive or image was downloaded locally.
That diagnostic source added evidence while preserving the strict failure;
it did not guess a symbol exception or parser fix.

The preceding scope-blocked run
[48082071939](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48082071939)
at published commit `343041294dfae8939e2269fcff291c3ce51e4b9b` advanced past
the reserved-version-index blocker, then failed at
`donorSystem:/system/lib/rfsa/adsp/libdsp_streamer_qvrcam_receiver.so` with
`Unexpected ELF ABI or file type`. It completed donor `bin` (179 ARM ELF),
`xbin` (8 ARM ELF), and absent `sbin` before this partial `lib` scan failed.
All 15 tracked inputs remained unchanged and mount cleanup passed. The
40975-byte small report SHA-256 is
`6c37d2e31a69c20ec933df9bb3266b7fe5052be45d38acc3edcf91327b35b1d1`.
The supplied small report and summary contain no machine, class, or file-type
header for that library. Its machine/type was unproved at that time and was
later observed as Hexagon DYN by run `48087991382`. An rfsa path alone does not
establish Hexagon, and the later observation does not reclassify this failed
run as successful.

The scope correction below validates the observed header before choosing ARM
table parsing or an explicit known non-target exclusion. Raw header diagnostics
remain available for any later rejected machine/type.

The preceding run
[48071507057](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071507057)
at `9ced87705ea2a0d5c3d981b1f0ef6604cb9174f8` passed the GNU suite and root
read-only scan, then stopped on the first real bionic DSO at
`donorSystem:/system/lib/bootstrap/libc.so`. Bounded evidence shows undefined
dynsym row 7, `__loader_shared_globals`, has versym index 1 (`*global*`). The
same DSO also has a valid base VERDEF index 1 named `libc.so`; the numeric match
does not make this an undefined same-DSO versioned reference. The old parser
incorrectly looked up that reserved versym value in VERDEF. Its exact small report error was
`Undefined ELF symbol references version-definition index`; all 15 tracked
inputs remained unchanged and mount cleanup passed. The 40973-byte report SHA-256
is `844d9bb5af849665e8fbcad69847b86bd76cac659b6e696c3deabf3e28acb1e8`. No
consumer conclusion was produced. This is a parser coverage failure, not a
substantive ABI result.

The correction bypasses both VERNEED and VERDEF lookup for masked versym indices
0 and 1, classifying them as local and global with null version name, provider,
and definition. For indices above 1, exactly one unique VERNEED or VERDEF record
must exist. Unknown indices, duplicate records, and table collisions remain hard
failures. Fixtures on both ARM ABIs include base VERDEF index 1 and VERNEED
indices 10/11 from `libdl.so`; they check undefined GLOBAL index 1 and WEAK
indices 1/0 remain unversioned and unbound, while 10/11 resolve to `libdl.so`.
An index above 11 and overlapping tables fail. A separate synthetic >1 undefined
VERDEF fixture only exercises that parser path; it is not an explanation of the
actual run. The strict GNU `readelf` cross-check remains required. The bounded
GNU/binutils reference was
`binutils/readelf.c` at commit `c7f28aad0c99d1d2fec4e52ebfa3735d90ceb8e9`,
SHA-256
`06087ee74c0513a174f45205e9b199ac2a9ff574865de891abc9a66662d4ed15`;
its `get_symbol_version_string` logic keeps verdef and verneed paths distinct.
LSB symbol-versioning references were also consulted. No upstream source pin or
runtime claim was added.

The prior permission retry
[48064476892](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48064476892)
at commit `ae78386360b6a9e94e1d57a70e5945632681d002` passed the GNU ELF controls,
then failed the text-output fixture before restoring ROM caches. The fixture
received ENOENT for the phone-only approved temp root on Ubuntu instead of the
required arbitrary-path rejection. No report artifact was generated; job log
`147470778077` SHA-256
`5e18a38ffd0c984338bed313857b5bc8df8ef1508dafb596a433d47991d9201b`
was reviewed. Parent corrected the path validation order and added a missing-root
regression; actual root image access was subsequently reached by the two failed
runs above.

The first actual supplement run
[48061411154](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061411154) at
`d5c602e630efff63b2f266ca232fb6f64e4d8115` failed with
`blocked-incomplete-consumer-audit`: the normal runner process received `EACCES`
while listing the preserved Android `/system/bin` directory. `trees=[]`, so no
consumer tree was completed. Read-only mount cleanup passed and all 15 tracked
inputs stayed unchanged after failure. The small 40293-byte report SHA-256 is
`76ad4f34b798873e63257ef912208d81d72e6964a5213e12f964f6a29f01ca2d`.
Source pins, actual per-ABI Q/R provider/helper hashes and the historical 57/44
export-gap reproduction passed before the failure. This run provides no new
consumer-coverage result. The frozen prior gate remains
`blocked-required-donor-imports` in run
[48050021883](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050021883),
commit `6061af40189d276ce26b181a248efb49257422c6`. Its small report SHA-256 is
`4abbdc9d92cb2d77cb4be6e82e614a6fbf98ce1ec51a19401b6d6400debe2204`.
That library-only inventory found one ARM32 direct consumer/25 strong requests
and two ARM64 direct consumers/45 requests. The one uncovered required API per
ABI is Q's static `VintfObject::CheckCompatibility(vector<string>, error, flags)`
from `libandroid_runtime.so`. Full R still lacks 57/44 original export names.

[`vintf-consumer-closure.yml`](../.github/workflows/vintf-consumer-closure.yml)
adds a bounded actual-ELF audit. It always exits nonzero: even completed static
evidence does not establish runtime provider selection, Q object layout,
ownership, virtual calls, package-XML semantics or ROM compatibility. No facade,
stub, symbol alias, XML change or parser fixture rerun is included.

## Fixed inputs and provenance

Only GitHub-hosted Linux x64 in `lyanteo/vayu-miui-a10` may execute the real audit.
The hosted-only `--guard-only` preflight runs as the ordinary runner before image
caches and inspection tools. The actual audit additionally requires **effective
UID 0**, checked before output modes/directories, tool calls or image work. It
runs through `sudo` with the selected absolute Node executable and an explicit
preserved-environment list: `GITHUB_ACTIONS`, `GITHUB_RUN_ID`, `GITHUB_SHA`,
`GITHUB_REPOSITORY`, `RUNNER_ENVIRONMENT`, `RUNNER_TEMP`, `GITHUB_WORKSPACE`,
`GITHUB_TOKEN` and `NODE_OPTIONS`. The existing read-only artifact token stays
in the environment; its value is neither printed nor written into project files.
No broader credential or API access is added. Restored caches are never saved
or replaced.

Root permits the scanner to read directories with preserved Android ownership
and modes. Source cache/image/Android metadata is never chmodded, chowned or
relabeled. Mount/unmount now runs directly within this guarded root process,
retaining the same restricted read-only flags and cleanup. Generated report and
evidence directories use `0755`; an output umask of `0022` makes their newly
created regular files `0644`. Those root-owned outputs remain readable by the
ordinary runner summary/artifact steps. Private temporary work directories stay
private. A later `EACCES` is still a fatal incomplete audit; no unreadable tree
becomes an absent or skipped tree.

| Input | Fixed identity | Required SHA-256 |
| --- | --- | --- |
| Donor ROM ZIP cache | raphael Q `V12.0.6.0.QFKMIXM`, MD5 `07255317488e52a0962470a8e2622475` | `a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56` |
| Reconstructed donor system | `system.new.dat.br` with the unique `system.transfer.list` member | `dc042ad0f776723b6ff117e368545456a6c77978ba99faa7e761c3ffaec404f6` |
| Stock vayu vendor cache | vayu R `V12.0.6.0.RJUMIXM`, selected extractor key | `92f2b01b76aece17a86f3f20a8c3ea3c5b27863f0e3074a4210110ee44b69dbd` |
| Vendor cache source ZIP identity | MD5 `eccd7da42b35f027c314b508d4675e31`, metadata only; base ZIP not downloaded | `f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339` |
| Backport report ZIP | run `48041621348`, artifact `16159506024`, 245029 bytes | `463e7a0d26609af3f9b579b530d3f0a284106af640496965d5c9d57268d8ceea` |
| Backport report member | `vintf-backport.json` | `50ae29fc732506d008dbf2cbcc1a5cba083bf8f74e3a5c4394023fbdf05ec853` |
| Backport binary ZIP | same run, artifact `16159257896`, 9472469 bytes | `7a579e098955dbb1e14c3e4dba1fb9fc7f16355f29c7bc7f33c935a5989a6ab8` |

ROM/archive and source-system hashes come from the actual small source report
of system assembly run `48008314146`. The stock-vendor and source-archive hashes
come from actual vendor assembly run `48009325230`. The donor vendor image is
reconstructed from the same SHA-256/MD5-verified donor ZIP, with its resulting
hash recorded before and after inspection; no independent historical donor-vendor
image hash is invented. The existing streaming OTA extractor avoids a separate
large DAT file. This original-source audit does not claim the provisional
system_ext relocation or vendor overlays have been audited as final runtime
placement.

The existing strict successful-run/commit/workflow/repository/artifact/expiry/
length/digest checks are reused for the two small backport archives. The entire
downloaded ZIP is hashed before named unique members are used. Original Q
`libvintf.so`, full R DSO and FqInstance helper hashes are checked per ABI.
Original/R 57/44 missing-name sets must reproduce the pinned report. The
candidate's diagnostic SONAME remains `libvintf_backport_full.so`; this audit
does not treat it as an installed replacement of `libvintf.so`.

The original ZIP, all consumed vendor-cache metadata/marker/image, reconstructed
images, APEX payloads and extracted candidate files are rehashed after success
or failure. Mounts use `ro,noload,nodev,nosuid,noexec,loop`; the effective
read-only flags are checked in mountinfo. Cleanup unmounts every recorded view;
temporary trees are removed only after all mounts are gone. Input mismatch or
cleanup failure keeps `auditCompleted=false`. A cache miss, expired artifact or
unsupported ELF retains a bounded blocker and partial detailed evidence; there
is no latest-run, alternate-ROM or automatic cache repair fallback.

## Exact scan and evidence limits

The scan covers regular files in donor system `bin`, `xbin`, `sbin`, `lib`,
`lib64`, embedded product `bin/xbin/lib/lib64`, system_ext
`bin/xbin/lib/lib64`, product_services `bin/lib/lib64`, and `apex`. `bin/hw` is
included recursively. Packaged donor APEX payload `bin/lib/lib64` trees are
inspected separately. A regular root `/init` is inspected; its aliases are
recorded without following Android absolute symlinks into the host. Donor and
stock vayu vendor `bin/xbin/lib/lib64` trees are included, with roles kept
separate. Critical-name records report every observed donor `init`,
`hwservicemanager`, `checkvintf` and `check_vintf` ELF, or an empty observation.
An absent filename never proves an unused implementation.

Scope classification first requires ELF magic, a complete 52/64-byte header,
valid ELF class, little-endian encoding, identification/header version 1,
the matching declared ELF header size, and `ET_EXEC` or `ET_DYN`. Supported
class/machine pairs are explicit:

| Header machine | Required class | Scope |
| --- | --- | --- |
| `EM_ARM` (40) | ELF32 | Strict ARM consumer table parser and GNU cross-check |
| `EM_AARCH64` (183) | ELF64 | Strict ARM consumer table parser and GNU cross-check |
| `EM_HEXAGON` (164) | ELF32 | Explicit non-target firmware exclusion; header evidence only |
| Any other machine, wrong class/encoding/type/version/size, or truncated header | None | Fatal incomplete audit with bounded diagnostic evidence |

Scope never depends on an `rfsa` directory or `.so` suffix. ARM files under rfsa
still receive the full strict parser. The ARM parser itself also rejects
non-target machines. Unknown machines are not silently skipped. Malformed or
truncated ARM program/section/version tables remain fatal; the GLOBAL/WEAK,
reserved version-index, version-provider, and same-ABI candidate logic is
unchanged.

Each excluded file retains its exact role/path, size, hash, metadata, up to
64 initial bytes, numeric class/encoding/machine/type, classification reason,
and per-file header-evidence link. Full exclusion records are written to
`excluded-elfs.json.gz` on the runner after success or failure, and exclusion
progress events are also retained. A validated header does not validate DSP
tables or firmware behavior: excluded files never acquire ARM imports/exports,
never enter the ARM consumer/provider index, and never count as successful ARM
parses. `allElfCoverageComplete` and `nonTargetTablesAudited` remain false.

Tree records retain `observedElfFiles`, successfully parsed ARM `elfFiles`,
`excludedElfFiles`, `rejectedElfFiles`, and `status`. A failed tree preserves
earlier counts and omissions; it does not become a completed tree. On rejection,
the small report's `elfFailure` includes bounded raw header observations and the
failure phase, with full failure evidence kept on GitHub. Header observations
in a failure are not accepted classifications. `auditCompleted=true`, if later
reached, describes only the bounded static ARM audit, never all ELF coverage.

Every successfully parsed ARM32/ARM64 ELF keeps its exact hash and full GNU `readelf`
file/program-header, dynamic, dynsym and version-table output. A separate binary
table reader records GLOBAL and WEAK undefined rows, export binding/visibility,
type, size, version index/hidden/default bits, the version source (`verneed` or
`verdef`) and the verneed provider filename when present. Masked versym indices
0 and 1 are reserved local/global markers and bypass both version-provider
tables, even when a base VERDEF also has index 1. Their version name, provider,
and definition are null. Every index above 1 must resolve to exactly one unique
VERNEED or VERDEF row; unknown indices, duplicate records, and collisions fail
closed. This records static metadata and does not assert runtime binding.
It bounds section/string/symbol/chain references and cross-checks strong
name/version rows and exports against existing `symbolParser: 2`. The additional
schema is `closureParser: 1`; it does not rewrite old inventories. A static
ET_EXEC lacking dynsym, including a sectionless static executable with auditable
program headers, is recorded as lacking dynamic-symbol visibility; empty rows
never establish no import/caller use. A dynamic ELF missing required table
evidence fails closed.

Direct consumers are actual `DT_NEEDED libvintf.so` entries. Their undefined
requests are intersected with the exact same-ABI original provider and compared
with that one R candidate. Named versions must match; unversioned requests
require unversioned/default definitions. Another ABI, unrelated library or
transitive provider cannot cover a replacement's own export obligation. A
request whose verneed names another library is separately identified. Weak
requests remain weak; absence does not become a proven mandatory load failure.
FUNC definition lengths are evidence rather than equality tests. OBJECT/TLS
sizes must match when the request specifies a nonzero size; unknown data size,
NOTYPE and mismatched type remain explicit obligations. Equal sizes never
establish C++ object compatibility.

Non-direct consumer summaries retain VINTF namespace requests and possible
lookup imports with VINTF string hints. Compiler/template-only intersections
outside direct consumers remain in full per-ELF evidence. Exact demangled
requests are saved with the detailed consumer report. `dlsym`/`dlvsym`/`dlopen`/
`android_dlopen_ext` imports and bounded NUL-delimited VINTF string hints are
leads, not proven dynamic lookup targets. Computed names and alternative lookup
mechanisms remain unexcluded.

The two static graphs enumerate observed candidates in donor-control roles and
donor-system/stock-vayu-vendor/candidate roles, respectively. They track the
full R DSO and its separately pinned FqInstance helper transitively. Symbol
provider evidence is restricted to each object's reachable candidate graph;
verneed requests additionally retain their named library. Ambiguous and absent
same-ABI `DT_NEEDED` candidates are preserved. No Android namespace, load order,
interposition, APEX activation or symlink alias resolution is fabricated. Even
one static candidate is not a proven runtime binding. The mixed graph retains
the original Q provider explicitly and does not simulate replacement loading.

Bounds are 512 MiB per native file, 64 MiB per detailed readelf/parsed member,
40000 entries per declared subtree, depth 24, and 512 nodes per graph. Exceeding
a bound is an incomplete audit. Native code embedded in APKs, paths outside
declared trees, alias-only paths, inline field access and indirect virtual calls
are not established by this scan. `consumerCoverageComplete` stays false.

## Q caller contracts to compare with actual observations

Ten new small Q/R files are pinned by commit/tree/SHA-256 in
[`source-pins.json`](../compat/vintf-consumer-closure/source-pins.json).
The existing 21 frozen library-source pins are reused read-only. These are
upstream references, not proof of MIUI's exact compiler/source tree.

| Q source reference | Required boundary and R difference |
| --- | --- |
| [Framework JNI](https://android.googlesource.com/platform/frameworks/base/+/57bb140be9e48cf08acba131f7463e461777bb8e/core/jni/android_os_VintfObject.cpp), lines 62–94, 112–121, 137–166 | JNI consumes returned `shared_ptr<const HalManifest>`/matrix objects, converter globals and model/container references. Package-XML inputs and DISABLE_AVB_CHECK reach the static Q API. These contracts cannot be replaced with an unconditional status or R instance alias. |
| [hwservicemanager Vintf.cpp](https://android.googlesource.com/platform/system/hwservicemanager/+/2f6fdb3bd53ee11afc79d2d7bf59c03d40461f71/Vintf.cpp), lines 29–35, 57–63, 84–90 | Q returned manifests feed `getTransport` and `getInstances`; R calls `getHidlTransport` and changes iteration. Independently compiled Q clients and callback/ownership controls are needed. Actual ELF imports determine the concrete consumed subset. |
| [Q check_vintf.cpp](https://android.googlesource.com/platform/system/libvintf/+/b97e5e203e886abdad78f6589943262a3a4aa94a/check_vintf.cpp), lines 125–134, 225–229 | File-based manifest/matrix parsing and instance compatibility use full model objects and real error results. Presence/name/imports of the shipped executable are still an actual scan question. |
| [Q init build](https://android.googlesource.com/platform/system/core/+/5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7/init/Android.bp) | An upstream shared-library list cannot establish MIUI init's direct or transitive VINTF use. Both root and system init observations, static ELF visibility limits and actual needed edges remain explicit. |

Existing pinned Q/R library findings retain the changed HalGroup virtual
signature/slots, MatrixInstance's prepended format field, removed manifest
member and extended KernelInfo embedded in RuntimeInfo. Returned smart
pointers, containers, converter objects, destruction and possible Q-compiled
inline/virtual operations require independent ARM32/ARM64 ABI and lifetime
controls. Dynamic import name/type/size coverage cannot close those obligations.

## Reports and local validation

`vayu-a10-vintf-consumer-closure-reports` contains only the bounded JSON
conclusions (maximum 256 KiB) and summary. Full inventories, per-file
`readelf`/parsed ELF, demangled consumer requests, omitted entries, exclusions,
progress and transitive graphs stay in
`vayu-a10-vintf-consumer-closure-evidence` on GitHub.
ROMs, images and full native inventories must not be downloaded to the phone.
If conclusions grow beyond the cap, detailed source/results are moved to a
separate compressed evidence member and the small report links those fields.
The small report's `elfScope` retains aggregate ARM/exclusion counts, the
excluded machine count, and at most eight exclusion samples with the omitted
sample count and full-evidence filename. These fields are also produced after
an incomplete scan. The legacy `coverage.actualElfs` count refers only to ARM
files that passed parsing/cross-checking; firmware exclusions remain separate.

On a strict GNU import/export mismatch, `elfFailure.readelfComparison` now
records both complete set-difference counts, row/unique-key counts, and up to
four samples per side. Equality still uses the full exact name/version keys;
diagnostic previews cannot make unequal names or versions pass. Samples retain
128-byte name/version previews and full-value SHA-256/length/truncation markers,
the binary symbol's index/binding/type/size/visibility/section/version metadata,
and up to 512 bytes of the GNU row at that dynsym index or matching key. Rows
not represented in the frozen inventory are reported as diagnostic context,
including intentionally omitted weak undefined or hidden/internal definitions;
they do not acquire an exception. The structured comparison is capped at
24 KiB, and `<id>-readelf-comparison.json` at 64 KiB for bounded retrieval.
Full rejected binary tables are saved only on the runner as
`<id>-rejected-elf.json.gz`, with `readelfCrossCheckPassed=false` and
`acceptedIntoArmInventory=false`. The full GNU output remains separate there.
The original fatal message, rejected-file counts, and closed gates remain.

The header/binary parser, reserved version-index handling, GLOBAL/WEAK provider
and type/size obligations, and same-ABI candidate logic were unchanged by the
diagnostic revision. The
shared `scripts/native-audit.mjs` core remains read-only with SHA-256
`272b7b3499629d84038b00a4a260c47394a9346c78fbd1b5258ad67c8933c550`.
Q0 (`vintf-q-platform-build.mjs`) imports this module's `parseElf` and
`crossCheckReadelf`; the diagnostic-only source hash must be frozen and reviewed
for that shared dependency. The successful cross-check return and exact
name/version-set comparison remain the same. The regression's differing export
rows are synthetic and do not claim to reproduce `libdoc_photo.so`'s unknown
root cause.

The prepared version-label decoder is separate from the frozen
`symbolParser: 2` text inventory. Binary parsing adds only evidence fields:
symbol `nameOffset`/`stringTableSection`, VERDEF name offsets/string-table links,
dynsym count/table/string-table section identifiers, every raw dynamic-symbol
ordinal (including local rows), grouped VERNEED records, and version-table
counts/links. Existing names,
version maps, hidden/default bits, GLOBAL/WEAK imports, exports and provider
obligations remain intact. It does not remove version-label exports.

Only a defined, public DEFAULT GLOBAL ABS OBJECT of size zero, with a
nonreserved VERDEF index, name equal to its version, no hidden bit or parent
definitions, and the identical binary symbol/VERDEF name offset in the same
string table can be considered. The decoder then requires one complete GNU
dynsym table with matching ordinal/count and explicit grammar for every row,
a complete linked `.gnu.version` table, and complete linked `.gnu.version_d`
and `.gnu.version_r` sections whenever their raw binary tables exist. Section
presence and header counts must match the binary table inventory, including
base definitions and unused records. All VERDEF index/name/flags/parent groups
and all VERNEED index/name/provider/flags/record groups must agree with raw
observations. An absent GNU section cannot be supplied from the binary or from
the subset of versions referenced by symbols.

Every printed dynsym ordinal must match its raw name, value, size, type,
binding, visibility and section. Its independently printed versym index and
hidden bit must match the raw ordinal, and its suffix/default presentation and
need index annotation must agree with the complete GNU definition/need source.
These checks include weak and local rows; malformed rows cannot count as
coverage. The candidate itself needs a nonhidden GNU index/name and VERDEF
Rev 1, flags none, Cnt 1.
The GNU dynsym row itself must independently show zero value, zero size,
OBJECT/GLOBAL/DEFAULT/ABS and the same unsuffixed name. Only that GNU row's
comparison version is decoded from the independently printed GNU VERDEF name.
The full exact name/version equality check then runs normally.

Ordinary ABS objects, separate offsets for equal strings, hidden versions,
other types/sizes/bindings/visibility, reserved or ambiguous indices, mismatched
table links/counts, missing/truncated tables and genuine other name/version
differences receive no exception. Candidate decoding is bounded at 64 labels
per ELF. Accepted per-file evidence retains the GNU dynsym/versym/VERDEF proof
rows, named table links (including VERNEED when present), binary shared offset,
and complete-record/ordinal check counts; the bounded report records counts
and samples in `elfScope.gnuVersionLabelPresentation`. Failures retain a
`gnuVersionLabelEvidence` reason plus selected independent rows, alongside the
existing strict set-difference diagnostics and rejected binary evidence.

Q0 run `48097756829` was started with imported consumer source SHA-256
`305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d`; this owner
does not monitor, restart or change that run. The new module hash is a shared
dependency change for future Q0 builds: `parseElf` adds the raw fields above,
and `crossCheckReadelf` can decode only the independently proven presentation.
Its true/throw interface and all remaining exact checks remain. Q0's separate
export-surface/provider comparisons and raw version/type/size/default semantics
are untouched. A future Q0 result must be attributed to its actual frozen
imported source hash, not the concurrent older run.
The independent ashmem audit also imports these two functions. Its runtime
parser validation must use the reviewed frozen module hash as well; its own
closure/provider implementation is outside this correction.

The R1–R3 module SHA-256 is
`3b444bdc7a1550211858302013a3e6efd98750e197376ec2732693c662e5b980`.
Q0's approved historical parser pin remains
`305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d`;
its source-frozen retry may select that historical helper. The ashmem freeze
has a null execution hash and blocks lazy parser loading. Framework namespace
drafts also bind helper hashes. None of those importers or pins was edited or
adopted by this correction. The parent and each importer owner must review any
future selection of these fresh bytes and attribute actual results to the
selected hash. The `true`/throw interface and downstream raw
provider/version/type/size/ABI obligations remain unchanged.

Local focused tests construct small real ARM ELF table layouts and check
version-provider chains, malformed/truncated tables, reserved index 0/1
classification against a base VERDEF index 1, VERNEED indices 10/11 on both
ABIs, an unknown index above 11, a table collision, weak imports,
type/data-size distinctions, transitive ambiguity/reachability, static ET_EXEC,
symlink guards, integrity failure and rejection before local runtime writes.
Permission regressions require effective root only in the exact hosted
environment, retain an actual generated-directory `EACCES` as a fatal scan
error, and reject nonroot/phone CLI use before output or tool execution. Only
the tiny generated permission fixture has its mode restricted and restored.
An inherited-umask regression checks actual report/evidence permissions and
preservation of private temporary work mode.
The actual GNU readelf fixture cross-check is restricted to the exact
GitHub-hosted repository and Linux x64 environment before it probes any native
tool. Local runs skip it without invoking readelf. The workflow installs GNU
binutils first and sets
`VINTF_CONSUMER_REQUIRE_GNU_READELF=1`, making missing GNU tools a failed test.
The same required GNU test also checks independent file-header decoding of
small ELF32 machine-164 EXEC/DYN fixtures. The actual hosted scan independently
requires strict GNU-format comparisons for every parsed ARM ELF. Non-target
firmware tables are outside that check. No ELF is executed in these checks.

The initial frozen source passed 16 focused tests (15 pass and one explicit GNU
readelf skip) and the shared-workspace suite of 377 tests (370 pass, seven skips,
zero failures). That source was published and run as recorded above; its normal
runner scan failed and is not reclassified by this fix. Other owners' concurrent
drafts remain unchanged. All 10 new
Q/R caller sources and all 21 frozen library-source pins were fetched and
verified against their commit/tree/SHA-256 identities. No actual ROM image,
full inventory or binary artifact was downloaded locally. The later hosted runs
reached root tree inspection but still did not complete consumer closure.

Permission-fix checks on 2026-12-08: 20 focused tests, 19 pass, one explicit GNU
readelf skip, zero failures. The final shared-workspace run had 411 tests,
402 pass, eight skips and one unrelated failure: the concurrently drafted
`tests/relocated-namespace-audit.test.mjs` expected the not-yet-present
`.github/workflows/relocated-namespace-audit.yml`. Those files were left to their
owner. Syntax checks passed for the changed script and the workflow's sudo shell
block. Source pins are unchanged. The permission fix was subsequently dispatched
as recorded at the top, but did not reach image inspection. No ROM image was
inspected locally.

Reserved-index parser validation on 2026-12-08: `node --check
scripts/vintf-consumer-closure.mjs` passed. The focused file ran 24 tests: 23
passed, one GNU `readelf` fixture explicitly skipped because GNU `readelf` is
unavailable in this Termux environment, and zero failed. The full suite ran 423
tests: 415 passed, eight skipped, and zero failed. The workflow still requires
GNU `readelf` and runs the same strict cross-check on its hosted Linux runner.
That correction was subsequently published and advanced past the libc blocker
in run `48082071939`; complete consumer conclusions, runtime and packaging gates
remain unresolved.

Machine/type scope validation on 2026-12-08: the focused file ran 31 tests,
30 passed, one GNU `readelf` test explicitly skipped locally, and zero failed.
The required full shared-workspace command `node --test tests/*.test.mjs` ran
458 tests: 452 passed, six skipped, zero failed, with
`RELOCATED_NAMESPACE_AUDIT_INPUT=/data/data/com.termux/files/usr/tmp/opencode/vayu-relocated-small-reports-U3MEeP`
and
`LIBLP_AUDIT_SOURCE_REPORTS=/data/data/com.termux/files/usr/tmp/opencode/vayu-relocated-small-reports-U3MEeP/allocation`.
This workspace contains independent drafts; the full-suite result is not a
validation of a selected publication snapshot. Syntax checking passed. The ARM
table parser body after the header gate and all definition/consumer/closure
provider functions are byte-identical to the pre-correction source. The new
fixtures cover machine 164, malformed ARM files under rfsa, class/endian/type/
version/size errors, header/table truncation, failed-tree counts, bounded
exclusion summaries and cross-ABI candidate rejection. Actual GNU/ROM scope
observations were later recorded by run `48087991382` above. The historical
failed runs and all full-coverage/runtime/readiness gates remain unchanged by
fixture success.

Comparison-diagnostic validation on 2026-12-08: `node --check
scripts/vintf-consumer-closure.mjs` passed. The focused file ran 35 tests:
34 passed, one GNU test explicitly skipped locally, zero failed. The full
shared-workspace suite ran 532 tests: 524 passed, eight skipped, zero failed,
with the same `RELOCATED_NAMESPACE_AUDIT_INPUT` and `LIBLP_AUDIT_SOURCE_REPORTS`
fixture paths recorded above. Independent drafts are included in that workspace
result; it does not validate a selected publication snapshot or native build.
New regressions cover two-sided export differences on both ARM ABIs, full-value
comparison beyond preview limits, strong import and unsupported-row rejection,
weak/type/size preservation, bounded comparison output, and retention of rejected
binary tables without accepted-inventory entries. These are synthetic controls
for the proven diagnostic gap. Actual GNU/ROM execution of this source remains
pending, and the `libdoc_photo.so` root cause remains unproved.

Historical predecessor version-label decoder validation on 2026-12-08:
focused tests ran 41 cases,
40 passed, one mandatory-hosted GNU test explicitly skipped locally, zero
failed. The GNU test now generates both ARM ABIs with shared and separate name
offsets: real GNU must suppress the suffix only in the shared-offset case,
print independent versym/VERDEF evidence, pass the decoder, and reject removed
or altered tables. No local package installation or native binary read was used.
Synthetic regressions also cover missing/duplicate/truncated tables, wrong
links/counts/ordinals, reserved/unknown/hidden/colliding versions, separate
offsets, ordinary ABS objects, type/size/binding/visibility lookalikes, and
genuine other import/export mismatches. The raw binary parser retains all
existing name/version/provider data; the added offsets do not change provider
selection or ABI boundaries.

That predecessor's required full shared-workspace suite, with the same two
small-report fixture environment paths recorded above, ran 634 tests:
619 passed, 14 skipped and
one independent ashmem draft test failed. At
`tests/ashmem-implementation-audit.test.mjs:138`, the callback returned
`provider.so` for the separate `missing.so` request, so its own `auditClosure`
threw `Provider ABI/SONAME differs` before reaching the expected `/bound/`
error. That test uses synthetic objects and its own closure implementation;
it does not call `parseElf` or `crossCheckReadelf` on this path. The ashmem
files were left to their owner. This workspace result includes independent
drafts and is not a selected-publication or native-validation result.
Syntax checking passed. The later independent review rejected those frozen
decoder bytes for R1–R3 despite the focused result. Actual GNU fixture
execution, actual binary offsets
and GNU version-table proof for `libdoc_photo.so`, and any complete consumer
audit remain pending parent review and hosted execution. The historical
failed runs remain failures; all coverage/readiness/runtime/boot gates stay
false.

R1–R3 validation on 2026-12-09: syntax checks passed, and one focused JS suite
ran 44 tests: 43 passed, zero failed and one actual GNU test skipped by the
hosted-only gate. Production regressions cover base and unused version records,
parent/auxiliary grouping, providers/flags, malformed weak/local rows, every
ordinal's raw fields and version source, and hidden/default suffix associations.
The mandatory hosted GNU test includes both ARM ABIs, shared versus separate
name offsets, complete unused/grouped needs and parented definitions, and
removed/altered table and noncandidate-row controls. It has not run on GitHub
for these corrected bytes.

The independent review's unchanged 24-call script and original fixture bytes
were replayed through new temporary loaders. The corrected module rejected all
18 negatives and retained all six positives across ARM32/ARM64, with zero
unexpected results and unchanged raw parsed metadata. Rejected-module controls
before and after reproduced the original result bytes exactly: 12 incorrect
acceptances, zero incorrect rejections. A separate 16-case in-memory comparison
against published parser `305f253d…763d3d` found all pre-existing parsed fields
unchanged after removing only newly added evidence keys. The machine/header
scope and full definition/consumer/closure/provider function block remain
byte-identical to that published source. These are source-fixture checks; no
native build, real GNU invocation, actual ELF download or ROM acceptance occurred.

The single final shared-workspace `node --test tests/*.test.mjs` run used the
same two small-report fixture environment paths above and reported 772 tests:
714 passed, 56 skipped and two failures in unowned drafts. The failure at
`tests/hal-power-adapter-output.test.mjs:104` reaches its helper at line 23,
which parses deliberately retained `corrupt bytes` as JSON and throws a
SyntaxError. The failure at `tests/stock-liblp-geometry-audit.test.mjs:132`
injects a TypeError without a transient error code; its transport classifier
returns `TRANSPORT_UNCLASSIFIED` instead of retrying. Neither path calls the
consumer parser/cross-check. Their source files were not edited, and the full
suite was not repeated. All 279 recorded source/configuration file hashes were
unchanged during that run; the consumer module and tests matched the focused
and replayed bytes. This shared workspace includes independent drafts and is
not the parent's selected publication snapshot. The subsequent document-only
update records those results.

Fresh independent review and any later hosted run must still require the full
independent GNU evidence, strict rehash of all 15 source inputs and successful
mount cleanup. Complete rejected native tables remain only on GitHub. The
48129366223 report supplies candidate 280's binary string-name offset
association and GNU version rows, but not its full table-section file offsets.
The row-1 raw/GNU fields, its cause, any accepted-file result and complete
consumer coverage remain unproved. Runs `48129366223` and `48097646131` remain
failures.

The active integrator/publisher/dispatcher is recorded in the workspace
continuity registry and owns any future selection, publication or dispatch after
review. This correction changes only `scripts/vintf-consumer-closure.mjs`, its
test file, and this document. The
workflow already enforces GNU fixtures and needs no change. Existing
VINTF/backport files and shared plan/handoff files remain outside this owner's
scope. All full VINTF, FCM5, framework/HAL, namespace,
package, flash, boot and device-test gates remain false. No ROM init, phone
driver, partition write, current SELinux change or reboot is involved.


Koreksi setelah c5: validated ARM ET_REL kini dicatat sebagai exclusion non-runtime dengan abi=null, terpisah dari Hexagon non-target. Sections tidak diparse dan modul tidak masuk consumer/provider index. Header malformed/unknown type/machine tetap fatal. Script selected SHA-256 ae5aa63877f0b0ec34d42e8ccf3bc602befc543fca6ec80be0ab3d9b9e90ca0e; source review bukan bukti audit ELF aktual selesai.
