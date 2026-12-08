# Q0: unchanged Q full libvintf platform baseline

Status: **first hosted Q0 baseline failed; harness corrections are prepared and
unexecuted**. This implements Q0 from [the adaptation design](vintf-q-source-adaptation.md).
There are no AIDL semantic patches, public model changes, symbol aliases,
replacement stubs or additional R translation units. The parent session owns
review, publishing, dispatch and recording completed run IDs.

The original donor `libandroid_runtime.so` requires Q's real static
`VintfObject::CheckCompatibility(vector<string> const&, string*, CheckFlags::Type)`.
The historical full-R missing donor export-name counts remain **57 ARM32 / 44
ARM64**, from runs 48041621348 / 48050021883. This diagnostic does not recompute
those R counts. Consumer run 48082071939 at
`343041294dfae8939e2269fcff291c3ce51e4b9b` passed the preceding libc version fix
and failed at non-ARM RFSA classification. Its follow-up belongs to another
worker; Q0 does not establish new consumer counts.

## Actual baseline 48097756829 and bounded diagnosis

The unique [Q0 run 48097756829](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097756829)
at `093186305049a5e0b0b369f49e9c137d76372330` completed **failure**. Its small
`vintf-q-platform-build.json` is 98,442 bytes, SHA-256
`2c008eb9d16f70088bce178dc66c1e702a01d0fe53f035a78a39558727304996`.
The original report is preserved; no result has been rewritten as success.

| Actual observation | ARM32 | ARM64 |
| --- | --- | --- |
| Unchanged Q target units compiled/linked | 22/22 | 22/22 |
| Complete donor / rebuilt dynamic export rows | 730 / 1,333 | 711 / 1,327 |
| Missing donor export names | 24 | 11 |
| Additional rebuilt export rows | 627 | 627 |
| Public package controls, donor and Q | 13/13 each; full diagnostics identical | 13/13 each; full diagnostics identical |
| Injected original Q-header controls | 31/33 | 31/33 |
| Unresolved weak imports, donor / rebuild | 9 / 9 | 0 / 1 |

Both original static APIs, all strong dependency audits, the locale controls,
independent original-header selection and compiler layout evidence passed.
All 768 input records were unchanged and source integrity passed. Those are
partial diagnostic results: exact export surface and the injected control gate
failed. Weak import resolution and actual provider binding remain separate.

Read-only investigation fetched only exact selected ZIP members from evidence
artifact `16186030575` (22,816,527-byte archive), with exact HTTP ranges, ZIP
size/CRC checks, per-member SHA-256 and caps. Native commands and the two
execution logs were checked independently of the small report; decoded
comparison records were filtered in memory. No ELF, ROM, image, complete native
inventory or whole evidence artifact was saved locally. The retained filtered
evidence is 103,244 bytes, SHA-256
`cd35e7c5a63457459c212df601cb475f1d733a867d35267cb48937e36a86e847`.
The old opaque model boolean cannot identify every failed internal predicate.

Two source-backed harness corrections retain all 33 top-level controls:

- `replace-framework-manifest` returned compatibility status 0, but the harness
  prohibited every fetch of `/system/etc/vintf/manifest.xml`. Q
  `VintfObject.cpp:403–423` scans all entries in the shared VINTF directory while
  finding framework matrices and ignores manifest XML after its matrix parse
  fails. The actual trace has precisely this list→manifest-probe→matrix sequence.
  The new control checks that sequence explicitly and uses incompatible
  immutable on-disk framework XML. Supplying the package framework must still
  pass; omitting it against the same snapshot must return real incompatibility.
  This tests role selection despite a legitimate discovery read.
- `models-converters-halgroup` reused an already populated `HalManifest` for
  successive positive converter calls. Pinned Q `parse_xml.cpp:1031–1036` adds
  parsed HALs to the destination without clearing it; `HalManifest.cpp:41–62`
  rejects repeated package/major versions. Positive converter entry points now
  each parse into a fresh Q output. The former populated-output parse is retained
  as an explicit duplicate-rejection control with its real error text. All 21
  model subcases now report results and diagnostics independently, avoiding
  composite short-circuiting. No corrected native result is claimed yet.

Client marker schema 2 requires every detailed subcase; a passing composite
boolean alone cannot pass the revised verifier. Status expectations, public
package behavior, lifetime/virtual obligations and exact donor ABI gate remain.

The export records classify all missing symbols as `FUNC`, default-visible and
unversioned. ARM32 has ten `WEAK` functions (eight libc++ instantiations and two
Q `multilineIndent` instantiations), plus fourteen `GLOBAL` ARM memory/division
runtime functions. ARM64 has eleven `WEAK` functions (nine libc++ and two Q
`multilineIndent` instantiations). All 627 extras per ABI are weak/default-visible
and unversioned: 624 functions and three `std::__function` lambda vtable objects
of 36 bytes on ARM32 / 72 bytes on ARM64. The vtables correspond by mangled name
to Q's two `HalGroup::forEachInstanceOfInterface` callbacks and the manifest HAL
serializer callback. No matched donor row had a version, binding, visibility,
kind or data-size mismatch. This does not establish donor object-layout equality.

The recorded compiler is NDK r30 clang 21, compiler SHA-256
`ad535f0b6fc303edba958b51636169ff0291c6e36463236c99ff8abcaa34247c`.
Actual commands use `-O2`, `-fno-lto`, original Q headers, strict linking and all
22 objects; no visibility-hiding option was passed explicitly. Pinned Q source
declares the observed converter/templates, but the donor's complete source,
compiler profile and implicit linker choices are unmeasured. The next hosted
build records clang's `-###` link expansion without changing link flags. Neither
templates nor runtime exports are dismissed as incidental; no visibility script,
template pruning, alias or export subset is introduced to hide these gaps.

The Q platform build profile also differs from this diagnostic. The immutable
[Soong reference](https://android.googlesource.com/platform/build/soong/+/8fa121dc8905d109dc9461c7810c8d70449132f8/cc/config/global.go)
for `android-10.0.0_r1` selects clang `r353983c` / 9.0.3 (lines 123–126),
`-ffunction-sections` / `-fdata-sections` (56–57),
`-fvisibility-inlines-hidden` (74–76), and named GCC archive exclusions (86–87).
Its [compiler](https://android.googlesource.com/platform/build/soong/+/8fa121dc8905d109dc9461c7810c8d70449132f8/cc/compiler.go#378)
applies the device C++ flags and defaults to `gnu++17`; its shared-library path
selects platform CRT objects and section garbage collection. These are source
references, not measured MIUI commands. In particular, current explicit arguments
cannot identify the archive/member provenance of the 14 missing ARM runtime
exports or prove why weak functions and callback vtables differ. Compiler
identity, effective visibility/optimization flags, CRT/builtins selection and
per-symbol source emission remain specific unmet obligations. No referenced
visibility or linker flag has been applied to reduce the observed export counts.
The review bundle retains hashes of these small reference sources. The revised
small report also retains competing rebuilt definitions, raw version index and
hidden/default state, and separate data-size groups for future mismatches.

## Inputs and unchanged source

[The pin file](../compat/vintf-q-platform-build/source-pins.json) fixes AOSP Q
libvintf to commit `b97e5e203e886abdad78f6589943262a3a4aa94a`, tree
`6fe4e505c9b03965593319125eba9c7d8ac9bb8b`. It hashes all 22 target translation
units, all 43 public headers, both root headers and `Android.bp`: **68 files /
322,369 bytes**. The small source bytes were verified locally. Full source
checkouts and native work occur only on the hosted runner.

The builder verifies the actual pinned `Android.bp` common list of 21 sources
and its Android `RuntimeInfo-target.cpp`, and compiles every unit. Both
`RuntimeInfo.cpp` and the original `VintfObject.cpp` / `VintfObjectAfterUpdate.h`
algorithm are retained. Failed translation units are recorded, the remaining
units are attempted, and linking is forbidden if any unit failed. No parser
projection or selective-source fallback exists.

The other five source pins supply original Q headers for system/core, HIDL,
tinyxml2, SELinux and libc++. Sources have exact Git commit/tree and anchor
checks, followed by final Git cleanliness and hash checks. The client receives
a separate verified copy of the original Q headers, compiles without LTO and
must have no dependency on the library's source/header directory.

Imported parser/helper files and their loaded pin JSON are explicitly frozen to
the reviewed published commit in `localModulePins`. The consumer parser hash
used by the failed run is
`305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d`.
Q0 verifies these inputs before dynamically loading its ELF parser. A changed
consumer draft blocks native work pending explicit parent review of the new
hash; this task does not edit that independently owned module or silently adopt
its concurrent ABS-version-label fix. The Q source/library pins are unchanged.

The successor review observed consumer draft hash
`1abb5606839d935c750ca1a596ae9f3870b5ae73025c8cfef6fbfb5e61aea60e`,
from conditional GNU version-label freeze `7GzmQY` (manifest SHA-256
`e929e4f5f39fb4f8ca662d3d623e6f4409adc574f3f4fd9c628d882f699a129a`).
That hash differs from the reviewed run pin above, so the prepared Q0 guard
blocks this shared draft before native work. Its independent semantics review
and any actual `libdoc_photo.so` acceptance belong to the parent/consumer owner.
Local JavaScript results do not authorize replacing that module pin.

That `7GzmQY` observation is historical and was rejected by independent review;
it is not an approved helper. For this diagnostic, the parent can select the
unchanged historical helper instead. Independent Q0 review verified all ten
`localModulePins` inputs in `vayu-reviewed-batch-mWwyGu` against their pinned
hashes. The parent identifies remote baseline
`027353f6d99f5cd766da32e086089f98c7580122` as containing those historical bytes.
Selecting them needs no pin change or wait for the separate decoder correction.
The runtime hash gate remains mandatory; any future helper upgrade requires
fresh importer review. The parent owns exact selected-snapshot validation.

The established toolchain remains NDK **30.0.16248370**, Android **API 29**,
Q libc++ **`std::__1`**, and the original donor `libc++.so`. The existing locale
fallback guard is `_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H`; the dedicated
locale control requires declarations for every skipped fallback function and
executes stream, locale, narrow/wide character, collation and time controls
against donor bionic. It adds no implementations.

Only existing `.compat-input` and `.vintf-input` caches are restored. Their
existing verification helpers are called as imports, without changing them.
Cache manifests must match fixed `roms.json`; both donor libvintf ELF hashes
are also pinned. There is no ROM archive download, mount, image extraction,
installation or output image in this workflow.

## Baseline gates

| Evidence | Required behavior |
| --- | --- |
| Complete build | All original 22 target units for ARM32 and ARM64; strict undefined-symbol link checks; original `libvintf.so` SONAME in a separate diagnostic directory. |
| Entire donor export surface | Match every dynamic donor row to one rebuilt row, including weak/data/TLS/vtable exports: name, version/default/hidden state, binding, visibility, kind and data size. Multiplicity, missing rows and additional rows block exact-surface acceptance. Preserve function sizes as observations without requiring identical machine code. |
| Dependencies | Inspect actual ELF tables and cross-check corrected `symbolParser: 2` readelf results. Keep ABIs separate. Check each requester's own transitive closure and declared version provider, with a single actual donor provider per SONAME. Strong gaps block; unresolved weak imports remain reported. |
| Public Q client | One independently Q-compiled object is linked separately to donor and rebuild. Its 13 original static package-API controls must pass and agree on status and complete error text. No AOSP private-layout injection is attempted against MIUI. |
| Injected Q client | 33 controls call the actual static API with immutable owned XML/filesystem/property/runtime inputs through existing Q test seams. Missing roles, wrong HALs, bad runtime information and malformed packages must produce real failures. |
| Layout evidence | Record compiler field/base offsets and emitted vtable slots, plus native sizes/alignments. Exercise both old `HalGroup` virtual signatures, every Q converter virtual entry point, callback copies/early termination, model copy/move/assignment/container stride, nested kernel optionals, inline destruction, runtime overrides/cache flags and old shared-snapshot release. |
| Integrity | Record before/after hashes of cache manifests and every listed input, pinned source anchors, copied client headers, local implementation/dependency scripts and selected toolchain files; check these again in failure paths. |

Independent review withheld source approval of freeze `qAY1Kr` for Q0-R1:
the historical comparator let several donor rows reuse one matching rebuilt row,
and donor set membership hid rebuilt duplicates. The revised comparator uses a
strict multiset: each rebuilt row can satisfy one donor row and every unconsumed
rebuilt row remains additional. An exhausted otherwise identical definition is
reported as `export-row-multiplicity-differs`. Equal multisets may pass even
when reordered; equal total counts with different identity counts must fail.
Function code sizes remain observations, while `OBJECT`, `TLS` and `COMMON`
sizes remain identity obligations. The complete evidence retains every raw row,
every competing definition and the chosen rebuilt row index; no rows are
deduplicated or normalized away. The prior frozen comparator remains a historical
reference and did not enforce multiplicity.

The public package controls use four compatible roles and genuinely incompatible
HAL pairs. They also exercise all four duplicate slots, malformed first/later
XML, wrong schema/type, null error and prefilled error append behavior. The
injected controls add empty-vector fallback, each single replacement with read
instrumentation, missing files, DEFAULT/all/zero/runtime/AVB/kernel flags, real
kernel config/AVB/policy rejection, runtime-fetch failure, virtual calls and
lifetime controls. A separate Q HIDL `SIZE_MAX` control observes the actual
donor provider's sentinel support without adding the R helper.

Q0 preserves Q's original supplied-kernel behavior. These fixtures use legacy
Q kernel data; they do not validate R level-only kernel handling, source FCM or
FCM5. No representable AIDL semantics are implemented in this baseline.

## Execution and review

[The manual hosted workflow](../.github/workflows/vintf-q-platform-build.yml)
checks the exact repository ID, GitHub-hosted Linux/x64 environment and
canonical workspace before checkout/setup, then repeats the script guard
before cache or native access. Direct local execution refuses before creating
outputs. Ordinary native build/control failures produce reports and nonzero
exit status. Setup failures use the same report/integrity finalizer; guard
refusals deliberately perform no output writes.

Operational errors also block the baseline, including a failed progress write
after both ABI rows completed. Final integrity/source checks and evidence writes
are attempted independently. Report and summary rendering uses the final state;
if either write fails, both are retried once with a blocked result, including
when a write persisted success bytes before throwing. Exhausted writes trigger
individual stale-file removal attempts and bounded diagnostics. Removal or
diagnostic failures cannot suppress the other output or restore a passing exit
status. The workflow publishes the retained summary file after finalization.

The workflow saves small reports separately from complete export/ELF evidence,
compiler layout logs, command logs and diagnostic binaries. Keep native files,
full source trees and complete inventories on GitHub. Review only the bounded
`vintf-q-platform-build-reports` artifact locally. The summary and main JSON
retain all closed gates even if `baselinePassed` becomes true. There is no
automatic follow-on source adaptation.

Local JavaScript checks exercise runner refusal, source-list enforcement,
complete ABI comparison, reachable dependency/version checks, fail-closed
native result parsing, failure-path integrity and gate evaluation. They do
not compile or execute Android code. Setting `VINTF_Q0_ACTUAL_REPORT` to the
existing small report additionally verifies its exact hash, 22-unit builds,
31/33 failures, public diagnostic equality and closed gates. Historical schema-1
observations cannot satisfy the new detailed controls. A few regressions inject final file-output
boundaries into the same production finalizer to cover existing operational
errors, write-then-throw recovery, final check/evidence failures and exhausted
writes/removal diagnostics. The corrected harness, detailed export reporting,
reviewed module-pin guard and link-driver diagnostic remain unexecuted on hosted
inputs until the parent reviews the exact snapshot and dispatches. The failed
first baseline remains the only actual Q0 native result.

An AOSP Q rebuild is **not automatically Xiaomi's exact ABI**. Full donor
layout/inline-access/vtable evidence, expanded consumer coverage and real
namespace/provider selection remain unresolved. So do the public extended-state
contract, kernel FCM5, complete VINTF/framework/HAL integration and boot. All
ROM readiness, installation, partition-write and device-test gates stay false.
