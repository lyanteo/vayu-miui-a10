# Lights HAL HIDL 2.0 to AIDL V1 adapter

Status: **API30 objects, real-library linking and strict static dependency audits
passed for both ABIs in run 48061397603. No service was executed**. The focused
manual workflow checks pinned source, compiles the real translation core for
host tests, cross-compiles the actual Android wrapper/service and official
generated AIDL source for ARM32/ARM64, then attempts a real-library link from
existing runner caches. The source changes described below provide tighter
provider selection and static-link evidence. The parent remains the sole
publisher and dispatcher.

Actual follow-up
[48061397603](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061397603)
on `d5c602e630efff63b2f266ca232fb6f64e4d8115` passed the selected provider,
static-input and final ELF audits for both ABIs. The 53 source pins, original
API29 rejection and API29/API30 ARM64 default-versus-baseline atomic controls
all passed. Default controls retained the weak `memfd_create` rejection;
baseline and real service ELF contain no CPU-probe or outlined-helper import.
The ARM64 object-only `__dso_handle` reference is bound to the exact API29 CRT
and final definition. Both final dependency graphs have zero missing edges and
zero strong symbol gaps.

The report SHA-256 is
`f3e23eb89766d26a24d3ec5ab94ef2c72a1e6c8e8989367dfad24573696f40f7`;
cross-build JSON SHA-256 is
`cb3651f3d2c92cb603f889c557e5dd06747c9ee0fcb120f9540cd41e071f3e8b`.
Built ARM32/ARM64 executables are 430,712/459,968 bytes, SHA-256
`513834d195ea9809f8460ffcb52b025c26228670c1f0e54b7a994b46181ec98d` /
`46db9fc85f6e3014d2d24a8184a5cac3844e8304b0fe6298037676c4b6343cf9`.
They were never run. Registration, IPC, framework behavior, actual ROM
namespaces/SELinux, hardware and boot remain untested. Historical results below
retain their original failures and source-review status at that time.

## Selected configuration and native evidence

The small configuration report copied from run `47858948335` contains:

* vayu `android.hardware.lights-qti.xml`: AIDL
  `android.hardware.light.ILights/default`.
* Selected raphael Q donor vendor manifest: HIDL `android.hardware.light@2.0`,
  `ILight/default`, transported over hwbinder.
* Donor `compatibility_matrix.4.xml`: the HIDL 2.0 `ILight/default` entry is
  optional. This is not a compatibility proof for the port.

Full input checksums (configuration report source files):

* vayu lights fragment, 171 bytes, SHA-256
  `570ac710477a2e70c8c983e4eea18ddd398907af0502ac95557f4293e9f85cc9`.
* donor system `compatibility_matrix.4.xml`, 113177 bytes, SHA-256
  `84f47c4c87e99d08172a83c07fb9148b30ab971377dd09e6b6d84cf40b4e6c31`.
* donor vendor `manifest.xml`, 35711 bytes, SHA-256
  `196e006f2eecabb374dd809b771ab6747263fd2a89f05463e60d9ffa7fc22128`.

Only the relevant XML excerpts are checked into
`tests/hal-light-adapter-fixtures/`; hashes of the report excerpts (excluding the
added final newline on two XML excerpts) are tested against the extracted bytes.
The complete manifests remain source reports.

The small native-inventory JSON from run `47820846419` has SHA-256
`7c21a6180ea4ffcc7d81eca00fcb3990f0b9ec5cb48b80f9e8d40106db32e2f3`.
It identifies the vayu AIDL service at
`/vendor/bin/hw/android.hardware.lights-service.qti` as ELF64 machine 183,
with direct dependencies `libbase.so`, `liblog.so`, `libhardware.so`,
`libbinder_ndk.so`, `android.hardware.light-V1-ndk_platform.so`, libc++,
libc, libm and libdl; the report records 53 strong imports and 7 exported
symbols. The corrected dependency review from run `47858948335` separately records
`AIBinder_markVintfStability@LIBBINDER_NDK30`; the old donor Binder NDK
provider did not satisfy it in the historical review. This compact inventory
does **not** contain the service ELF bytes, a binary SHA-256, or a loaded
namespace. We did not download the ELF or claim that its NDK dependency runs in
the proposed ROM.

## Pinned source contracts

`scripts/hal-light-adapter-runner.mjs` verifies the Gitiles commit/tree and
SHA-256 of every source/header below on each workflow run. Files are fetched
individually; no whole AOSP tree is cloned.

| Source | Repository revision | File SHA-256 |
| --- | --- | --- |
| HIDL `ILight` contract | `hardware/interfaces` Q `android-10.0.0_r1`, commit `4dd458dab6c7a29fc5394fd20b1e7931a3caabec` | `d4ed2f0e14f9e914d0b1275d2e0363192fe30aca9059c84edb5fad15995f9ec4` |
| HIDL types, status and modes | same Q revision | `d9584bfcaedd6e62cf337881748246b23e36cbc2bc3aa84c01b6a1e622061400` |
| AOSP HIDL default implementation | same Q revision | `5af45ffbc9d89edf92a2bdbe8c7600772d7cbe928f70596736d75c4ffb882119` |
| AIDL V1 `ILights` source and immutable snapshots: `ILights`, `HwLight`, `HwLightState`, `LightType`, `FlashMode`, `BrightnessMode` | `hardware/interfaces` R `android-11.0.0_r1`, commit `3fe3ba022e4da87110ca194b3ce6ad03f3c86e23` | `ILights.aidl`: `a5895a298c15daea6f64080432b903e8274f6935d3afa1816b7f101499ed6e05`; immutable `ILights.aidl` snapshot: `83ea88f6dddeffdd6140367c80c57943ef130a32fb052cbf41068d045379d002`; remaining snapshot files verified individually by the workflow. |
| R AOSP sample AIDL service | same R revision | `10093af7061bab352f07271a5e51aac7a02eadf0b6a88cc357f208613466888e` |
| Framework R `LightsService` AIDL enumeration and client behavior | `frameworks/base` R `android-11.0.0_r1`, commit `34a1b9c951c38537ab96b69bc308f6e0884823f5` | `ea3bc9ac3402908ca1f2fc437ab5d23c8f3fc0434924f187eb51fe31f49480b1` |
| Binder NDK status, remote/lifetime, manager API and exported include paths | `frameworks/native` R `android-11.0.0_r1`, commit `b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7` | `binder_ibinder.h`: `d42c9c0295d47a95d51b4e2b3ca34d06f21a58d3ec0fef1a71593580841f1b2f`; `binder_status.h`: `6f56a5f5b3755d5d10b8bc359efa5808cc2356d68f71bde5d195dec8c43e5f6e`; platform `binder_manager.h`: `210d1818d23316c4019dbbd23276659ce7964e19c5a590fee807f91f91f31698`; `libs/binder/ndk/Android.bp` exports both `include_ndk` and `include_platform` (`5bd34a9613e35db86e73d142079906aff73c40d9a18ab787391cda610bc12b95`). |
| Actual generated HIDL 2.0 and stable AIDL V1 C++/NDK headers | Android VNDK snapshot `prebuilts/vndk/v30` commit `5f9884aa352825291757dfd6694b874ad8c1805e`, tree `b4003df94aa31ffc53655ff075857b3486b9ff3d` | HIDL `ILight.h`: `b70f1835609d5cb145ec63090e8fa14e0eca7d55855451d833cfcca96028c9e7`; HIDL `types.h`: `d2f9726c781c0f8873947c306588d4f33cb929004ec7bb06366a4586210bae53`; generated AIDL `ILights.h`: `4a094d2ec930cfc1d8cdabd3fe121136b2f9890518ccde183e48e2e279420518`; remaining used AIDL headers individually pinned by the runner. |
| Actual generated AIDL implementation sources `ILights.cpp`, `HwLight.cpp`, `HwLightState.cpp` | same immutable VNDK snapshot; compiled independently from the wrapper | `2e4f9f5c6f9c414cda19cc63e9e945bfeb8ace711c8f477709370c5baef1a29a`, `8f3e9857825b2785324f9194a61aa7d209ebd48968318aa7bc1f15fa91dc4c22`, `c797228728db2417224ded0869556b5d3c0e71fa1fbb00289a3299d866d74049` |
| Q platform libc++ headers | `external/libcxx` Q commit `ac104f5121944a74aa012b04a3c3085e5ecc8bbf`, tree `58d881cb3fb230b155147b28c9bc5433ddea988d` | `include/__config`: `c018596a3ff290c79fd865a57d390c6712506bfab49cf7d21e2b3393d25d0699`; locale anchor SHA-256 values are pinned in `qCxx.anchors` in the cross-builder. |
| Compiler-runtime base source and weak API probe | `toolchain/llvm-project` commit `d8003a456d14a3deb8054cdaa529ffbf02d9b262`, tree `e4af973fdec66e0ca51072c68b1a85a1b24297e0` | `cpu_model/aarch64.c`: `e5c16b41ddbf8b0da87db3b82c115babc4fa7aff60b88f734a561b80f04cdf88`; `cpu_model/aarch64/fmv/android.inc`: `99c4caf6f602aa55d082e4b0b835744e0d9f748df08ec67abebbee851dc6a349`; LSE detection and helper assembly are separately pinned in `compilerRt.anchors`. These describe the compiler base, while shipped archive bytes require independent verification. |
| R private loader proxy source and export map | `bionic` R commit `050b1b17b292418ca009ff0e07f25d1c036db246`, tree `de02337da2f7c450ad3fa0de8f565a44458f901f` | `libdl/libdl_android.cpp`: `6df5e2d66d6592789c95bd4cfdb2b447bcee0fd7e03f2722716b6efffd59f5f6`; `libdl/libdl_android.map.txt`: `2b6b800363d2520469899a7e6fc67b7e493abc0725c97892f6f1ebe08ef249d9`. |

The AOSP R **sample** service is deliberately not used as a working HAL:
`Lights.cpp` returns `EX_UNSUPPORTED_OPERATION` for every set and reports no
lights. The candidate instead wraps the actual declared vayu AIDL service. The
AOSP Q default source shows the legacy integer status mapping, light type names
and per-type device arrangement; the HIDL header pins the actual method
signatures. Static assertions in `android.cpp` bind type, status, flash and
brightness values to both selected generated interface sets. Android 11 adds
`MICROPHONE = 8`, while Q HIDL `Type::COUNT = 8`; the new type cannot be
represented and is intentionally omitted from the legacy enumeration.

## Adapter behavior

`compat/hal-light-adapter/core.cpp` is production translation logic, not a
stand-in for Binder:

* Keeps each AIDL `HwLight.id` separate from logical `type` and `ordinal`.
  Duplicate IDs reject the inventory before any write. Unknown AIDL-only light
  types are omitted. Supported HIDL types are unique and sorted by type.
* A HIDL `setLight(type, state)` has no AIDL ID or ordinal argument. Its
  explicit policy is to write the same state to **every** enumerated AIDL ID of
  that type, ordered by ascending ordinal and then ID. It never treats an ID as
  a type or silently selects just one of multiple same-type lights.
* HIDL/AIDL flash modes, brightness modes and the eight legacy type ordinals
  are statically checked. ARGB color bits are preserved when AIDL's signed
  `int32` field is populated. Invalid flash/brightness enum values are rejected
  before service calls.
* HIDL `LIGHT_NOT_SUPPORTED` is returned if the requested type has no IDs.
  AIDL `EX_UNSUPPORTED_OPERATION` is specified for an invalid ID and maps to
  `LIGHT_NOT_SUPPORTED`, never to `BRIGHTNESS_NOT_SUPPORTED`. AIDL V1 reports no
  per-feature brightness rejection result; vendor best-effort feature behavior
  cannot be translated into a fabricated HIDL status. Other service/transport
  failures map to `UNKNOWN`, and discovery errors become a failed HIDL
  transaction rather than a healthy, empty list.
* A multi-ID write is not atomic. On failure, the result/log retains the
  applied count and failed ID; there is no speculative rollback. A dead or
  failed proxy/catalog is discarded and the **next caller request** reconnects
  and re-enumerates. A strong generated proxy is owned across each call;
  `isAlive()` and actual transaction status detect death without a raw,
  potentially stale death-recipient cookie. No uncertain write is automatically
  replayed.
* Startup waits for a remote AIDL `ILights/default` and a successful inventory
  before registering HIDL `ILight/default`. It rejects local-only service
  objects and does not report success when the AIDL service is absent.

The prepared host controls compile and call the **same core** used by the Android wrapper
with a stateful fake `Backend` and `Connector`. They exercise ID/ordinal and
multiple-light behavior, error propagation, partial writes, failed discovery,
duplicate IDs, reconnect/lifetime and color bit preservation. They do not
provide Binder, generated proxy behavior, service-manager lookups or HIDL
transport; the test asserts that boundary explicitly.

## Concrete runner build and remaining gates

`compat/hal-light-adapter/Android.bp` declares the real Android service
dependencies: generated
`android.hardware.light@2.0`, generated stable
`android.hardware.light-V1-ndk_platform`, Binder NDK, HIDL base and native
utilities. Init and VINTF fragments are source candidates under the same owned
prefix. The runtime wrapper requires the AIDL implementation to be **remote**;
it does not install or use the empty AOSP sample implementation.

`scripts/hal-light-adapter-cross-build.mjs` is a practical manual compile path;
it does not assume a full Soong checkout is required for object compilation:

1. Refuses phones, ordinary Linux, other repositories and self-hosted runners.
   It uses exact NDK `27.2.12479018`, Q libc++ headers and
   `std::__1`. It skips only Q's conflicting POSIX locale fallback via
   `_LIBCPP_SUPPORT_XLOCALE_POSIX_L_FALLBACK_H`, the existing VINTF build's
   source-backed guard, leaving the sysroot declarations intact. API29 remains
   a required rejection control. The follow-up compiles API30 platform
   declarations after checking the actual R Binder provider; linking retains
   API29 CRT and real Q bionic. ARM64 service/generated units use the explicit
   `-march=armv8-a -mno-outline-atomics` profile only after the controls below
   pass. API29 availability controls retain the original compiler defaults.
   No ROM version declaration changes.
2. Checks out only Q libc++ `include/` and the pinned VNDK snapshot's
   `arm/include/`, `arm64/include/` trees, including real generated HIDL, AIDL,
   Binder NDK and native transitive headers. The exact Git commit/tree is
   verified. Additional SHA-256 anchors pin the critical contracts and generated
   Lights source. No A11 framework tree is copied or ported wholesale.
3. Compiles `core.cpp`, `android.cpp`, `service.cpp` and all three official AIDL
   generated `.cpp` files for **both ABIs**. Each object must be ET_REL and have
   the target ELF class/machine; `__ndk1` references are rejected. The generated
   `ILights.cpp` object must still import `AIBinder_markVintfStability`, with
   `BINDER_STABILITY_SUPPORT` and vendor build configuration enabled.
4. Reads compiler depfiles. Every consumed upstream header/source is checked
   against its blob in the immutable Git tree, and SHA-256 is recorded for
   every consumed upstream, project and NDK file. No upstream header/source is
   patched to make compilation pass. Full compile commands and bounded compiler
   diagnostic tails are retained even on failure.
5. Optionally restores `.compat-input/` and `.vintf-input/` caches using the
   **existing** keys derived from `roms.json` MD5 values and the existing
   preparation scripts' source hashes. The existing verifiers recheck ROM
   identity and every selected library's file hash before linking. Cache misses
   do not block object compilation; they become explicit link-input blockers.
6. Attempts to link the service's actual objects to selected vayu VNDK30 HIDL
   and stable AIDL libraries, selected R Binder/logging/utility closure, donor Q
   core bionic and cached Q libc++. Q logging/utility libraries cannot overwrite
   R choices. The selected private R `libdl_android` proxy is checked separately
   against the exact Q loader. This is an explicit mixed runtime
   scenario, not proof that R HIDL native ABI works against Q framework clients.
   The independently compiled AIDL sources are a compile control; the first link
   attempt uses the selected stock AIDL provider without duplicate definitions.
   `-nostdlib`, explicit NDK CRT objects and compiler-builtins archive prevent
   SDK stub shared libraries from filling missing ROM exports. Service-object
   undefined references must resolve to the real selected providers. Undefined
   references inside a selected DSO may pass the diagnostic link only so that a
   separate version/ABI-aware transitive closure audit can report every remaining
   gap. Each DSO must reach its provider through its own `DT_NEEDED` graph, with
   one selected provider per SONAME, the correct ABI and exact requested symbol
   version. An unrelated root or an unversioned definition cannot satisfy a
   versioned dependency. This necessary static check does not model the ROM
   namespace or establish C++ layout/behavior compatibility.
7. Pins the shipped NDK compiler, API29 CRT and builtins archive hashes recorded
   by the real run. LLD `--why-extract` identifies actual extracted archive
   members; each member is checked for ELF ABI/type, hashed, and read for defined
   and undefined symbols. Object-only gaps remain in the raw audit. They may be
   explained separately only by one verified extracted member/CRT definition and
   a matching definition in the final ELF, with no remaining final import. A DSO
   gap or versioned request cannot receive that exemption. Every strong/weak
   Bionic import in those static inputs is audited too.
8. Compiles the same small Q `std::atomic<unsigned long long>` translation unit
   with default and baseline ARM64 code generation, at both API29 and API30.
   LLVM IR must retain acquire/release fetch-add, relaxed fetch-add,
   acquire/release exchange and strong compare-exchange with acquire failure
   ordering. Default objects must import their four real outlined helpers;
   baseline objects must have no undefined symbols. Actual baseline object
   disassembly must contain the appropriate `ldaxr/stlxr` or `ldxr/stxr` sequence,
   on the same address, followed by a `cbnz` using the store status and retrying
   the load. Calls, LSE instructions, missing order, ignored flags, changed IR
   orders or helper imports reject the profile.
9. Links both atomic controls to the exact Q core providers and shipped compiler
   archive, without SDK DSOs or CRT. The default control must reproduce the
   helper-to-CPU-model extraction and the strict weak `memfd_create` audit
   rejection in the extracted member and final control ELF. The baseline must
   avoid that extraction and pass the unchanged Q audit. The real service still
   links with API29 CRT and repeats all object, static-input, transitive and final
   ELF audits. Its own final ELF/static inputs must contain no outlined atomic
   helper, CPU-detection routine or `memfd_create` import. The control DSOs and
   service are never loaded or executed.

Runner reports are `hal-light-adapter.json`, `android-cross-build.json`,
`android-compile-commands.json`, `summary.md`, archive extraction records, small
atomic-control LLVM IR/disassembly and bounded per-source/link logs.
The source trees, caches, objects and any linked Android service remain on the
runner and are **never executed**. Only the host core test runs. No Binder
proxy, driver or Android service manager is opened by the workflow. Missing
headers, rejected declarations, unresolved root symbols, missing SONAMEs and
transitive symbol/version gaps are concrete report findings, never replaced by
anonymous stubs or assumed framework compatibility.

Before integration, the parent must review the candidate service and fragment,
SELinux executable/domain/service-manager permissions and coexistence with the
stock AIDL service. No init or manifest file outside the owned prefix was
changed. This change does not add the module to a product, replace a VINTF
manifest, alter a compatibility declaration, or alter any library provider.
Existing VINTF parser/backport work remains separate. Actual HIDL servicemanager
registration, AIDL servicemanager IPC, boot ordering on a guest/platform,
framework calls, namespace and permission checks, hardware behavior, packaging
and device boot are all untested; all corresponding gates remain false.

Local validation is source/Node only. The Node tests validate source provenance fixtures,
runner confinement, ELF type/ABI rejection, dependency-file decoding, build
configuration, bounded HTTP 429/5xx retries and transitive ABI/version isolation.
The C++ host control and Android compilation run in the parent-dispatched
GitHub workflow; the actual reports are recorded below.

Historical local review completed: all 30 pinned source/header files and six repository
commit/tree identities verified; workflow YAML parsed with `js-yaml` 4.1.1 after
verifying its npm tarball SHA-512 integrity; all 11 Lights Node tests passed.
That initial shared-workspace suite had **259 tests: 258 passed, zero failed and
one external AVB-tool test skipped**. An earlier failure in another owner's
`system-ext-runtime-relocation.test.mjs` was resolved in the parallel workspace;
this task did not edit that file. Those counts describe the earlier source
snapshot; the current correction's verification is reported separately.

## Actual first build and reviewed follow-up

Run [48037580351](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48037580351)
on commit `c63667a` verified all 30 source pins and ran the real translation-core
C++ controls successfully. Core objects compiled and validated for ARM32/ARM64.
The Android wrapper and generated AIDL units failed because R Binder inline
headers reference `AStatus_getDescription`, `AStatus_deleteDescription` and
`AIBinder_Class_setHandleShellCommand`, declared available from API30 while the
target was API29. Service compilation also could not find `log/log.h`.
No service link or execution result exists from that run.

The follow-up adds the original snapshot `include_vndk` logging headers and
pins their bytes. It retains the API29 failure as a required negative control
for the wrapper and generated binding, with all three named availability errors.
It does not disable availability diagnostics or modify upstream declarations.
An explicit API30 compile profile is permitted only when the exact selected
R `libbinder_ndk.so` exports all four required `LIBBINDER_NDK30` symbols,
including the VINTF stability method. Provider hashes remain fixed per ABI.

Every strong and weak Bionic import in compiled objects, CRT/extracted archive
members, selected transitives and any linked executable is checked against
actual donor Q libc/libm/libdl and loader exports, preserving symbol versions
and ABI. Private `LIBDL_ANDROID` requests additionally require the selected R
proxy described below. NDK API29/API30 shared
objects are read only as export catalogs; they are never linked or counted as
runtime providers. Real-library link, transitive closure and all Q Bionic
checks must pass for both ABIs before the diagnostic build can succeed.
An unavailable real provider, newer Bionic requirement or unresolved service
symbol remains a concrete blocker. The target API does not prove Android 10
compatibility, service registration, Binder IPC, hardware or ROM boot.

## Actual API30 result and bounded correction

Run [48042683461](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48042683461)
on `cb74b322fd56482ee5c180d6dddb884d77ef7caa` verified 37 source pins, passed
the host core controls, reproduced both API29 rejection controls and compiled
core/wrapper/service plus all three generated AIDL units for both ABIs. Both
services linked using API29 CRT, but strict runtime checks failed. The report
SHA-256 is `14d97c55bda5d16779bce66b705dc847d5634e9b62ed5e0e0dd137f66d54e91b`.
No executable from this run was executed or installed.

The provider loop selected R `libbase` but then overwrote R `liblog` with Q
`liblog` from the optional donor cache. Ten `LIBLOG_R` requirements per ABI
therefore remained. The revised selector requires the real vayu `liblog` and R
utility providers, retaining Q libc++ as the explicit platform C++ ABI choice.
Duplicate manifest paths are rejected; a missing R log provider becomes a
blocker without falling back to Q logging.

The selected R `libvndksupport` directly requires
`android_get_exported_namespace@LIBDL_ANDROID`. The previous core Q audit did
not include the selected private proxy, and correctly did not count the R proxy
as Q bionic. The correction preserves that distinction: it accepts only the
real, pinned R `libdl_android.so` (ARM32 `d855b6f865a0e8dde28d959f729d8f4471210523b1407f3f1912213696ef1ba0`,
ARM64 `99a059bbb1a6abd1465a107e098069440011af254746a27fa44fd2c2b7496d51`),
the `LIBDL_ANDROID` exports and its sole `ld-android.so` edge. All eight weak
`__loader_android_*` imports must resolve to the exact Q loader. The old report
already records those eight Q loader matches for each ABI. The new checks still
need an Actions result and do not prove namespace execution or HAL behavior.

The ARM64 raw object audit also missed `__aarch64_ldadd8_acq_rel` and
`__dso_handle`, while its final dynamic audit no longer listed them. The old
report alone does not identify the defining archive member/CRT symbol. The
revised build records that evidence rather than removing named symbols from
the audit. The exact shipped NDK inputs from the old report are:

| ABI | API29 crtbegin SHA-256 | API29 crtend SHA-256 | Builtins archive SHA-256 |
| --- | --- | --- | --- |
| ARM32 | `7a5e87c1b406af76c5e226808c347a1de4c168590a62c70fb4de9b833485e5e6` | `d161f2951569046a09fb534f80f7c532d583aab9228b5c9d2ccf6f8c8fd27ec3` | `2975ec43e852d983982b3255b44c8a4bc463eabb3579f63812e1e2da519d8879` |
| ARM64 | `6a75efa087a7ed88483bb6b194477ee0c655f1dafbfb89927ddfe1d45818c77a` | `60ac71634f21a7b2ba70e0c60deaaeee2058f4aa06b7000dc63677771a87c3b6` | `5f47ac8575739ab247c4e2f18baa337ede12e9ea0fa634dd2d1496a18f3af510` |

The compiler binary SHA-256 is
`a871130d810536f7bb924c8aeaff57c66de27bed9b13d0ccafba25fdcc8bd02d`;
it identifies Android build 12470979, clang 18.0.3, r522817c and the pinned LLVM
base revision. These shipped hashes are checked independently of the base
source; no claim is made that an unpatched source rebuild reproduces them.

The final ARM64 executable has an unversioned weak `memfd_create`, absent from
Q and present in the API30 NDK catalog. The pinned compiler-runtime
`cpu_model/aarch64/fmv/android.inc` declares it weak and checks
`if (!memfd_create) return;` before feature resolution: it probes API30 IFUNC
argument support rather than calling `memfd_create`. This explains a conditional
fallback in source, but does **not** satisfy the strict Q export rule. The
reference remains a blocker in that actual run and the default-profile negative
control. The explicit baseline profile below addresses code generation while
preserving every availability diagnostic and strong/weak import audit.

This correction adds six source pins (43 total) and two commit/tree identities.
All 43 files and eight commit/tree identities were verified against Gitiles,
and all 23 focused Node tests passed. The shared full suite ran once on this
snapshot: 316 tests, 311 passed, one failed, four skipped. The failure is outside
this task at `tests/init-permissive-audit.test.mjs:142`: the packed-RELA fixture
expects `Invalid Android packed RELA group` but receives
`Truncated packed RELA offset`. All Lights tests passed in that run. No other
owner's file was changed. Frozen file hashes are reported to the current parent;
actual compilation/linking requires the parent's single reviewed Actions run.
All service, HAL, namespace, SELinux, VINTF, packaging and device gates remain
false.

## Explicit ARM64 baseline atomics profile

The parent authorized an ARM64 code generation review after the first frozen
correction. The new profile uses `-march=armv8-a -mno-outline-atomics` for all six
real service/generated translation units on ARM64. ARM32 and original API29
availability rejection controls keep their existing flags. This changes how the
compiler implements C++ atomics; it does not change requested C++ memory orders,
Binder API availability, SDK declarations or selected runtime providers.

The source chain is pinned and verified rather than inferred from the target
API:

| Evidence | Immutable source | SHA-256 |
| --- | --- | --- |
| Clang supports the flag and forwards it as `-target-feature -outline-atomics` | LLVM base `d8003a456d14a3deb8054cdaa529ffbf02d9b262`, `clang/include/clang/Driver/Options.td` and `clang/lib/Driver/ToolChains/Clang.cpp` | `44b2123a2c5fcf42e491cbfa89b30bf23f15af475158698e83671f522b86bf6d`; `5de0e5c41c061f5723d0eceb732616f00b578120772df990a8a70524494e1a5d` |
| The Linux/AArch64 compiler-rt default enables outlined atomics, without an API30 condition | Same LLVM revision, `clang/lib/Driver/ToolChains/Linux.cpp`, `IsAArch64OutlineAtomicsDefault` | `e4ecb80f38ee708d6fb5bdd9b585efb7623a0ac5031ddbd039407ab276d7dadd` |
| Inline and outlined implementations retain the same atomic operations/orders | Same LLVM revision, `llvm/test/CodeGen/AArch64/atomic-ops.ll`; its inline sequentially consistent 64-bit subtract uses `ldaxr/stlxr`, while its outlined form calls `__aarch64_ldadd8_acq_rel` | `b026c532ba309701c37654c8e7608fdaa1d8e6112df49fb057e906200a1388b7` |
| Generated LSE helper assembly and CPU detection are shipped in the builtins archive | Same LLVM revision, `compiler-rt/lib/builtins/CMakeLists.txt`; `aarch64/lse.S` and `cpu_model/aarch64.c` were already pinned above | `53a6ca53bba4d0a2aa18939393b06a5d88d4c49a45934290ab91508cef5ec204` |
| Q supports the explicit ARMv8-A baseline and selects clang-r353983c 9.0.3 | Soong Q commit `8fa121dc8905d109dc9461c7810c8d70449132f8`, tree `1425a089580634b8285954733e7ea2bca06e3f4a`, `cc/config/arm64_device.go` and `global.go` | `6e9c128f1cfd626b04c8b56ada5ede6e52166feb7b803706ee4fa5ccf32b4ec1`; `c035c3dc82cb0a6a61e29bea926e96525ecff75bf972c8fa36208c42c0cf4fdf` |
| The exact Q compiler's version and build manifest identify its LLVM source | Q prebuilt commit `3f889f9c9d42bae85728fa89ba5f92a01704fd83`, tree `ca5954f99d1190635477ab4e6e1ba53e0387d23f`, `clang-r353983c/AndroidVersion.txt` and `manifest_5484270.xml` | `c57aaa46a777d7f6e449d89bc4ea3b71400f5f9336faee69e43c8e4111d8e4cc`; `f281a43f274f6ea51d9a5d2a7a1abb5c86d776f6e9b86fd3a32805b1ae4ff1b1` |
| Q's compiler source expects a baseline exclusive retry loop with acquire/release semantics | Manifest-selected LLVM `60cf23e54e46c807513f7a36d0a7b777920b5881`, tree `eda88d1a0bf00653c4b70b08383704fb980d1b9a`, `test/CodeGen/AArch64/atomic-ops.ll` | `0db996170c58b346d63c5bcd9cd0937be1690f00d35602f8d488ceafdc718c55` |

The earlier default ARM64 objects import `__aarch64_ldadd8_acq_rel`. In the pinned
helper assembly, that operation references `__aarch64_have_lse_atomics`; its
defining CPU-model source includes the Android FMV code containing the weak
`memfd_create` API30 probe. Archive extraction can therefore bring the probe into
the final executable even though user code never calls it. The new NDK default
causes this dependency path; API30 Binder headers prompted the compile profile
but do not themselves require this atomics implementation. Both API29 and API30
atomic control pairs must prove the path using actual LLD records and member
symbols, tying the source explanation to the shipped archive independently of
its base-source identity.

Baseline ARMv8-A uses exclusive load/store retry loops, preserving the C++
operation's order without runtime LSE feature detection. The control checks the
actual compiler IR and machine-code disassembly, not a handwritten assembly
substitute. Its positive/negative link comparison keeps the default control's
weak `memfd_create` failure visible. Any unexpected failure, retained helper or
new strong/weak Q Bionic gap blocks the candidate. No runtime exception for a
missing weak symbol was added. This profile trades runtime selection of faster
LSE instructions for the baseline implementation; it is not a change to the
phone's CPU configuration.

The final combined live source verification passed all **53 file hashes and
11 commit/tree identities** against Gitiles. An earlier attempt exhausted its
bounded retries on HTTP 429 for Q `arm64_device.go`; the successful final check
used the same pins and bounded retries with requests serialized. No pin was
skipped or modified. Every Actions run must still verify the full catalog
before compilation.

The final focused suite passed 26/26. The shared full suite ran once after the
baseline-profile changes stabilized: **353 tests, 347 passed, zero failed, six
skipped**. The earlier packed-RELA failure was absent in this shared snapshot;
this task did not edit its owner's files. Actual compiler controls, service
linking and final audits still require the parent's Actions run. No workflow
edit, compiler execution on the phone, Android ELF execution, Binder/HAL/device
operation or ROM integration is part of this task. All ROM gates remain false.
