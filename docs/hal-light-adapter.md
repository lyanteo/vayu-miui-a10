# Lights HAL HIDL 2.0 to AIDL V1 adapter

Status: **the first API29 Android build failed; host core controls passed.
The API30 mixed-runtime follow-up has no Actions result yet**. The focused
manual workflow checks pinned source, compiles the real translation core for
host tests, cross-compiles the actual Android wrapper/service and official
generated AIDL source for ARM32/ARM64, then attempts a real-library link from
existing runner caches. The workflow has not been published or dispatched by
this subagent. No compile/link result is claimed before its report is read.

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
   API29 CRT and real Q bionic. No ROM version declaration changes.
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
   and stable AIDL libraries, selected R Binder closure, donor Q bionic and,
   when cached, Q libc++/utility providers. This is an explicit mixed runtime
   scenario, not proof that R HIDL native ABI works against Q framework clients.
   The independently compiled AIDL sources are a compile control; the first link
   attempt uses the selected stock AIDL provider without duplicate definitions.
   `-nostdlib`, explicit NDK CRT objects and compiler-builtins archive prevent
   SDK stub shared libraries from filling missing ROM exports. Service-object
   undefined references must resolve to the real selected providers. Undefined
   references inside a selected DSO may pass the diagnostic link only so that a
   separate version/ABI-aware transitive closure audit can report every remaining
   gap. Link success and a clean dependency union remain distinct findings.

Runner reports are `hal-light-adapter.json`, `android-cross-build.json`,
`android-compile-commands.json`, `summary.md` and bounded per-source/link logs.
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

Local validation is source/Node only because this phone workspace has no C++
compiler or Android NDK. The new Node tests validate source provenance fixtures,
runner confinement, ELF type/ABI rejection, dependency-file decoding, build
configuration, bounded HTTP 429/5xx retries and transitive ABI/version isolation.
The C++ host control and Android compilation require the parent-dispatched
GitHub workflow; no compilation or IPC result is claimed here.

Local review completed: all 30 pinned source/header files and six repository
commit/tree identities verified; workflow YAML parsed with `js-yaml` 4.1.1 after
verifying its npm tarball SHA-512 integrity; all 11 Lights Node tests passed.
The final shared-workspace suite had **259 tests: 258 passed, zero failed and
one external AVB-tool test skipped**. An earlier failure in another owner's
`system-ext-runtime-relocation.test.mjs` was resolved in the parallel workspace;
this task did not edit that file. These are source checks; the C++ host controls
and Android objects still need the runner.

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

Every strong and weak Bionic import in compiled objects, selected transitives
and any linked executable is checked against actual donor Q libc/libm/libdl
and loader exports, preserving symbol versions and ABI. NDK API29/API30 shared
objects are read only as export catalogs; they are never linked or counted as
runtime providers. Real-library link, transitive closure and all Q Bionic
checks must pass for both ABIs before the diagnostic build can succeed.
An unavailable real provider, newer Bionic requirement or unresolved service
symbol remains a concrete blocker. The target API does not prove Android 10
compatibility, service registration, Binder IPC, hardware or ROM boot.

Parent review ran 17 focused Node tests successfully on the follow-up snapshot.
The shared full-suite snapshot and actual Actions compilation/link still need
to be completed before attributing any new Android build result. All service,
HAL, namespace, SELinux, VINTF, packaging and device gates remain false.
