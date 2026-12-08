# Android Q power and vibrator HAL adapters

## Decision and evidence boundary

Build two vendor-side HIDL services. Each presents the Android Q interface to
the Q framework and forwards calls to the matching existing vayu Android R
stable AIDL service over vendor Binder:

| Q-facing service | R service looked up by the adapter | Proposed HIDL surface |
| --- | --- | --- |
| `android.hardware.power@1.3::IPower/default` | `android.hardware.power.IPower/default` | Power 1.0 base, 1.1 async/stats, 1.2 hints and 1.3 hints |
| `android.hardware.vibrator@1.3::IVibrator/default` | `android.hardware.vibrator.IVibrator/default` | Vibrator 1.0 base and effects, 1.1/1.2/1.3 effects and 1.3 external control |

The selected raphael Q vendor manifest advertises power HIDL 1.2 and vibrator
HIDL 1.2. Its Q `compatibility_matrix.4.xml` accepts optional HIDL versions
1.0–1.3. The vayu R fragments instead advertise AIDL `IPower/default` and
`IVibrator/default`. Those are different service-manager protocols and
descriptors. The proposed HIDL services are real protocol adapters, not VINTF
aliases. A future candidate would need matching HIDL declarations and startup
files; changing XML alone does not implement either service.

The pinned AOSP Q power JNI client looks up HIDL power 1.0, casts to 1.1 and
sends the base power methods and 1.1 async hint. Q vibrator JNI looks up 1.0
and calls the 1.0–1.3 effect methods. The selected donor vendor declares 1.2,
while the optional donor matrix permits 1.3. The 1.3 surface is therefore the
complete adapter target in this design, subject to confirming the proprietary
MIUI framework’s actual calls before registering it.

Evidence used here:

* Source reports for fixed raphael `V12.0.6.0.QFKMIXM` and vayu
  `V12.0.6.0.RJUMIXM`: native inventory run `47820846419`, SHA-256
  `7c21a6180ea4ffcc7d81eca00fcb3990f0b9ec5cb48b80f9e8d40106db32e2f3`;
  configuration/dependency report run `47858948335`.
* Extracted vayu `power.xml` (1,687 bytes, SHA-256
  `541769636e0fe848700a472da66eddaffdfd00de06aab236827edbb334ca8bc3`) and
  `vendor.qti.hardware.vibrator.service.xml` (1,694 bytes, SHA-256
  `5cf94ad6bd7b78b2020874fd6fc74764447f2cd9fddb8ef5288eb13619d42aba`). Each
  contains one AIDL HAL declaration for the service in the table.
* Raphael donor `manifest.xml` (35,711 bytes, SHA-256
  `196e006f2eecabb374dd809b771ab6747263fd2a89f05463e60d9ffa7fc22128`) and
  donor `compatibility_matrix.4.xml` (113,177 bytes, SHA-256
  `84f47c4c87e99d08172a83c07fb9148b30ab971377dd09e6b6d84cf40b4e6c31`).
  The actual manifest declares power and vibrator 1.2 over hwbinder; the matrix
  entries are optional ranges 1.0–1.3.
* Q and R interface contracts and Q/R framework JNI were fetched by exact
  commit/tree, individually hashed and kept as small text files in the bounded
  temporary reference directory
  `/data/data/com.termux/files/usr/tmp/opencode/vayu-hal-adaptation-reference/`.
  The complete catalogs are `pins.json` (SHA-256
  `ec46e6166160a786ca8eb1f74d377b6f1795615d6dcafb5acea86deeb72a7480`) and
  `extra-pins.json` (SHA-256
  `4205e9556daf0894663a734e8e83429dbc6357ddd2d16992b99f03bd2274d8de`): 54
  source files, 311,283 bytes total. Pin set: Q `hardware/interfaces`
  `4dd458dab6c7a29fc5394fd20b1e7931a3caabec`, R `hardware/interfaces`
  `3fe3ba022e4da87110ca194b3ce6ad03f3c86e23`, Q `frameworks/base`
  `57bb140be9e48cf08acba131f7463e461777bb8e`, R `frameworks/base`
  `34a1b9c951c38537ab96b69bc308f6e0884823f5`, R `frameworks/native`
  `b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7`, VNDK 30 generated bindings
  `prebuilts/vndk/v30` `5f9884aa352825291757dfd6694b874ad8c1805e`, and Q
  `system/libhidl` `0a5a8e42404174e8e183957c4a51c4e611ad851d`. Every downloaded
  source file’s byte count and SHA-256 is in the catalogs.
* Dependency report run `47858948335`, compressed report
  `compatibility-review.json.gz`, SHA-256
  `a7f788086b6d72cacfdf522e96baa64bdf97d0b93865fb7d23246639e90c7650`. Its
  symbol-version-aware optimistic closure reports that the vayu power and
  vibrator generated AIDL V1 providers each request
  `AIBinder_markVintfStability@LIBBINDER_NDK30`, for which the selected Q donor
  lacks a provider. This is a real runtime dependency to solve, not a compile
  flag or VINTF declaration issue.

No large ROM input or native inventory was downloaded for this design. The
existing inventory report identifies the 64-bit power process at
`/vendor/bin/hw/android.hardware.power-service` (58 strong imports, direct
`android.hardware.power-V1-ndk_platform.so` dependency), and vibrator process
at `/vendor/bin/hw/vendor.qti.hardware.vibrator.service` (36 strong imports,
direct AIDL binding and `vendor.qti.hardware.vibrator.impl.so`). That
implementation library has 52 strong imports and further depends on
`libqtivibratoreffect.so` and `libsoc_helper.so`. The counts are inventory facts,
not behavior tests.

## Method translation

All enum conversion is by named switch/table with compile-time checks for the
shared values. Do not cast arbitrary Q enum integers into R enums. The Q
framework may send an enum value unknown to the bridge, and the AIDL stable
interface may grow independently.

### Power

The Q 1.0 contract has `setInteractive`, `powerHint`, `setFeature` and
`getPlatformLowPowerStats`. Q 1.1 adds `powerHintAsync` and subsystem sleep
stats. Q 1.2 adds `powerHintAsync_1_2`; Q 1.3 adds
`powerHintAsync_1_3`. R AIDL V1 only has one-way
`setMode`/`setBoost` plus synchronous `isModeSupported`/`isBoostSupported`;
there is no AIDL replacement for power sleep statistics.

| Q input | AIDL action | Rule |
| --- | --- | --- |
| `setInteractive(value)` | `isModeSupported(INTERACTIVE)`, then `setMode(INTERACTIVE, value)` | Preserve boolean. |
| `setFeature(DOUBLE_TAP_TO_WAKE, value)` | Support query then `setMode(DOUBLE_TAP_TO_WAKE, value)` | Unknown Q feature: log and ignore; no ordinal cast. |
| `INTERACTION, data` | Cached support result then `setBoost(INTERACTION, data)` | Pass nonnegative duration/unknown zero unchanged. Ignore negative Q input; AIDL reserves negative duration to cancel a boost. |
| `LAUNCH`, `LOW_POWER`, `SUSTAINED_PERFORMANCE`, `VR_MODE`, `EXPENSIVE_RENDERING` | Cached support result then the same named AIDL mode, with `enabled = (data != 0)` | Use a fixed enum mapping table; `EXPENSIVE_RENDERING` is accepted only by `powerHintAsync_1_3`. |
| `AUDIO_LOW_LATENCY` (`powerHintAsync_1_2`) | Cached support result then `setMode(AUDIO_STREAMING_LOW_LATENCY, data != 0)` | Direct semantic match. |
| `CAMERA_LAUNCH`, `CAMERA_SHOT` (`powerHintAsync_1_2`) | Cached support result for matching AIDL boost; start with duration 0 (unknown), end with negative duration to cancel | Q supplies start/end state, not duration; the AIDL contract defines negative duration as cancellation. Fake-service and guest controls must assert the exact mapped calls; actual vendor support and effect remain unknown. |
| `VSYNC`, `VIDEO_ENCODE`, `VIDEO_DECODE`, generic `AUDIO_STREAMING`, `CAMERA_STREAMING` (`powerHintAsync_1_2`) | No call | No equal AIDL V1 operation: do not fabricate an approximate boost/mode. `VIDEO_*` are deprecated in the pinned Q contract. |
| Q 1.0 `getPlatformLowPowerStats`, Q 1.1 `getSubsystemLowPowerStats` | Return empty vector with HIDL success | AIDL power V1 exposes no such statistics. Empty means no statistics exposed; never invent counters or sleep states. |

Implement the versioned entry points separately: Q 1.0 `powerHint`, Q 1.1
`powerHintAsync`, Q 1.2 `powerHintAsync_1_2`, and Q 1.3
`powerHintAsync_1_3`. Convert each input enum using the contract version for
that method; an enumerator introduced later must not be accepted through an
older method signature.

At startup, query and cache support for every mapped mode and boost. A false
support result means the Q hint is ignored and rate-limited in logs. A failed
query is different: do not register the HIDL service until the AIDL remote proxy
and support preflight succeed. This avoids adding a synchronous support-query
round trip to high-frequency Q interaction hints. Invalidate the cache when a
transaction detects service death; reconnect and preflight on a later request.
On synchronous HIDL methods, surface AIDL transport/dead-object failures as a
failed HIDL transaction. On HIDL `oneway` hints, invalidate/log and return
without claiming delivery; the caller cannot receive a transaction result.
The base HIDL setters and hints have no application status result. R’s
`setMode` and `setBoost` are also one-way, so success only means dispatch was
accepted; it does not prove that hardware applied the requested policy.

The direct mapping above covers Q contracts and AIDL names, not proof that the
vayu vendor power implementation supports each enum. Its `is*Supported` reply
is authoritative. Do not map `VSYNC` to `DISPLAY_UPDATE_IMMINENT`: continuous
VSYNC-request state and a single imminent display update are distinct inputs.

### Vibrator

Q 1.0 exposes `on(timeoutMs)`, `off`, amplitude capability/set, and synchronous
`perform(effect, strength, callback)` returning status and duration. Q 1.1 adds
`TICK`; Q 1.2 adds thud/pop/heavy-click/ringtones; Q 1.3 adds texture tick and
external control. AIDL V1 has the corresponding on/off/effect/amplitude and
external-control methods plus additional compose/always-on methods absent from
the Q HIDL surface.

* Map effects and strengths by names with assertions for the shared numeric table:
  `CLICK=0`, `DOUBLE_CLICK=1`, `TICK=2`, `THUD=3`, `POP=4`,
  `HEAVY_CLICK=5`, `RINGTONE_1..15=6..20`, `TEXTURE_TICK=21`. Map `LIGHT=0`,
  `MEDIUM=1`, and `STRONG=2` by name and assert their values. Reject invalid or
  future HIDL effects/strengths as `BAD_VALUE` before the AIDL call; a known
  effect that the service does not support maps to
  `UNSUPPORTED_OPERATION`. Never truncate an enum.
* Reject Q unsigned `timeoutMs` values greater than `INT32_MAX` as `BAD_VALUE`
  before converting to AIDL's signed `int32`. Forward valid timeouts to
  `IVibrator.on(timeoutMs, nullptr)`. Forward `off()` directly.
* For Q amplitude 1–255, call AIDL `setAmplitude(amplitude / 255.0f)`. Preserve
  the Q HIDL range and return `BAD_VALUE` for zero or invalid input. Report
  support only when `getCapabilities()` contains `CAP_AMPLITUDE_CONTROL`;
  external-control support requires `CAP_EXTERNAL_CONTROL`.
* Q HIDL `perform`’s callback returns status and length synchronously. Call
  AIDL `perform(effect, strength, nullptr, &lengthMs)` and return the HIDL
  callback before the HIDL method returns. On success require
  `0 < lengthMs <= UINT32_MAX`; otherwise return `UNKNOWN_ERROR` and length 0.
  `EX_UNSUPPORTED_OPERATION` maps to HIDL `UNSUPPORTED_OPERATION` and length 0,
  so Q framework can use its waveform fallback. Invalid arguments map to
  `BAD_VALUE`; other service exceptions map to `UNKNOWN_ERROR`.
  Implement the distinct HIDL methods `perform`, `perform_1_1`, `perform_1_2`
  and `perform_1_3`; convert each versioned effect enum by name, then share the
  AIDL call and synchronous HIDL callback path.
* Do not pass or retain an AIDL `IVibratorCallback` for Q `on` or `perform`.
  R’s callback is an asynchronous completion Binder object, whereas the pinned
  Q framework callback is a synchronous HIDL return closure whose captured
  status/duration live only through the method call. The pinned R JNI passes
  `nullptr` to AIDL `on`; for `perform` it creates a callback only when its
  caller requests callback completion. The Q HIDL bridge always uses the
  synchronous status/duration result and passes `nullptr`. Async completion
  would require additional state, cancellation and exactly-once lifetime rules
  and is outside this minimal bridge.
* Q HIDL 1.3 external-control calls map to AIDL `setExternalControl`; unsupported
  capability returns `UNSUPPORTED_OPERATION`. Do not surface AIDL compose or
  always-on methods through invented Q interfaces.

For AIDL NDK calls inspect `ScopedAStatus` as separate transport and exception
channels: `STATUS_DEAD_OBJECT` invalidates the strong proxy; other non-OK Binder
transport errors fail synchronous HIDL transactions; `EX_UNSUPPORTED_OPERATION`
and `EX_ILLEGAL_ARGUMENT` map to HIDL unsupported and bad-value results where
the HIDL method has a status result. For a synchronous HIDL method without a
result enum, return a failed HIDL transport on death/transaction failure. A
HIDL `oneway` method cannot send that failure to its caller, so log and
invalidate the proxy. Preserve a service-specific error in bounded diagnostic
logs, but do not expose it as a fabricated HIDL enum. Reconnect on the next
caller request; do not retry a possibly applied vibrator or power side effect
automatically.

HIDL’s inherited `IBase::debug(handle fd, ...)` receives a borrowed descriptor
valid only for the duration of that call. Neither power nor vibrator AIDL
service methods carry an FD. Do not store the HIDL debug FD or add FD forwarding
to the adapter.

## Service and runtime shape

Use one small binary per service and ABI, with shared source helpers only where
the semantics really match. Each process:

1. Uses the pinned generated stable AIDL NDK proxy and
   `AServiceManager_getService()` for the exact `...IPower/default` or
   `...IVibrator/default` instance; require a remote Binder object and successful
   initial contract/capability query. The power process also preflights all
   mapped mode/boost support bits and caches them for the current proxy. Never
   register a HIDL service backed by a local AIDL stub, empty successful
   catalog, or missing upstream service.
2. Runs the AIDL client on vendor Binder (`/dev/vndbinder`) and registers the Q
   interface on HIDL/hwbinder. The pinned R Binder `ProcessState.cpp` selects
   `/dev/vndbinder` when built with `__ANDROID_VNDK__`; verify the actual build
   define and driver in the guest instead of assuming the default context.
   `AServiceManager_getService` is synchronous manager lookup, not proof that
   this service is remote or alive; check both and hold a strong generated proxy
   during every call.
3. Waits/retries for the real AIDL service before `registerAsService("default")`.
   Keep a live proxy for each operation; after dead Binder/transaction failure,
   discard it and allow a later caller request to reconnect. Keep registration
   and liveness logs rate limited. Do not replay side effects.
4. Registers only the concrete HIDL interface versions implemented by its
   generated base class, with the matching HIDL manifest declaration. Init,
   HIDL service-manager permissions, AIDL vendor service-manager permissions,
   file labels and executable domains need review against actual vayu policy.
   The requested permissive mode is only an offline candidate setting; it does
   not resolve build-time neverallow conflicts, missing Q contexts or runtime
   service registration.

The direct target dependency is not just `libbinder_ndk.so`. The R stable AIDL
generated providers require `AIBinder_markVintfStability@LIBBINDER_NDK30`. The
generated Power and Vibrator VNDK 30 binding source calls that function when
creating a VINTF-stable Binder object; the dependency report measures the
versioned import in both interface providers. Q donor libraries do not provide
that symbol. The final Lights hosted build selected and audited these real R
providers for both ABIs:

| Provider | ARM32 SHA-256 | ARM64 SHA-256 |
| --- | --- | --- |
| `libbinder_ndk.so` | `226d303392fbbe92812af19b3f7bfd05d8d0b1e55b1cd4c5e969acc3bfaaffe7` | `0cc7a65ba916d9c8b474bfbcdb4ccaaad36fbfdbb87e925c35d95e98d247f9b7` |
| `libandroid_runtime_lazy.so` | `64fa74ba19109540f98440559d3872751aa0a63ced6c3a4d1f15adb8d9ae7312` | `ede117b77e0e07160ae6f781af96f811ec1a5b2e23506949d5f4b79a2a67b296` |
| `libbinder.so` | `ed1484b6d1ce4c8730206e65701b75a6dbad9bc5f2004552b85890c4a0ba52e5` | `4489524cc3d624c4f886ff8ea80468f2f4b1ac42a908285388306b1ca75f192c` |
| `liblog.so` | `9caae4ed5d9e363f4cf92fa499b113437fac47342fc74848c29a73866b9004dd` | `3f7a866098c04e8f215e43d9e662c7333a05d3ba607e76cbb62d8eb0a53572cc` |
| `libdl_android.so` private loader proxy | `d855b6f865a0e8dde28d959f729d8f4471210523b1407f3f1912213696ef1ba0` | `99a059bbb1a6abd1465a107e098069440011af254746a27fa44fd2c2b7496d51` |

The selected R `libbinder_ndk.so` directly needs
`libandroid_runtime_lazy.so`, `libbase.so`, `libbinder.so`, `libutils.so`,
`libc++.so`, `libc.so`, `libm.so` and `libdl.so`; the runner checked those
providers’ own transitive edges as well. Run `48061397603` found all four
required `LIBBINDER_NDK30` symbols and passed the final Lights ELF closure. This
is a provider set to revalidate for each new adapter, not evidence that a power
or vibrator executable links or runs.
Lights build run `48061397603` is a useful build-profile precedent: the actual
R Binder NDK, R utilities/logging, vayu VNDK 30, Q libc++ and Q core bionic,
plus a separately audited R private loader proxy were selected and their
transitive edges and symbols checked for both ABIs. It does **not** validate
power/vibrator service dependencies or execute any HAL. For these adapters,
restore the fixed ROM caches on the hosted runner, then audit actual generated
Power/Vibrator bindings, the selected AIDL service provider and the vibrator
implementation closure separately. Keep ABI and symbol version separate; use
the corrected `symbolParser: 2`; require a real provider at every edge. In
particular, preserve the R Binder NDK provider and its closure, including
`libandroid_runtime_lazy.so`, `libbinder.so`, R `liblog.so`, selected R VNDK
utilities and the reviewed private-loader edge where required. Do not satisfy a
versioned NDK import with a Q library, SDK stub or unversioned symbol.

## First implementation slice

Keep each adapter in its own prefix, following the reviewed Lights layout:

| Proposed file | Responsibility |
| --- | --- |
| `compat/hal-power-adapter/core.h`, `core.cpp` | Pure enum, duration, feature and support-result mapping; no Binder or hardware calls. |
| `compat/hal-power-adapter/android.h`, `android.cpp` | Strong generated `IPower` proxy, support preflight/cache, `ScopedAStatus` decoding, and the HIDL 1.3 implementation. |
| `compat/hal-power-adapter/service.cpp` | Wait for a remote `IPower/default`, preflight, then register `IPower@1.3/default` on hwbinder. |
| `compat/hal-vibrator-adapter/core.h`, `core.cpp` | Pure effect/strength/status conversion, timeout bound and amplitude scaling. |
| `compat/hal-vibrator-adapter/android.h`, `android.cpp` | Strong generated `IVibrator` proxy, capability query, exception conversion, and the HIDL 1.3 implementation. |
| `compat/hal-vibrator-adapter/service.cpp` | Wait for a remote `IVibrator/default`, preflight, then register `IVibrator@1.3/default` on hwbinder. |
| Each prefix `Android.bp`, init `.rc`, and VINTF fragment | Build that service for ARM32 and ARM64 and declare its HIDL service. Keep the original vayu AIDL services/fragments intact so each adapter forwards to those live providers. |

First implement and host-control the two pure cores. Then add the Android
wrappers, fetch and pin the exact Q HIDL generated headers plus selected R
stable AIDL headers/source, and cross-build both ABIs. Do not add init or VINTF
fragments to an image until the AIDL dependency closure, remote guest and Q
manager gates below have actual runner reports. This slice deliberately does
not implement `IPowerStats`; the inspected vayu vendor fragments have no such
declaration, and the full assembled manifest still needs checking.

## Required hosted-runner gates before ROM integration

Keep all source lookup, ROM cache restore, compilation, linked ELFs and guest
execution on GitHub-hosted runners. Upload only small bounded JSON/summary/log
artifacts. No phone binary or hardware test is part of these gates.

1. **Pinned contracts and translation controls.** Pin every Q HIDL definition,
   R immutable AIDL API V1 snapshot, generated NDK source/header, HIDL generated
   interface and Q framework caller used by the adapter. Verify commit/tree and
   each source hash. Compile the real translation core for host controls. Cover
   all enum maps and unsupported cases, feature/mode/boost support, signed
   duration bounds, error/status conversion, timeout/amplitude conversion and
   no callback retention. A wrapper control must assert that each HIDL response
   callback is invoked once before the method returns. Exercise death and
   next-request reconnect with a stateful fake connector. Controls exercise the
   same translation core as the Android wrapper and do not claim Binder or
   hardware behavior.
2. **Both-ABI Android cross-build and actual provider closure.** Compile the real
   wrappers/service entry points and official generated AIDL implementation
   sources for ARM32/ARM64 against the pinned headers. Retain an API 29 rejection
   control for R Binder APIs annotated API 30; only use the reviewed API 30
   declaration profile after the selected vayu R Binder NDK provider is proven.
   Use the Q libc++/CRT/core-bionic profile already used by the Lights precedent
   and its verified ARM64 baseline atomic profile. Link to actual selected
   libraries, then audit every DSO’s own `DT_NEEDED` closure, ABI, symbol
   versions, strong/weak imports, static inputs and final executable. No service
   execution follows from a successful build.
 3. **Remote AIDL and translation guest.** On a disposable hosted Linux/QEMU
    guest, call the adapter methods against a separate process implementing the
    exact generated AIDL service contracts. Use a real Binder driver and remote
    AIDL proxy on the vendor Binder context. Assert exact AIDL method, args,
    outputs, supported/unsupported paths, transport/exception handling, process
    death, reconnect and that vibrator callbacks are null. Include `on`, `off`,
    amplitude, every shared effect, and power mode/boost map cases. This checks
    adapter translation and AIDL IPC; the HIDL interface itself is driven
    through `hwservicemanager` in the next gate. No fake ioctl or Parcel-only
    test counts as this gate.
4. **Q HIDL transport and manager guest.** Before treating the service as an
   integrable candidate, register both concrete HIDL services through the Q
   `hwservicemanager` on hwbinder and drive them from the pinned Q generated
   HIDL clients in separate processes. Exercise inherited interface discovery,
   methods, callback output lifetime and service death. Exercise AIDL lookup
   through the real vendor `servicemanager`/`/dev/vndbinder` independently. A
   custom one-name broker can test a Binder endpoint but cannot stand in for
   these Android managers. If the hosted guest cannot run the pinned managers,
   report this gate blocked; compilation or a simplified broker does not replace
   it.
5. **Integration review after those results.** Recheck the full Q parser and
   VINTF matrix, HIDL/AIDL coexistence, exact init declarations, actual ROM
   linker namespace and all transitive providers, vayu SELinux labels and service
   permissions, and historical policy neverallow results. The original Q donor
   VINTF parser rejected AIDL metadata and vayu’s main manifest/matrix; the
   limited parser backport is not full compatibility. Do not change declarations
   to make unsupported syntax appear accepted. Only then prepare an offline
   image candidate and re-audit its metadata, filesystem, policy and startup
   order. No readiness flag becomes true from source, static ELF or guest
   results alone.

## Explicit unknowns

* Proprietary MIUI Q may call power hints beyond the pinned AOSP Q JNI surface.
  The selected vendor manifest is HIDL 1.2, but exact closed-source framework
  call sites were not inspected here. Confirm them before choosing 1.2 versus
  1.3 registration and final hint mappings.
* The actual vayu power HAL’s support replies and effects of each accepted AIDL
  mode/boost are not known from its manifest or ELF import inventory. The
  camera start/end mapping must be checked against the real implementation’s
  support replies and behavior; unsupported inputs remain no-ops, never guessed
  hardware controls.
* The actual vibrator’s supported effects, capabilities, timing, callback
  behavior and hardware result are not established by its declarations/imports.
  The AIDL callback path is deliberately not used by the synchronous Q HIDL
  methods.
* Vayu VNDK 30 power/vibrator generated libraries carry a Binder NDK 30 symbol
  requirement. Lights demonstrates one mixed-runtime closure for its own
  executable; exact power/vibrator closures still need their own runner audit.
* The reviewed vayu vendor VINTF fragments contain no `IPowerStats` declaration;
  verify the full assembled vendor VINTF before treating empty Q low-power stats
  as the final behavior.
* Android Q donor `libvintf` parser behavior, the complete ROM VINTF compatibility
  result, manager interoperability in the selected ROM layout, real SELinux
  policy load, boot, and hardware behavior remain unproved. HIDL manifest
  entries alone do not close any of these gates.

No adapter source, init file, manifest, policy or ROM image is created by this
design. No runner workflow was dispatched and no native service or phone driver
was executed. HIDL service registration, real IPC, hardware and boot are
untested; `frameworkHalTested`, `deviceBootTested` and `readyToPackage` remain
false.
