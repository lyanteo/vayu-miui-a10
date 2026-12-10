# Power HIDL 1.0–1.3 to AIDL V1 diagnostic source

## Stock provider collection follow-up

Run `48465143271` retained a 241,915-byte partial report, SHA-256
`6468c0f08f791597ca043df1bfd25fa26468ef816f34562d7e678b4f9a8344a7`.
Both ABIs recorded translation/generated-binding compilation and linking; 998
inputs remained intact. The gate stayed blocked, with ARM64 attempting the
absent vendor extraction `stock-libxml2.so`. The original 7,407,083-byte
diagnostic remains omitted; the partial report cannot establish strict closure.

The small earlier report from `48338235315`, SHA-256
`02a21dfb6ce2f6ad9d3b7ecee055c87c214237e233b03019d93a9fc436c61503`,
records the unchanged `.compat-input/vndk30/lib64/libxml2.so`: 1,279,512 bytes,
SHA-256 `a7a93d9315829167784f10ba43e119e54eda826e240bd99a7447ce220d1a8f58`.
The reviewed collector derives it from the fixed vayu R VNDK30 APEX. Its Q donor
VINTF cache contains `libtinyxml2.so`, a different library, and no `libxml2.so`.
There is no measured Q donor XML provider identity to substitute here.

The Power collector now consults the full verified runtime/donor candidate
catalog for stock-service dependencies, preserving the existing provider
selection order. Previously it consulted only the bridge's used providers and
sent every remaining dependency directly to vendor extraction. The actual R
XML member is additionally pinned to the recorded path, source, role, version,
size and hash. Every new cached provider and extracted vendor member enters
the input ledger and passes the same binary/GNU inspection. Cached input errors
propagate; vendor extraction serves names absent from the catalog. Collection
follows every added provider's dependencies, and the original strict audit
still checks weak requests, kind, data size, versions and named providers.
The bounded stock-service report retains the XML input's source identity.

Independent review `PWR-REVIEW-1` reproduced a reporting defect in the first
collector candidate: three valid failing OBJECT requests with 32-byte names
filled the 8 KiB partial-stage budget before `provider` was added. XML was fourth
in both input and library order, so its identity disappeared entirely. The old
source, handoff, logs and review are preserved before this correction.

Partial stages now reserve the provider's bounded 2 KiB projection immediately
after recording collection counts, before optional scalar details and examples.
Counts and exact XML ABI, hash, cache/member, source, role and ROM version survive
the same failing production closure with symbol names from 16 through 512 bytes.
The regression failed at 32 bytes on the reviewed source and passes after the
priority change. Stage and aggregate caps, strict data-size rejection and the
output descriptor/final-pair guards remain unchanged.

The 64 focused Power JavaScript tests pass, including eight collector controls
and the existing descriptor/final-pair and strict ELF controls. They use
synthetic tables/text only. The corrected collector has
not run on hosted ROM inputs. The worker performed no publication or dispatch;
the parent still owes the selected full suite and source review. The existing
descriptor continuity, final report-pair guards and `-Werror` are unchanged.
Provider/static/stock-binding proof, Binder/namespace/SELinux, boot and hardware
remain unresolved, and every ROM/device readiness gate remains false.

## Actual oversized-report observation

Run `48346943044` produced `hal-power-adapter.json` of 36,672 bytes with
SHA-256 `9707b178ec114e68a97790a3154f40724bbc26a085da7c85c285d6ef8e7690bc`.
The report records both-ABI translation/generated-binding compilation as true,
the diagnostic gate as false, and 998 recorded inputs unchanged. Its original
7,407,083-byte diagnostic exceeded the 4 MiB JSON bound; the original digest is
`bb8a13d89c5a54022bb6810e45fcfab36dd3ca109397904faba84136834fbedd`.
The corrected overflow path preserves only bounded, explicitly partial
per-ABI stage/error/gap facts and typed examples/provenance available in the
record; it does not reconstruct the omitted inventory or turn omission into
success. No native build, device operation or publication was performed here.

The original run's cross-build was replaced by only `checksPassed=false` and
`omittedOversizedDetails=true`; no per-ABI cause or stock-service result can be
recovered from it. The source correction is prospective and remains unrun on
hosted native inputs. It retains the original omitted size/digest, at most one
record for each expected ABI, fixed known stages, three examples per collection,
32 input-failure examples, 512-character strings and 2 KiB per example. Each stage
has an 8 KiB projection budget; every recorded collection count precedes optional
examples. Nested atomics profiles are limited to two APIs/two profiles each.
Partial facts carry no reusable ELF evidence; all ROM/runtime gates and the
diagnostic failure remain closed. The existing 4 MiB JSON cap, exact source/
compiler/provider/ELF checks and output pair finalization are unchanged.

Run `48338235315` at `8a7d35d9da20498fde8a077eef9a5dc8367388b5` retained bounded
input evidence (report SHA-256 `02a21dfb6ce2f6ad9d3b7ecee055c87c214237e233b03019d93a9fc436c61503`).
For donor ARM32 `libc.so`, GNU 2.42 printed `strcat` type as `<OS specific>: 10`;
the whitespace-token parser shifted those columns even though raw ELF independently
identified `IFUNC`, with the other displayed fields equal. This is an evidence-format
correction, not a relaxed comparison: the parser recognizes only that exact ARM32
type spelling and still requires exact value, size, kind, binding, visibility,
section, versions and names. The parser correction has focused synthetic controls;
it has not yet been rerun on the hosted binary.

The ARM64 compiler dependency was `/ndk/.../bin/../sysroot/usr/include/features.h`,
whose canonical path was `/ndk/.../sysroot/usr/include/features.h`. The request and
canonical path-string hashes differed; they are not file-content hashes. Power
compile commands now name the canonical NDK sysroot explicitly, while dependency
consumption still rejects any `realpath` alias and verifies/captures the canonical
file in the input ledger. The exact hosted source correction also remains unrerun.
Report integrity passed for 685 recorded inputs; actual Android units, final link,
stock service audit, runtime/guest tests, ROM gates and device tests did not pass.
Readiness remains false; historical neverallow conflicts remain 5,350/16/8.

Run `48263335313` passed pinned source verification and C++ core host controls.
It stopped on a GNU/raw symbol-field mismatch at ARM32 row 17 and a rejected
compiler dependency alias on ARM64; final provider/type/size obligations remain
unresolved. The diagnostic follow-up retains the failing input path/hash/ABI,
independent scalar fields and differing field names, plus requested/canonical
dependency paths. It keeps both rejections and changes no ELF interpretation,
alias acceptance or closure gate. Actual causes need runner evidence; this is
not an adapter compile or compatibility fix.

This is an offline implementation candidate. The pure C++ core, real Android
wrapper and service entry point, source pins, host controls and both-ABI build
workflow are prepared. No native compilation or execution has occurred locally.
JavaScript tests do not establish that C++ compiles. No Power workflow has been
published or dispatched by this worker. `readyToPackage`, `readyToInstall`,
`readyToFlash`, `deviceBootTested`, `frameworkHalTested` and every ROM gate remain
false. Historical policy results remain **5,350 neverallow statements, 16
conflict checks and eight conflicting allows**, unresolved.

The reviewed design is [hal-power-vibrator-adaptation.md](hal-power-vibrator-adaptation.md).
The real Lights build [48061397603](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061397603)
is a build-profile precedent only: report SHA-256
`f3e23eb89766d26a24d3ec5ab94ef2c72a1e6c8e8989367dfad24573696f40f7`,
cross-build SHA-256
`cb3651f3d2c92cb603f889c557e5dd06747c9ee0fcb120f9540cd41e071f3e8b`.
Those results do not validate Power source, linking, IPC or hardware.

## Translation and failure behavior

`compat/hal-power-adapter/core.{h,cpp}` owns the exact version-specific hint
mapping and a stateful support cache. `android.cpp` presents the official HIDL
1.3 base class and each inherited entry point separately. The Android wrapper
checks every copied numeric constant against its pinned generated enum and
converts to AIDL by named switch. Unknown Q integers never become AIDL enums.

| Q method/input | AIDL operation |
| --- | --- |
| `setInteractive(bool)` | `INTERACTIVE` mode, unchanged bool |
| `setFeature(POWER_FEATURE_DOUBLE_TAP_TO_WAKE, bool)` | `DOUBLE_TAP_TO_WAKE`, unchanged bool |
| `INTERACTION` through any valid version | `INTERACTION` boost, unchanged duration `0..INT32_MAX`; negative ignored |
| `LOW_POWER`, `SUSTAINED_PERFORMANCE`, `VR_MODE`, `LAUNCH` | Matching named mode, `data != 0` |
| `AUDIO_LOW_LATENCY` through 1.2/1.3 only | `AUDIO_STREAMING_LOW_LATENCY`, `data != 0` |
| `CAMERA_LAUNCH`, `CAMERA_SHOT` through 1.2/1.3 only | Matching boost; nonzero state starts with `0`, zero state cancels with `-1` |
| `EXPENSIVE_RENDERING` through 1.3 only | Matching mode, `data != 0` |
| `VSYNC`, deprecated `VIDEO_ENCODE/DECODE`, `AUDIO_STREAMING`, `CAMERA_STREAMING` | No equal operation; ignored |
| Both Q sleep-stat methods | One synchronous callback with empty official HIDL vector and `SUCCESS`; no counters or sleep states exposed |

The camera rule is pinned to Q 1.2 `types.hal` SHA-256
`7899b9305587b2d5cd74a3cc87e9090f58bf4ae74256ce3ee36e7ec011822840`
(nonzero start, zero end) and R `IPower.aidl` SHA-256
`493d7ddc523084bb0f4aecb561c20d563cde0c6b8d6345425f873e4af2e2e3cc`
(zero unknown duration, negative cancellation). Q camera data is a state rather
than a duration, including negative nonzero state. Interaction negative data is
never forwarded as accidental cancellation. Actual vendor acceptance/effect is
unknown until support replies and a future runtime gate are measured.

Startup requires a remote strong generated AIDL proxy for
`android.hardware.power.IPower/default`, exact interface version **1** and hash
`d5bbe80a8c4df49931e8453f3138820e82dc525c`. It queries all eight mapped modes and
three boosts once. A false support reply is a valid cached no-op. A failed query
does not register HIDL or retain a partial support cache. Even an all-false
catalog is an authoritative Power response, unlike a fabricated successful
backend. There is no `IPowerDefault` or local-service fallback.

The core serializes operations and holds a strong proxy throughout each call.
`isAlive()` and transaction status detect death lazily; no death-recipient cookie
is retained. Death or another transport error clears the proxy and all support
bits. The observing request fails; a later independent request reconnects and
preflights. No failed or possibly applied side effect is retried or replayed.
Unsupported/illegal/service exceptions stay distinct from transport failures
and retain bounded service-specific diagnostics. Synchronous void HIDL methods
return a failed HIDL transaction on an AIDL failure. HIDL oneway methods log and
return without claiming delivery. Even successful AIDL `setMode/setBoost`
means accepted oneway dispatch, not completed hardware policy. Logs use fixed
channels with the first four and power-of-two occurrences only.

The shared `emptyStats()` callback helper is controlled for exactly one
invocation before return. The Android wrapper creates the empty official vector
inside that callback. Host controls exercise the helper, not generated HIDL IPC;
actual callback transport and inherited interface discovery remain guest gates.
Inherited HIDL debug FDs remain borrowed by the official base implementation;
this adapter stores or forwards no FD.

## Pinned source and build profile

The complete per-file catalog is
[`scripts/hal-power-adapter-sources.mjs`](../scripts/hal-power-adapter-sources.mjs).
It includes all Q 1.0/1.1/1.2/1.3 definitions, R immutable V1 API snapshot and
`.hash`, Q power/BatteryStats JNI, official generated HIDL/NDK files for both
ABIs, Binder/VNDK/logging headers and compiler/atomics/private-loader anchors.
The runner verifies exact repository commit/tree and every file hash.

| Repository role | Commit | Tree |
| --- | --- | --- |
| Q `hardware/interfaces` | `4dd458dab6c7a29fc5394fd20b1e7931a3caabec` | `133ca50d3bd7365d3f7d5ce77dd08410dc2cc140` |
| R `hardware/interfaces` | `3fe3ba022e4da87110ca194b3ce6ad03f3c86e23` | `9c23ff5b6a7e2dc1b0ca87cd21b8712cf03e9b8c` |
| Q `frameworks/base` | `57bb140be9e48cf08acba131f7463e461777bb8e` | `b2be6e47b87e029355de4de713685713fb39a34e` |
| R `frameworks/native` | `b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7` | `5bc4942b01f746a803ffe4019217cf97275caa3a` |
| Q `system/libhidl` | `0a5a8e42404174e8e183957c4a51c4e611ad851d` | `3cdc09f9859f0f721e9fb431d45cfb13c8fc9bad` |
| Official VNDK30 generated headers | `5f9884aa352825291757dfd6694b874ad8c1805e` | `b4003df94aa31ffc53655ff075857b3486b9ff3d` |
| Q `external/libcxx` | `ac104f5121944a74aa012b04a3c3085e5ecc8bbf` | `58d881cb3fb230b155147b28c9bc5433ddea988d` |

The generated HIDL files implement the frozen Q version surfaces, retained in
the official R VNDK30 snapshot; they are not newly generated Q-build outputs.
Their consumed includes are checked against the pinned Git tree. No claim is
made that the wrapper was built with a complete Q platform tree or that an R
generated header establishes Q manager/runtime ABI behavior.

Official generated `IPower.cpp` SHA-256 is
`61a91d4cd46e29bece1f7f679d76f8d8f1b572242745d19a9349a9a912c05f3a`;
`IPower.h` is
`267eccf403bc3c63573a4c3be879723225bba13dee2e6bf77792fd9a0ff1ca71`.
The runner compiles and **links that real generated source** into the diagnostic
executable. The separately selected stock
`android.hardware.power-V1-ndk_platform.so` is audited independently, including
its strong `AIBinder_markVintfStability@LIBBINDER_NDK30` import. It cannot act as
a substitute for compiling the generated source.

The workflow prepares actual ARM32 and ARM64 diagnostics with the reviewed NDK
`27.2.12479018`, API30 declarations and API29 CRT, Q `std::__1` headers/provider
and Q bionic. API29 availability rejection controls remain active for the exact
three R Binder annotations; there are no availability suppression flags, SDK
Binder stubs, NDK C++ aliases or success providers. The actual R
`libbinder_ndk.so` identity and all four required `LIBBINDER_NDK30` exports are
preflighted before an API30 compile. Real R logging, Binder, utilities and the
separately audited private `libdl_android` proxy retain their own dependencies.

ARM64 must pass the Lights-style API29/API30 default-negative versus
`-march=armv8-a -mno-outline-atomics` controls: exact IR ordering, LDXR/STXR retry
loops, real extracted archive helper-to-CPU-probe chain, expected default weak
`memfd_create` rejection and removal from the baseline final executable. No
weak import is waived. Each DSO's own dependency graph, exact ABI, symbol
versions, strong/weak imports, actual static CRT/archive inputs and final ELF
are checked. Missing caches/providers or any failed check produce a blocked
report. A passing linker alone is insufficient.

The runner also reads the real stock ARM64
`/vendor/bin/hw/android.hardware.power-service` and any missing vendor library
through read-only `debugfs dump` on the checksum-verified cached image, then
audits that service's closure against the selected runtime. It never executes
the service, mounts/writes an image, opens a driver or accesses phone hardware.
The full ROM cache and binaries remain on the GitHub runner. There is no
full-image download fallback or native artifact upload.

## Workflow and remaining gates

[`hal-power-adapter.yml`](../.github/workflows/hal-power-adapter.yml) is
manual-dispatch source only. The worker does not publish or dispatch it. Before
operational I/O/build, the script requires the exact GitHub-hosted Linux repo,
matching canonical workspace and confined report directory. The workflow
restores existing fixed caches without saving replacements. Source-only init
and VINTF review files remain under the compatibility prefix; `Android.bp`
does not wire them for installation. The disabled init review example names
the 64-bit binary; final ABI/1.2-versus-1.3 choice requires proprietary caller
and coexistence review.

The workflow runs JavaScript validation, separately compiles/runs the real C++
host controls with ASAN/UBSAN, then compiles the real Android units and official
generated AIDL source. Host controls cover exact version maps, support-cache
false versus failed queries, every query failure position, sync/oneway status,
death and next-request reconnect, no side-effect replay, duration extremes,
camera cancellation, empty callback lifetime and rate-limited logging. They
prove core behavior under a stateful fake connector only.

Reports are limited to JSON (4 MiB maximum) and small text diagnostics (64 KiB
per compiler log). Successful symbol-resolution/check rows and verified parsed
symbol catalogs are summarized by count and SHA-256 of the exact checked rows;
failed requests and selected library identities retain ABI, symbol kind,
binding, applicable data size, named version provider and provenance.

Both `hal-power-adapter.json` and `summary.md` are finalized after input rehash
and cleanup, including on errors. Each attempt uses an exclusive `O_NOFOLLOW`
staging descriptor, ordinary single-link files, a captured canonical directory
identity and exact byte/digest checks. The complete pair is read again after
the later commit, including on retries; an earlier file disappearing or being
replaced without an exception still blocks the result. A separate
`output-confirmation.json` binds the retained pair's identities and hashes.
`ensure-reports` checks that confirmation and all closed gates; existence alone
is insufficient. The workflow only uploads/appends reports after this check.

Output errors stay blocked across at most three pair rounds. Exhaustion removes
only captured owned unconfirmed files. A substituted symlink, hardlink or
unowned ordinary file is preserved and explicitly diagnosed. Bounded removal
and diagnostic-write failures are returned to stderr as well as
`output-failure.json` when it can be retained; a failed receipt never licenses
stale success bytes. Source/cache manifests, actual libraries, consumed
headers, compiler and CRT/archive inputs are rehashed after the attempt.

## Independent review corrections

The original 15-file freeze `8qSaB8`, manifest SHA-256
`63a92d5b2ac984e7939ff8dae7314fd72507374b49f7249c9c83d85bee3e4047`,
was rejected and is preserved unchanged. Its exact-byte independent review,
SHA-256 `877b31a72e551e603aa783fdf8f2d6eb6db25e73ea81191cf75397a6c14a1ea7`,
confirmed exhausted output retries could retain successful JSON and that the
inherited Lights parser/audit did not gate symbol kind, data size or named
VERNEED provider. Its earlier passing JavaScript suite did not cover those
defects and is not approval of this correction.

The new Power-owned `hal-power-adapter-elf.mjs` reads bounded ARM32/ARM64 REL,
DYN and EXEC tables and compares symbol rows and version metadata with actual
GNU `readelf` output on Actions. The gate retains binding, visibility, reserved
indices 0/1, default/hidden versions, complete named VERNEED provider and flags,
and applicable OBJECT/TLS/COMMON size. A request for `required.so@V1` cannot be
repaired by `other.so`, an indirect-only declaration or another ABI. Strong and
weak imports receive the same checks. Function code lengths are recorded and
cross-checked between parsers; equality of function lengths is never required
between requester and provider. Untyped `NOTYPE` requests and unknown data-size
obligations remain unresolved rather than being inferred from provider names.
This conservative rule may block a real build until stronger evidence exists.

Every compiled object, transitive DSO, generated/static input, final ELF, stock
Power service and stock AIDL binding must carry unchanged Power binary/GNU
evidence. Static explanations additionally require one verified unversioned
object input, matching kind/applicable size and the independently parsed
`.symtab` of the very same final ELF checked through `.dynsym`. A DSO gap or
named-version request cannot be explained by a static definition. There is no
fallback to the old name-only audit.

The complete seven-module evaluated Lights/cache/runtime import closure is
bound before dynamic import, including `stream-ota.mjs`, which `native-audit`
imports statically. The six original helper hashes remain unchanged. The
additional source was independently read and hashed as 3,293 bytes, SHA-256
`aef2e654f6847b0b54a4bf36a60e2e47942f8fd25b0d5169067c5f9421de124d`,
Git blob `da7fb45dd6de2a8016a65446459e14b7ecb54161`; it imports only `node:fs`.
All seven modules are rechecked and captured in the hosted integrity ledger
before source verification and again before the cross-build. Changed helper
bytes require independent review; no consumer or vibrator helper is imported.
The C++ protocol core, versioned HIDL/AIDL/camera rules and all 82 contract pins
remain unchanged. Added local tests use synthetic table buffers and text only;
actual GNU/ELF/native, Android and both-ABI results remain pending Actions.

The later correction freeze `vcQ4Uc`, manifest SHA-256
`4a2d870f9fd5a12ad99de9452c97a679d45e43aa6bc0f7299c1f11c9802307ea`,
also remains rejected and preserved. Its review SHA-256
`4513fcdabc12cd992f12d32aad070668d52eb47766c67974a88187fd8634270e`
found three remaining ELF evidence defects and the unbound transitive module
above. Exercised output/receipt controls found no additional blocker; the
output code and workflow remain unchanged in this correction.

HIDDEN and INTERNAL undefined requests can now resolve only from definitions
within the same actual REL link group. An external DSO cannot satisfy them.
Static gap explanations count individual input definitions, require exactly
one explicitly unversioned definition with verified input hash, ABI, binding,
visibility and applicable kind/size, and require one corresponding definition
in the independent symbol table of the same final ELF. A versioned default
definition or duplicate definitions in one file cannot discharge the gap.

GNU comparison now requires `--section-headers` as well as symbol/version
output. Raw version-section identities, types, counts, addresses, offsets,
links, linked-section names and entry sizes are retained and independently
compared. Every VERNEED provider group, auxiliary record and VERDEF/parent
record is compared with its printed offset and association, including unused
records; complete versym rows are checked even when auditing `.symtab`.
Identical strings in different linked string-table sections do not excuse a
raw/GNU association conflict. These checks precede the evidence seal; missing
or conflicting GNU metadata rejects rather than falling back to raw tables.

The exclusive successor retained all 22 preserved draft files before finishing
the regression and evidence work. The focused JavaScript suite passes 45 tests,
including all eight hidden/internal external-provider cases, both versioned and
duplicate static-definition cases on both ABIs, unused VERNEED/VERDEF records,
same-count string-table substitutions, and a source failure before any build
that still rehashes all seven evaluated helpers in the real input ledger.
Association mutations must change the intended evidence; none may silently skip.
The review's unchanged test file is replayed separately: its four assertions
that the old defects remain present fail against the corrected candidate,
while its eight preservation/output/other strict controls pass. Separate
correction-oracle replays record every case and preserve the original test bytes.
The complete section-header requirement also rejects the original archived
GNU fixtures, whose old text lacks those headers. This is synthetic source
evidence only. Fresh independent review of the complete frozen bytes, the
parent's selected snapshot suite and hosted native results remain pending;
source approval and native/ABI readiness are unclaimed.

Independent hosted runtime work must still use a real remote AIDL V1 process
and vendor Binder driver, then the pinned Q HIDL clients through the real
`hwservicemanager`, independently of vendor `servicemanager`. Exact inherited
method/callback behavior, driver selection, service death and reconnect,
VINTF/MIUI callers, linker namespace, SELinux labels/permissions and actual
hardware/boot remain unresolved. The source recipe, host controls and even
successful ELF closure do not open any ROM or boot readiness gate.
