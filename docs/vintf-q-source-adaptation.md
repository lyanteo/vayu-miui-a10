# Q libvintf source adaptation: bounded implementation design

Status, 2026-12-08: **design only; no adapted library has been built**. Use the
pinned Q implementation as the public framework library and backport the AIDL
semantic units that fit its existing representation. Keep R-only kernel state
behind a separate private boundary. A Q rebuild with additive AIDL handling is
the smallest useful next experiment; it is not yet a complete solution for
vayu's kernel FCM 5 metadata.

The successful parser subset in run
[48041621348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48041621348)
remains the R parsing/model reference. The measured public-provider blocker is
run [48050021883](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050021883):
both donor `libandroid_runtime.so` ABIs request Q's static
`VintfObject::CheckCompatibility(vector<string> const&, string*, CheckFlags::Type)`;
the full R DSO has no definition. Its complete donor export-name gaps remain
57 ARM32 / 44 ARM64. Those counts are distinct from consumed requests.

The parent reports that consumer retry
[48064476892](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48064476892)
failed a shared test before scanning and that a correction/retry is in progress.
This design claims no new consumer counts from that attempt. The older
`EACCES` failure in `48061411154` also completed zero consumer trees. Read the
next actual consumer report before freezing an implementation's ABI scope.

## Evidence and source identities

Only small source text was fetched locally. No ROM, native inventory, ELF,
native executable, partition, driver or running-phone state was accessed.
The new owned project file is this document; no plan, workflow, script, shared
handoff or GitHub state was changed.

| Source | Exact revision | Verified commit tree |
| --- | --- | --- |
| AOSP libvintf Q, `android-10.0.0_r1` | `b97e5e203e886abdad78f6589943262a3a4aa94a` | `6fe4e505c9b03965593319125eba9c7d8ac9bb8b` |
| AOSP libvintf R, `android-11.0.0_r1` | `051c48ed6675fcc009bec5ae1d41108dbb4cf332` | `9b5c25ed92fb6ab85d6beac8deb536d06d61c458` |

The existing [library pins](../compat/vintf-q-integration/source-pins.json) and
[caller pins](../compat/vintf-consumer-closure/source-pins.json) were read without
modification. Twenty existing Q/R library-file hashes and four caller-file hashes
were verified. The caller files are Q/R JNI `android_os_VintfObject.cpp` and
Q/R hwservicemanager `Vintf.cpp`, at the existing exact revisions. The native
audit source pin and the other caller pins were not re-fetched in this task.

The reference corpus contains **77 source files / 568,870 decoded bytes**. Each
additional file is addressed by the exact libvintf revision above; its observed
SHA-256, byte length and Gitiles URL are recorded in the small reference manifest
`/data/data/com.termux/files/usr/tmp/opencode/vayu-vintf-q-source-design-20261208/evidence.json`.
Manifest SHA-256:
`f07debf86f2a4be153512a3e082d8b91bce280071ea524d2919f3a38abc0b7ec`.
This manifest records source observations, not a native build or an ABI result.
The largest decoded file is bounded below 192 KiB; this is not a source checkout.
The optional R `RuntimeInfo-host.cpp` fetch received HTTP 429 and is excluded
from the manifest and all claims about reviewed R source.

## What the source actually permits

| Reviewed unit | Source evidence | Consequence for the backport |
| --- | --- | --- |
| `ManifestHal` and `MatrixHal` | Q/R headers are byte-identical. Both already store `HalFormat`, name, versions/ranges and interfaces. | AIDL does not require enlarging these public structures. Their existing containers can own the additional values and survive ordinary Q copies/moves. |
| `ManifestInstance` | Q/R private fields remain `FqInstance`, `TransportArch`, `HalFormat` in that order. R replaces `getFqInstanceNoPackage()` with string helpers. | Keep every Q method and field; add internal formatting helpers. Do not remove the old exported method. |
| `HalFormat` | R appends `AIDL = 2` after `HIDL = 0`, `NATIVE = 1`; the underlying type remains `size_t`. | An appended enumerator can preserve existing enum representation. The string table has internal linkage. Actual per-ABI controls are still required. |
| `MatrixInstance` | R adds a leading `HalFormat`, changes both constructors and adds format-aware descriptions. | Freeze Q's constructors and complete field sequence. Keep AIDL format in the owning `MatrixHal`; do not copy the R instance class. |
| `HalGroup` | R changes the existing pure virtual iteration signature and adds `forEachHidlInstanceOfVersion`. | Freeze Q's entire virtual interface, including slot order. Use new internal nonvirtual helpers for AIDL. |
| XML converter interface | Q/R `include/vintf/parse_xml.h` is byte-identical, including all `XmlConverter<T>` virtual methods and the two exported converter references. | Retain that Q interface and actual Q-typed implementations. A converter reference or its vptr must never point to an R converter instantiated on R model classes. |
| `HalManifest` | Q stores `mMetaVersion`; R removes it and always reports the library maximum. Q's public structures contain `optional<KernelInfo>`. | Retain the field and Q legacy metadata behavior. Whole-file R header replacement moves nested members and is invalid. |
| `KernelInfo`, `MatrixKernel`, `RuntimeInfo` | R adds `KernelInfo::mLevel` and `MatrixKernel::mSourceMatrixLevel`; `RuntimeInfo` embeds `KernelInfo` before its strings. | These additions cannot be transplanted into Q public types. They affect nested allocations, vector stride, inline destruction and offsets after the embedded object. |

The decisive references are [Q HalGroup][q-halgroup], [R HalGroup][r-halgroup],
[Q MatrixInstance][q-matrixinstance], [R MatrixInstance][r-matrixinstance],
[Q HalManifest][q-halmanifest-h], [R KernelInfo][r-kernelinfo-h] and
[R MatrixKernel][r-matrixkernel-h]. Identical headers and unchanged field text
are useful design evidence, not proof of the shipped MIUI ABI.

### Keep the Q package contract as real code

[Q VintfObject.cpp, lines 493–606][q-package] already implements the missing
behavior. Its static entry point, lines 653–655, delegates to the **Q vector
overload**, which constructs `VintfObjectAfterUpdate`. Preserve that chain and
the private [after-update implementation][q-afterupdate]. In particular:

- Parse each package string as a manifest first, then as a matrix. Reject a
  malformed/unrecognized string with `BAD_VALUE`, and a second document in the
  same schema/type slot with `ALREADY_EXISTS`. Keep the diagnostic append order.
- Package documents replace the four role slots independently. Missing roles
  use the existing file/property/runtime dependencies. This is replacement
  metadata, not an arbitrary fragment merge API.
- Preserve missing-input checks, the two directional manifest/matrix checks,
  compatibility status distinctions, error prefixes and runtime flag handling.
- Preserve Q's injected `FileSystem`, `PropertyFetcher` and runtime factory
  behavior, cache retry rules, `skipCache` and lock ordering.

The pinned [Q JNI caller][q-jni] uses both nonempty package XML and the empty
vector plus `DISABLE_AVB_CHECK`. It also serializes returned smart-pointer-owned
models through the converter globals. The pinned [Q hwservicemanager caller][q-hwsm]
uses the old `getTransport` and `getInstances` names. Keep all of those methods.
An alias to R's instance method has neither the vector argument nor the
after-update replacement semantics.

Q/R `CheckFlags.h` is byte-identical: the object owns one `int32_t`; enabled bits
are AVB 0, RuntimeInfo 1, Kernel 2. `DEFAULT` is `DISABLE_AVB_CHECK`, not all bits
enabled. Keep the existing type, values and function signatures. For a later C
boundary, derive scalar booleans through these public accessors; do not cast the
private member layout or reinterpret `Type` as a different integer API.

### R AIDL is unversioned and uses a private surrogate

[R constants-private.h][r-constants-private], lines 24–29, defines
`kFakeAidlVersionRange{SIZE_MAX, SIZE_MAX}` and derives the fake version from it.
`0.0` is explicitly unsuitable to `FQName`/`FqInstance`. The surrogate has the
native ABI's `size_t` width. It must never become a cross-ABI wire value, an
actual AIDL interface version, or emitted XML version text.

The exact [R XML converter changes][r-xml] are bounded:

- `MatrixHalConverter` parses normal version-range syntax first, clears valid
  explicit ranges for AIDL, and inserts the surrogate range.
- `ManifestHalConverter` parses normal transport/version syntax first, clears
  valid transport/version values for AIDL with warnings, and inserts the
  surrogate version. Thus malformed `<version>1</version>` still fails before
  the AIDL ignore step. This is not newer versioned-AIDL support.
- AIDL `<fqname>ILights/default</fqname>` becomes an interface/instance with the
  private surrogate; a package in a manifest `<fqname>` is still rejected.
- Serialization omits AIDL `<version>` and empty transport and emits unversioned
  interface/instance names. R `parse_string.cpp::expandInstances` also hides
  the surrogate in diagnostics.

The full R parser/model test result is an oracle for those precise operations.
It does not prove framework ownership, package semantics, deprecation,
inheritance or kernel-FCM behavior.

## First implementation: Q base plus representable AIDL semantics

Build this as a diagnostic candidate on GitHub runners. Do not install it into
an image as part of the first experiment. The following is a proposed source
patch decomposition, not a list of files already changed.

| Unit | Exact source surface to change | Required behavior and dependencies |
| --- | --- | --- |
| Q0: baseline | Q's 21 `Android.bp` library sources plus `RuntimeInfo-target.cpp`; unchanged Q public headers | Rebuild original Q first with the established donor dependencies/toolchain configuration. Measure its difference from both donor ELFs before adaptation. An AOSP Q rebuild is not assumed to equal Xiaomi's Q build. |
| Q1: AIDL identity | `HalFormat.h`; a private constants header; `parse_string.cpp`; internal declarations for new string helpers | Append the enum value with the same underlying type and existing values. Port the R surrogate constants and AIDL-only formatting branches. Keep Q's RuntimeInfo formatter and all Q formatting exports. |
| Q2: XML conversion | Q `parse_xml.cpp`: `ManifestHalConverter`, `MatrixHalConverter`, `HalManifestConverter`, `CompatibilityMatrixConverter` | Port the AIDL operations above and the supported metadata reader logic. Keep Q converter classes, globals and virtual interface. Existing duplicate/interface/instance/error checks remain actual checks. Reject an unrepresentable R-only kernel attribute until the separate context is implemented. |
| Q3: instance lifetime and formatting | Q `ManifestInstance.cpp`, its declarations if needed, and Q XML/string call sites | Retain all Q constructors, copy/move operators and `getFqInstanceNoPackage()`. Add string helpers using existing format state; use them only at new AIDL serialization/diagnostic sites. `ManifestHal.cpp::forEachInstance` already constructs correctly tagged Q instances and need not become an R translation unit. |
| Q4: format-aware matching | Q `HalManifest.cpp::checkIncompatibleHals`, `checkUnusedHals`, `getHalNamesAndVersions`, `generateCompatibleMatrix`; Q `CompatibilityMatrix.cpp::addAllHalsAsOptional` and its internal matching helpers | Keep AIDL and non-AIDL providers apart before reducing instances to format-less `FqInstance` sets. Preserve legacy HIDL/native behavior on the original Q domain. Keep the old `checkCompatibility(matrix,error)` signature. |
| Q5: iteration without a vtable change | Q `HalManifest.cpp::forEachInstanceOfVersion`, Q `CompatibilityMatrix.cpp::forEachInstanceOfVersion`; file-local AIDL matching helpers | Keep the exact old virtual signatures, visibility and slots. Existing version-based Q queries retain their legacy HIDL/native behavior and exclude the new AIDL domain. AIDL queries carry explicit format through the owning HAL and use the surrogate only internally. Keep helpers local/hidden; add no public C++ export for them. Do not introduce the R `HalGroup` virtual API. |
| Q6: metadata ownership and merging | Q `HalManifest.cpp::addAll`, `getMetaVersion`; Q manifest/matrix serializers and `CompatibilityMatrix::getMinimumMetaVersion` | Keep `mMetaVersion` and the default programmatic `1.0`. Preserve old Q output on legacy objects. Explicitly support mixing accepted 1.x/2.0 fragments, retain the maximum source metadata version, and keep existing type/target-level conflicts. AIDL output requires a sufficient metadata declaration. Matrix output can derive its minimum from owned features without adding a member. |
| Q7: existing package integration | Q `VintfObject.cpp`, `VintfObjectAfterUpdate.h`, Q dependency injection | Retain the actual package algorithm. The first patch should reach it through real Q converters and models. Later kernel-context work must be a reviewed semantic extension inside this path, not a replacement of its static export by another method. |

Q4 needs special care. In the pinned R source,
`HalManifest::checkIncompatibleHals`, lines 194–213, collects instances from HALs
of the same name without an explicit format comparison, then passes format-less
`FqInstance` sets to `MatrixHal::isCompatible`. The existing negative control uses
ordinary HIDL `2.0`, which differs from the AIDL surrogate. It does **not** prove
that format is independently enforced at that reduction. Likewise, Q's optional
matrix merge lacks R's new format guard. Require an AIDL-versus-non-AIDL barrier
at the owning HAL before the tag is lost. Test equal numeric surrogate values
through programmatically constructed real models if XML restricts that value.
This is an uncovered source path, not a measured failure of run `48041621348`.

Q `MatrixInstance::isSatisfiedBy(FqInstance)` retains its old format-less
contract. It cannot become a general format-aware compatibility decision on its
own. Internal AIDL matching must supply parent format context. Callback objects
remain genuine Q `MatrixInstance` values, with no side table and no R field.

Duplicate detection and override removal need the same review at
`HalManifest::{shouldAdd,add,removeHals}`: the Q/R implementation keys ordinary
conflicts by package/major version and an empty override can erase all entries
of that package. Do not invent a format-scoped override policy from the enum
addition. Preserve existing Q cases, test the new mixed-format cases explicitly,
and leave ambiguous cross-format overrides unsupported in the first experiment
until their contract and actual selected XML are established.

For Q6, simply changing Q's `kMetaVersion` to `2.0` is incorrect: Q uses
`kMetaVersion.minorAtLeast(parsedVersion)`, which then rejects old major 1.
Use a reviewed private reader ceiling/validation path based on R's ordered
comparison, retain Q's stored field, and specify serializer behavior separately.
R accepts metadata below/equal to its ceiling by that comparison; do not claim
its complete acceptance domain from the string `2.0` alone. The proposed
backport must record intentional acceptance extensions and preserve diagnostics
for unaffected Q inputs. A 1.0 AIDL input may serialize at 2.0 to describe its new
features, while its stored source version stays available through the Q getter.

### Dependency boundary for this first patch

Use the same pinned API-29 NDK, Q libc++ `std::__1` headers/runtime, locale guard
and locale controls as the successful builder. Q's actual dependency list is
`libbase`, `libhidl-gen-utils`, `liblog`, `libselinux`, `libtinyxml2`, `libz`, plus
the real C/C++ runtime closure. Keep symbol versions and both ELF ABIs distinct.
Require strict link and transitive import checks for every library and harness.

The representable AIDL path uses Q `FqInstance::setTo(package,major,minor,... )`
and the pre-existing interface/instance operations. First prove that the exact
`SIZE_MAX` surrogate is accepted by the pinned Q `FqInstance` implementation and
donor provider on both ABIs; this review inspected the Q declarations but did not
rerun the prior helper control with the sentinel. It does not inherently need
R's `getFqName()` or `setTo(FQName,string)` methods. Those enter through the
larger R inheritance/deprecation implementation. Start with Q HIDL headers and
measure imports; do not add the existing two-symbol helper by habit. If a later
selected semantic unit needs it, retain the pinned helper, its independent Q/R
layout controls and complete donor dependency closure.

R's `hidl/metadata.h`, `android-base/result.h`, `expected.h`, `format.h` and fmt
are not necessary merely to parse an AIDL HAL in Q. A later inheritance/unused-HAL
backport must supply actual pinned HIDL metadata and a real dependency closure.
An empty metadata vector is not an implementation of inheritance. Keep those
obligations separate from the first AIDL patch and from a successful link.

## Kernel FCM: required second implementation, currently unresolved

Two source findings prevent calling Q0–Q7 complete vayu metadata support:

1. [R parsing][r-xml] adds device `<kernel target-level="...">` and matrix
   `<kernel level="...">`; its matrix combine retains each kernel's source
   matrix level. Q's public `KernelInfo` and `MatrixKernel` cannot own those
   values without changing their layouts.
2. Q `VintfObject.cpp`, lines 589–593, disables running-kernel checks whenever
   the device manifest contains **any** kernel object. R
   `HalManifest::shouldCheckKernelCompatibility`, lines 390–392, requires a
   nonzero kernel version before treating it as supplied kernel information.
   R `VintfObject::getRuntimeInfo`, lines 518–530, transfers the manifest kernel
   FCM level separately. A level-only tag must not suppress the running kernel
   requirement. Copying just the parser makes this behavior unsafe.

The complete semantic dependency chain is:

`KernelInfoConverter` + `MatrixKernelConverter`
→ `CompatibilityMatrix::{addKernel,addAllKernels,combine,addAllAsOptional}`
→ `KernelInfo::{getMatchedKernelRequirements,getMatchedKernelVersionAndConfigs}`
→ supplied-kernel selection in `HalManifest` / running-kernel selection in
`VintfObject` and `RuntimeInfo`.

The pinned [R kernel matcher][r-kernelmatcher], lines 72–244, groups requirements
by source FCM, filters kernel major/minor and levels, distinguishes unspecified
kernel FCM from explicit kernel FCM, rejects an unspecified level for R-or-later
requirements, checks minimum LTS and conditional/config requirements, and keeps
meaningful mismatch errors. Its `merge`, lines 251–275, also rejects conflicting
version, config ownership or kernel level. Q's optional merge cannot replace
that logic. R `RuntimeInfo-target.cpp` is byte-identical to Q, so the new FCM
semantics are not a different kernel-reading implementation.

### Proposed private-context boundary

Keep the Q public model and all Q allocation/destruction paths. For the advanced
check, use a private owned context containing the original selected XML bytes,
their role/source identities, explicit kernel level and source-tagged matrix
kernel requirements. A private R parser/model component, isolated under a
different C++ namespace and hidden symbols, can own R representations. The
already successful diagnostic R DSO is a semantic reference; its current exported
C++ namespace is not an isolation boundary.

If the context is a separate DSO, its only public surface should be C with:

- fixed-width statuses/flags and explicit byte lengths;
- opaque handles with one defined release operation;
- caller-owned output buffers, or an explicit same-module byte-buffer release;
- copied scalar/string kernel version/config/AVB/policy data from Q runtime
  providers, with an explicit absent-versus-empty distinction;
- no Q/R models, STL containers, exceptions, `std::function`, `shared_ptr` or
  ownership of caller memory crossing the boundary.

Translate Q flags by semantic bits, and preserve all Q package classification,
duplicate detection, fallback selection, status/error ordering and runtime
factory behavior on the Q side. Do not delegate the vector API to a stock R
`VintfObject::checkCompatibility()`: R has no after-update package operation and
has different kernel selection semantics. The private component supplies the
additional parsing/combination/kernel decision; it does not choose unrelated
filesystem inputs or bypass Q's checks.

A call-scoped context must retain the **actual selected source bytes**, including
fallback fragment files and their source matrix levels. Q has an injectable
virtual `FileSystem` with `fetch`/`listFiles`; a private recording adapter can
capture a coherent input set through that existing dependency interface. The
adapter must not refetch an unrelated mutable tree for R after Q has selected
its snapshot. Package documents and source fallbacks must produce the same
selected roles, and an inability to reconstruct that provenance is an explicit
failure. Cache hits, `skipCache`, after-update child caches and existing virtual
getter overrides require controls before this capture approach is accepted.

This leaves a material API question: arbitrary Q value copies and public
converter calls cannot automatically retain R-only kernel metadata. Q
`HalManifest`/`CompatibilityMatrix` copy/destruction can be compiled inline in
the caller; `KernelInfo` and `MatrixKernel` have no extension owner. An address
registry, an aliasing `shared_ptr` around an original snapshot, or an out-of-line
copy method cannot make all such copies carry new state. JNI also calls the
public serializer on returned objects. A private check context therefore solves
only a bounded check operation; it does not prove lossless public R-metadata
serialization or extended compatibility on arbitrary copied Q objects.

**Keep this as an open design gate.** Before claiming complete framework
integration, choose and validate an explicit contract: preserve Q model methods
as Q views and keep all extended operations in a separately owned private API,
with every affected caller/report path accounted for; or revise the integration
boundary after the actual consumer audit. If callers require lossless extended
state through arbitrary unchanged Q objects, neither a side table nor a generic
R facade meets that requirement. Full vayu support is blocked until this is
resolved; Q0–Q7 should reject rather than silently discard unrepresented kernel
attributes. Do not describe that rejection as completed vayu support.

## Meaningful hosted controls and acceptance order

All native builds, ELF inspection and execution belong on hosted runners. The
following controls are future work; none ran in this documentation task.

| Gate | Required positive and negative evidence |
| --- | --- |
| 1. Original Q baseline | Build unchanged pinned Q and the candidate separately for ARM32/ARM64. Compare each with actual donor exports, versions, binding, visibility, symbol kind and relevant data sizes. Keep the 57/44 R gaps visible as historical controls. Do not excuse a candidate's absent original export because the current consumer subset does not import it. Resolve or explicitly block on MIUI-versus-AOSP differences. |
| 2. Independently Q-compiled clients | Compile consumer translation units with frozen Q headers, without adapted headers or LTO. Link/load them against the candidate using the donor runtime. Exercise Q `VintfObject`, both `HalGroup` specializations, returned models, converter globals and `RuntimeInfo` overrides. Check complete layout/offset and vtable records, not only `sizeof`; inspect original donor accesses where source equivalence is unknown. |
| 3. Lifetime and callbacks | Q-create/candidate-read, candidate-create/Q-read, stack and heap objects, copy/move/assignment, vector stride, nested optionals/containers, Q-inline destruction and last-owner release on each side. Copy callback values past callback return, test early termination, release old shared snapshots after a cache refresh, and check references only during their defined lifetime. Use sanitizers where the hosted environment supports them, with separate real donor-runtime controls. |
| 4. Real package API | Call the original static signature through a Q-compiled client. Test empty vector, each single replacement slot, all four replacements, omitted-role fallback, duplicate manifest/matrix per device/framework type, malformed first/later XML, wrong schema/type, null/non-null error pointer, prefilled error text, missing files and a demonstrably incompatible HAL. Compare status **and** diagnostic behavior with original Q on legacy inputs. Instrument injected filesystem/property/runtime dependencies to establish actual selection and call behavior. |
| 5. Flags and kernel choice | Test DEFAULT, all enabled, zero, disabled runtime, disabled AVB and disabled kernel independently. Use real incompatible runtime/AVB/config inputs, not status stubs. Retain Q's existing supplied-kernel semantics for legacy cases; separately prove that an R level-only tag still checks the running kernel and that a real supplied kernel follows the reviewed extended contract. |
| 6. AIDL end to end | Through the real Q static API, pair a required AIDL matrix with correct identity, missing service, wrong package/interface/instance, optional requirement, regex match/mismatch and non-AIDL providers. Include a same-surrogate numeric non-AIDL model and a mixed-format optional-matrix merge. Assert identities and format, not merely acceptance. Use all three unchanged vayu AIDL fragments from the pinned report. |
| 7. Metadata and merge | Legacy Q parser/status controls remain controls. Add metadata 1.0/2.0 AIDL parse→copy/move→serialize→reparse; no surrogate or fake HAL version in XML. Test 1.x/2.0 merge in both orders, malformed numeric versions, versions beyond the reader ceiling, duplicate interfaces/instances, type/target-level conflicts, override/disable semantics and retained Q getter results. Keep R-only-kernel refusal visible until its gate is implemented. |
| 8. R kernel context | Same major/minor with adequate/inadequate LTS; missing/wrong config; matched/unmatched conditions; source FCM below/equal/above explicit kernel FCM; unspecified kernel FCM with pre-R versus R requirements; repeated/conflicting kernel merges; level-only manifest; supplied versus running kernel; stale/missing context and source mismatch. Compare actual R model results and diagnostics on the same captured bytes, with agreed Q orchestration differences asserted separately. |
| 9. Actual framework/ROM integration | Read the completed expanded consumer audit, then account for executable, weak, data, dynamic-lookup and reachable provider evidence. Verify actual linker namespaces/provider choice and any private DSO/helper closure on the candidate layout. Run the full selected manifest/matrix combination, VNDK/SystemSDK/SELinux/AVB requirements and inheritance/deprecation checks. A passing parser, link or synthetic scenario does not satisfy this gate. |

The original parser harness deliberately obtains `ALREADY_EXISTS` after a second
document. That remains a useful parsing control, but cannot serve as the
positive package-compatibility test in gate 4. Add real compatible and genuinely
incompatible four-role snapshots and assert the dependency reads. Likewise,
`71/71` parser fixtures and five model controls are retained evidence, not a
substitute for these framework controls.

## Implementation sequence and limits

The next reviewable code change should contain the pinned unchanged-Q build,
Q-header consumer controls and Q1–Q7's representable source changes, with a
machine-readable list of every changed semantic unit and exact input/output
source hashes. The candidate must keep the complete original Q dynamic export
surface, names, versions, ABI and visibility; any extra implementation helpers
stay local/hidden, and the build adds no public C++ entry point. Keep upstream
text intact and generate reviewed copies or patches. Do not add a general R
facade as an initial workaround for the missing static symbol. The real Q
implementation already supplies that API and its ownership contracts.

After the Q baseline and first controls pass, prototype the private kernel
context on fixed captured inputs. Resolve public serializer/copy provenance
before wiring it into cached framework getters. Only then run a full ROM VINTF
scenario. Pin actual scenario inputs; a missing donor FCM-5 framework matrix or
an unmet device matrix requirement must remain an incompatibility, not be fixed
by declaring a newer level or changing VNDK text.

Unsafe shortcuts excluded from this design are: Q/R raw casts; static/instance
symbol aliases; success/error stubs; new public data fields or virtual slots;
using object padding, fake config keys or another public field as hidden state;
process-global address side tables for copied value objects; surrogate-based
format inference; silent loss of kernel/source FCM during projection; disabling
runtime/kernel checks for a level-only tag; empty inheritance metadata; and
unversioned import/provider exceptions justified only by equal symbol names.

Open evidence includes the completed consumer retry, exact shipped MIUI source
equivalence/layouts, cross-format override policy, the public extended-state
contract, provenance across cache/virtual getter paths, actual FCM-5 framework
requirements, inheritance metadata and complete ROM namespace behavior. No
implementation, layout, lifetime, FCM-5, framework/HAL, packaging, flash or boot
gate is opened here. `readyToPackage`, full-VINTF validation and device-test
status stay false.

## Additional source anchors from this review

These are observed hashes of exact-revision source bytes, not pre-existing
project pins. Existing Q/R `VintfObject`, `HalGroup`, `HalManifest`,
`MatrixInstance`, `KernelInfo` and `RuntimeInfo` header pins remain in the
unchanged pin files linked above.

| File / role | SHA-256 |
| --- | --- |
| Q `Android.bp` | `947148e56bd7d0f654eab0084f934350184de6d045d2d5d5a09b6b7d25ffeefb` |
| Q `parse_xml.cpp` | `cd08f89c01147df03811c171e1d1f205464cb884d0e04b13a646d06c8dc4463f` |
| Q `HalManifest.cpp` | `10e63f4b263353fba69376a39f4fd637fc66ac2b7a90be947ad2fb7b24b4872e` |
| R `HalManifest.cpp` | `9addbd01ecd2b6c6c79124de2a7c8ab2aacc1174cb8ddb93765d87d70afbc586` |
| Q `CompatibilityMatrix.cpp` | `4508e6926f10118ceb4f979cda5fda270764f8c2d74b52971a7ad0a1318a941c` |
| R `CompatibilityMatrix.cpp` | `cc2db7ae8eee9a08a6a496fe115ed844b1694b83268dac09439519f87bb15b36` |
| R `KernelInfo.cpp` | `c1fe6c31b73c14f9864e51ea609704ea6ca073cbe011467dedf72f4c5ea26b3d` |
| R `constants-private.h` | `599da3fe882d9f318a30d134f00f4912cdd67469a3eb744dfcb0c4ae0f4cd919` |
| Q/R `include/vintf/ManifestHal.h`, identical | `bf2d628250c224f0536b0da1e53fd22ba821b05209558c9fd9d56ecd52c54b8f` |
| Q/R `include/vintf/MatrixHal.h`, identical | `04b35b0ea1230ac3b7ee9591f734d2adf2fc8bd41f91be1987fe2e77f7da158a` |
| Q/R `include/vintf/parse_xml.h`, identical | `13267967ae209457b75ac40fee0501f82c47b0fd14cd8a5f83e0088b85269cff` |
| Q/R `include/vintf/CheckFlags.h`, identical | `36b7f1f705c25cf6d58882627d6e29c6ba376c6d11ff1042ed27d4d760366bf9` |
| Q/R `RuntimeInfo-target.cpp`, identical | `ec48739aedcae379129c195aed0b1b0e168dd9d967fbaaa1f2ad736b8032bb2a` |

[q-halgroup]: https://android.googlesource.com/platform/system/libvintf/+/b97e5e203e886abdad78f6589943262a3a4aa94a/include/vintf/HalGroup.h#101
[r-halgroup]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/include/vintf/HalGroup.h#126
[q-matrixinstance]: https://android.googlesource.com/platform/system/libvintf/+/b97e5e203e886abdad78f6589943262a3a4aa94a/include/vintf/MatrixInstance.h#62
[r-matrixinstance]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/include/vintf/MatrixInstance.h#77
[q-halmanifest-h]: https://android.googlesource.com/platform/system/libvintf/+/b97e5e203e886abdad78f6589943262a3a4aa94a/include/vintf/HalManifest.h#176
[r-kernelinfo-h]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/include/vintf/KernelInfo.h#71
[r-matrixkernel-h]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/include/vintf/MatrixKernel.h#70
[q-package]: https://android.googlesource.com/platform/system/libvintf/+/b97e5e203e886abdad78f6589943262a3a4aa94a/VintfObject.cpp#493
[q-afterupdate]: https://android.googlesource.com/platform/system/libvintf/+/b97e5e203e886abdad78f6589943262a3a4aa94a/VintfObjectAfterUpdate.h#34
[r-constants-private]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/constants-private.h#24
[r-xml]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/parse_xml.cpp#551
[r-kernelmatcher]: https://android.googlesource.com/platform/system/libvintf/+/051c48ed6675fcc009bec5ae1d41108dbb4cf332/KernelInfo.cpp#72
[q-jni]: https://android.googlesource.com/platform/frameworks/base/+/57bb140be9e48cf08acba131f7463e461777bb8e/core/jni/android_os_VintfObject.cpp#62
[q-hwsm]: https://android.googlesource.com/platform/system/hwservicemanager/+/2f6fdb3bd53ee11afc79d2d7bf59c03d40461f71/Vintf.cpp#29
