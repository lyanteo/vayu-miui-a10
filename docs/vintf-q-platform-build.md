# Q0: unchanged Q full libvintf platform baseline

Status: **prepared source only; no hosted Q0 build or native control has run**.
This implements Q0 from [the adaptation design](vintf-q-source-adaptation.md).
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
| Entire donor export surface | Compare every dynamic donor definition, including weak/data/TLS/vtable exports: name, version/default/hidden state, binding, visibility, kind and data size. Preserve function sizes as observations without requiring identical machine code. Additional exports also block exact-surface acceptance. |
| Dependencies | Inspect actual ELF tables and cross-check corrected `symbolParser: 2` readelf results. Keep ABIs separate. Check each requester's own transitive closure and declared version provider, with a single actual donor provider per SONAME. Strong gaps block; unresolved weak imports remain reported. |
| Public Q client | One independently Q-compiled object is linked separately to donor and rebuild. Its 13 original static package-API controls must pass and agree on status and complete error text. No AOSP private-layout injection is attempted against MIUI. |
| Injected Q client | 33 controls call the actual static API with immutable owned XML/filesystem/property/runtime inputs through existing Q test seams. Missing roles, wrong HALs, bad runtime information and malformed packages must produce real failures. |
| Layout evidence | Record compiler field/base offsets and emitted vtable slots, plus native sizes/alignments. Exercise both old `HalGroup` virtual signatures, every Q converter virtual entry point, callback copies/early termination, model copy/move/assignment/container stride, nested kernel optionals, inline destruction, runtime overrides/cache flags and old shared-snapshot release. |
| Integrity | Record before/after hashes of cache manifests and every listed input, pinned source anchors, copied client headers, local implementation/dependency scripts and selected toolchain files; check these again in failure paths. |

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
not compile or execute Android code. A few regressions inject final file-output
boundaries into the same production finalizer to cover existing operational
errors, write-then-throw recovery, final check/evidence failures and exhausted
writes/removal diagnostics. Hosted compilation, real donor export
comparison and QEMU controls remain unexecuted until the parent dispatches.

An AOSP Q rebuild is **not automatically Xiaomi's exact ABI**. Full donor
layout/inline-access/vtable evidence, expanded consumer coverage and real
namespace/provider selection remain unresolved. So do the public extended-state
contract, kernel FCM5, complete VINTF/framework/HAL integration and boot. All
ROM readiness, installation, partition-write and device-test gates stay false.
