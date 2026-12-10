# Complete Android Q libselinux source lane

The candidate workflow
[selinux-existing-evidence.yml](../.github/workflows/selinux-existing-evidence.yml)
projects **existing run `48609271085` only**. Its sole dispatch input is
`source_run`, default `48609271085`; every other value is rejected before network
access. It performs no compilation, cache restore, ROM download or Android ELF
execution. Independent review and the main integrator's exact suite are still
required before dispatch. The projection has not run on GitHub yet.

`compat/selinux-q-platform-build/project-existing.py` authenticates the fixed
report artifact `16435966140` (145,938 bytes, SHA-256
`1396cb7193d40d1e576d5676954c748c8b7098c17bf901348d759f6b0c4da9e0`)
and evidence artifact `16434597392` (4,900,206 bytes, SHA-256
`4ccb195edf0d1d328ff04a5b92cf4335bf2ff88eca1d1c624bd829b4f495a822`).
Each API record must match its ID, name, run, source head `db8d4ab05b393230fbdeae73fd7c840baed4c10a`,
digest, length and unexpired state; downloaded archive bytes must also match.
The transport reuses the existing bounded source helper's deadline and HTTP
primitives. API tokens are excluded from the single signed HTTPS storage hop;
redirect chaining and transport retries are disabled. Metadata is capped at
32 KiB per artifact and the shared operation deadline is five minutes.

Archive entry/declared expansion bounds are 2,000 entries, 32 MiB total and
4 MiB per member. The projection validates every archive path/type and local
record, including unselected entries; symlinks, special files, duplicate names,
traversal, file/directory collisions, overlapping local ranges, encryption and
ZIP64 layouts reject. Only the pinned report and output manifest, then four
manifest-bound `elf-evidence/{arm64-v8a,armeabi-v7a}/{original,donor}.json` members
are decompressed into memory on the runner. Their combined 8,039,028 bytes fit
the 8 MiB selected-input ceiling. Full inventories/native outputs remain in
the authenticated runner-side archive; they are not written into the projection
artifact. The fixed 187,648-byte output manifest SHA-256 is
`743ab2afe87e46bc036618c5853473ea62ad1de8aca1b707fac89d89878fc763`.

The output retains all **147 gap records**: original ARM64/ARM32 **15/59** and
stock donor **16/57**, including every unsupported name/reason detail. Shared
details and exact symbol rows use array references to avoid duplicating the same
provider across donor/original closures. Column names and reconstruction rules
are embedded in the JSON. Each unsupported detail joins every retained same-name
import/export row; unavailable rows are counted explicitly. Other symbol gaps
retain request rows and every same-name candidate's ABI/provider identity, kind,
binding, version/default, visibility, size, section and value, including candidates
excluded by the checker's provider/version filters. Zero sizes, weak/NOTYPE and
IFUNC obligations remain visible. Provider traversal order is explicitly marked
as unproved runtime lookup order. Source-report counts/prefixes, provider identities
and closure traversal/import counts must agree; complete coverage is required.

The workflow uploads only `projection.json.gz` and `receipt.json` as
`vayu-a10-selinux-existing-gap-projection`. Expanded JSON is capped at **2 MiB**,
gzip at **512 KiB**, and the receipt at **4 KiB**, with byte lengths and SHA-256
values for both forms. These caps replace the initial 128 KiB sampled-diagnostic
proposal because the requested complete details can contain thousands of rows.
Any cap overflow, truncation, missing member, checksum/identity mismatch or unsafe
archive stops the workflow without publishing a partial projection. The artifact
does not assert full output-tree verification or compatibility. Historical
neverallow **5350/16/8**, all readiness gates and the original ELF checker/pins
remain unchanged. No `inspectBuild` change or libselinux rebuild is required.

Hosted run [48609271085](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48609271085)
on `db8d4ab05b393230fbdeae73fd7c840baed4c10a` built all **176/176 C units and
four libraries**. The four exact donor link traces, SONAME/DT_NEEDED and export
comparisons passed. Each original/patched pair also matched. Strict provider
checks still failed: **15 obligations per ARM64 variant, 59 per ARM32 variant**;
the stock donor closure had **16/57**. These are static proof obligations, not
counts of runtime failures. The 119,462-byte report has SHA-256
`a840c4bedec6dc62d3d80c6e9f1863b7f86076d42ad104dc442064c62d4a86df`.
All 1,254 recorded inputs remained unchanged. No Android ELF ran. The eight init
syntax probes remained blocked by missing `fs_avb/fs_avb.h` or generated
`system/core/init/subcontext.pb.h`; a complete Q init build is still unproved.

The small report cannot yet establish a provider-checker correction. ARM64's
15 gaps comprise eight `unsupported-elf-obligations` groups and seven data-size
obligations. Those eight groups contain 5,428 symbol diagnostics, but the report
retains only their counts, without reason codes or symbol rows. ARM32 has 59
gaps, of which the report projects only the first 32. Neither projection
identifies the matched definitions, their sizes or the ambiguous candidates.
Changing acceptance from these aggregates would leave the actual cause unproved.

| Visible obligation | Evidence still needed from the retained runner files |
| --- | --- |
| Provider symbol kind/range | For each ABI/provider, all unsupported reason counts and up to three symbol examples per reason, joined to original import/export rows. Include dynamic-symbol index, binding, type, visibility, size, value, section and version/default fields. If a range/section reason occurs, project only the referenced section and PT_LOAD/PT_TLS records from the same hash-verified DSO. |
| Data layout | Actual request/definition pairs for `stderr`, `stdin`, `stdout`, `__sF`, `tzname` and ARM32 `__stack_chk_guard`. Visible import sizes are zero, so equality with a nonzero provider size is not established. Source declarations must bind the consumer/provider revisions, ABI and concrete layout before any alternative proof can replace the existing check; do not copy a provider size into an unknown request. |
| ARM32 IFUNC | The visible requests include `strlen`, `strcmp`, `strcpy`, `stpcpy`, `memcpy`, `memmove`, `memset`, `__strcat_chk` and `__strcpy_chk`. Identify the exact matched resolver symbol/address and source revision, CPU-selection branches and possible target kinds/ranges. A defined IFUNC symbol or successful link alone does not discharge resolver behavior. |
| ARM32 weak kind | The visible `libcrypto.so` request for `getauxval` is WEAK/NOTYPE. Retain it and obtain its actual matched definition plus source/relocation evidence for the required kind. Weak binding is not grounds to skip it. |
| ARM32 lookup | The visible unversioned `__aeabi_memclr{,4,8}` and `__aeabi_memcpy{,4}` requests have multiple matches. Project every candidate's identity/version/binding/kind, requester direct dependencies and the closure's provider order. That order records traversal, not a proven Android namespace/global/local lookup scope. |

The upstream Q bionic reference already used elsewhere in this repository is
revision `290c0cb5044b643e5d6cbcb1a5b275541ca3a89e`. Its
[`linker/linker_soinfo.cpp`](https://android.googlesource.com/platform/bionic/+/290c0cb5044b643e5d6cbcb1a5b275541ca3a89e/linker/linker_soinfo.cpp)
is 22,589 bytes, SHA-256
`17e98820e2e4c838463f1f3a54c1f0b0f66e5e5b0f0a3e05058e2b83435e5f5e`.
Lines 157–180 check defined GLOBAL/WEAK symbols and version indices; lines
231–242 return the first matching GNU-hash symbol; lines 646–651 invoke an
IFUNC resolver to obtain the address. These are upstream lookup facts, not proof
of the MIUI donor's implementation, mapped symbol ranges, resolver outcome or
ROM namespace. They do not justify dropping kind, size, weak-import, range or
ambiguity checks in this lane. No checker semantics or source pins were changed.

The implemented follow-up above is a **runner-side projection of existing run evidence**.
The existing output
manifest binds `elf-evidence/arm64-v8a/donor.json` (3,890,939 bytes,
`51cdf1d9be5629c68992a5ca049471b414873a38e9b6d2f1bbb7ac0c0e7260a8`)
and `elf-evidence/armeabi-v7a/donor.json` (2,705,295 bytes,
`c787caa42d29adc3df86e9db55a3934c0e70ae0e5e203d32797ff111c7c787ce`).
Use the corresponding original evidence files to obtain the full gap
reason counts and all 59 ARM32 gap identities; no gap/detail sampling is allowed.
Verify file lengths/hashes against that manifest before projection.
Keep full inventories and ELF files on the runner and return only the bounded
diagnostics above. If the artifacts no longer contain those files, report that
fact before proposing another hosted build. `inspectBuild` remains unchanged
until this existing evidence is examined.
Historical neverallow **5350/16/8**, provider/consumer, policy-load, package,
flash and device-boot gates remain unresolved/false.

Hosted run `48581520071` on `5e820592bfc4e150a936ec83f268060e43283956`
accepted the first NDK depfile spelling and continued to the 42nd ARM64 original
source. The output manifest retained 42 objects (41 nonempty) and 42 depfiles;
no complete variant evidence or library was produced. All 1,096 inputs remained
unchanged. The final report remains blocked, SHA-256
`b38b2a522767d2076a5daf35a8ed4fd4cb43edc9a1dbe8d0ef5d1011f0b9d8aa`.

The next rejected spelling was the original pinned PCRE wrapper's literal
`include/../dist2/src/pcre2.h.generic`. Its source candidate admits only that
exact relation under `pcreQ`, requires the wrapper in the depfile, verifies both
records against the fixed provider revision and anchor hashes, and authenticates
the wrapper bytes before using the canonical target. Other Q aliases remain
rejected. A separate retained compiler error reports `strverscmp` undeclared in
`load_policy.c` within `#ifndef ANDROID`. The candidate adds the original Soong Q
global `-DANDROID` flag, rather than compiling that host-only branch. The evidence
is `platform/build/soong` revision `8fa121dc8905d109dc9461c7810c8d70449132f8`,
`cc/config/global.go:27`, SHA-256
`c035c3dc82cb0a6a61e29bea926e96525ecff75bf972c8fa36208c42c0cf4fdf`.
The original 44 source units, source/provider pins, link recipe and `-Werror`
remain; no declaration or implementation of `strverscmp` is added. This checks
the upstream platform source branch, without proving the MIUI compiler profile.
The two corrections still require an exact suite and hosted native result.

Earlier hosted attempt `48505305767` on `887b36010a65e5fd8d9f31732cd2e6f2c6726d89`
retained the first ARM64 original `src/booleans.c` compiler result: exit 0,
no signal/error and empty stdout/stderr, followed by rejection of a changed
output inode. No translation unit or library completed validation. All 889
recorded inputs remained unchanged; the report was blocked and unsealed.
Its SHA-256 is `bd69ef82e44baf2474c07214c865fef13391ff502118b00e743bacedd8c6c991`.
Donor closure remains blocked by 16 ARM64 and 57 ARM32 gaps. The exact mechanism
that changed the output inode has not been demonstrated.

The next source revision gives each compiler invocation an empty private staging
directory with mode 0700. Object, depfile, DSO and link-map destination arguments
point there; `-MT` still identifies the reserved final object. The report records
both requested and actual arguments. Final output names are reserved exclusively,
and their descriptors remain open throughout compilation and copying. Compiler
create-and-rename writes therefore require no final inode adoption.

Hosted run `48537851879` on `7bd76cd5d08799a5c10d7394ebc3c373ef6810ef`
passed the private-staging ownership checks for the first ARM64 original object,
then rejected its NDK header path before accepting the translation unit. All 890
recorded inputs remained unchanged; no library was built. NDK Clang emitted the
exact prefix `toolchains/llvm/prebuilt/linux-x86_64/bin/../sysroot/`.
The candidate depfile reader accepts only that prefix beneath the pinned NDK root
with a canonical suffix. It records the raw spelling and canonical path, then
opens/hashes only the canonical path through the existing alias and link guards.
Other aliases, including those that resolve inside the NDK, remain rejected.

Before copying, the reader checks directory ancestry, file type, single-link
ownership, complete output names and remaining byte budgets. Each staged file is
bound to a descriptor, measured and hashed, then copied through the original final
descriptor with readback and repeated pathname/descriptor identity checks. Source
substitution, aliases, extra files, missing successful outputs or changed final
reservations fail closed. A failed compiler may retain bounded partial output;
its exit/signal/error still prevents build success. Cleanup removes only validated
staged entries; a rejected staging tree is preserved. This revision has no new
hosted compiler, provider, policy-load or boot result yet.

Earlier attempt `48439976531` uploaded a stale source-preparation status alongside
`nativeBuildExecuted=true`; it was a checkpoint, not a final build verdict.
`output.failed` suppressed final input-integrity, error, summary and completion
files. Its report SHA-256 is
`0d801a393a76babfd1aca19a81c7b8952736670d7e49f6e15a093dcf792f6d1b`.
The local failure analysis is `vayu-selinux-failure-da24.json`. The diagnostic
correction was exercised by `48505305767`; it retained the failure rather than
validating a native output. Historical neverallow 5350/16/8
and all ROM, policy-load, package, flash and device gates remain unresolved.

Earlier hosted attempt `48343005482` on `743d52039cb9e012aead059037945261a96172fe`
stopped before cache validation or native work when the pinned BoringSSL root
request exhausted the existing three-attempt 429/502/503/504 handling with
HTTP 503. Its fourteen checked inputs remained unchanged. The small report
SHA-256 is `fbb72df217be19ba2f8bea4b74350636f92633449d98a59e90665c6e608c9262`.

The source-reuse candidate restores the retained
`vayu-a10-selinux-q-platform-build-evidence` artifact on the hosted runner,
defaulting `source_run` to `48334170005`. The upload paths share the build
output directory as their common ancestor, so extraction directly contains
`work/sources`, `tree-evidence`, `alias-evidence` and `work/frozen-inputs`.
The runner helper `compat/selinux-q-platform-build/restore-source.py` first
requires `source_run` to be a positive safe integer, selects exactly one named
artifact from the fixed repository/run API, and rejects expired, ambiguous or
oversized metadata. It downloads at most 16 MiB, requires the streamed length to
match the metadata, and closes responses on success or failure. A single HTTPS
storage redirect receives no GitHub token. A five-minute process alarm and
stream deadline cover metadata, download and extraction; transport and ZIP
corruption are never retried.

Before extraction, the helper accepts at most 2,000 entries and checks every
relative path, duplicate, file/directory collision, file type and compression
method. This is an extraction limit: a rejected archive with forged EOCD counts
can cause Python's ZIP parser to allocate more than 2,000 entry objects before
the count mismatch is rejected, while the archive stays within the 16 MiB cap.
Only regular files/directories with stored or deflated content are accepted;
symlinks, encryption and unsupported compression fail closed. ZIP64 directory
layouts reject, but bounded per-member local ZIP64 headers with ordinary
central-directory sizes may be accepted. Declared and streamed expansion are
limited to 32 MiB in total and 4 MiB per file. Existing output is rejected before
network or extraction;
new files use exclusive creation, and failure removes only the newly reserved
output root when its filesystem identity still matches. Partial archives are
temporary and cleaned up on failure. Archive metadata and CRC checks bound
transport; they do not authenticate source content.

The workflow requires the canonical layout strictly inside `RUNNER_TEMP`,
rejects unexpected or competing roots and directory aliases, and passes it
through the existing `--source-tree-cache` and `--source-dir` readers. It never
searches nested roots or evaluates restored JavaScript. Each used tree, source,
alias target and frozen input still requires its original Git object identity,
SHA-256 anchor and size limits as applicable. The artifact name and originating
run's conclusion provide no integrity authority. Existing provider, compiler
and readiness checks remain in force.

Missing or expired retained artifacts and malformed layouts stop the workflow.
A missing individual tree/blob may use the unchanged bounded Gitiles fetch;
invalid cached bytes, filesystem aliases or pin mismatches fail without a
replacement fetch. Frozen input omissions fail in the existing pinned reader.
The cache reader checks existing path components before its missing-file probe,
so dangling provider ancestors in tree, source and alias evidence reject with
zero replacement fetches. Genuine individual omissions retain the original
bounded Gitiles behavior. These R1/R2 corrections await independent review.
The artifact's seven-day retention and actual hosted extraction/revalidation
remain runner checks; no evidence payload is downloaded to the phone for this
correction. Source reuse establishes no native build, policy load or boot result.

Earlier hosted attempt `48334170005` on `0155ac3` prepared the pinned source set
and five exact upstream function comparisons, then stopped with
`Unsafe/duplicate cache provider entry` before native compilation. All 435
checked inputs remained identical. The report SHA-256 is
`d0f0caaf9869c1c9b33d2765172c0ea0f66e4bd931aa928e48cf466a3dfc4dbb`.
The exact rejected manifest row was not retained and remains unknown.

The published cache-schema correction accepts `@` in confined cache inventory paths,
matching versioned HIDL names emitted by the existing VNDK runtime producer.
Selected provider paths, hashes, source/ABI requirements, duplicate checks and
size limits remain mandatory. Rejections now retain a bounded escaped path,
cache kind, row index and reason. Eight focused controls pass, including a
producer-shaped HIDL row rejected by the old validator. This reproduces one
producer/consumer mismatch; it does not establish the exact cause of the hosted
failure. Retry `48343005482` did not reach that validator. Historical
neverallow 5350/16/8 and every ROM, policy-load, package, flash and boot gate
remain unresolved.

Earlier run `48263371928` passed the corrected hosted fixture stage but stopped before
native compilation when the frozen backport helper received HTTP 429 for
`q-property-service`. Its fourteen recorded inputs remained unchanged. The
follow-up obtains the same eighteen frozen source files sequentially through
the bounded Gitiles reader, including its three-attempt 429/502/503/504 handling.
Canonical base64, per-file bounds and the original SHA-256 pins are required
before the unchanged helper reads those local files. All three helper-module
hashes authenticate before either module is imported. This source correction
does not establish a build, init probe, policy load or boot result.

The source-retrieval correction was published and exercised by `48334170005`.
The cache-schema correction was published in `743d520` and remains unchanged
in this source-reuse candidate. No native build or Android execution result
is established by the source-preparation stage.
All ROM, policy, consumer, packaging, flashing and device gates remain false.

The earlier [system_ext backport](selinux-system-ext-backport.md) run
48061377975 passed isolated source controls. Its 35,662-byte report has SHA-256
`5922c66f7411133c110e3b9315aa6b444fee3cce4c86420264368a5d86552df8`.
The policy basis remains run 48029499436, report SHA-256
`6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938`.
Historical 5,350 neverallow statements, 16 failed checks and eight conflicting
allows remain unresolved. The inherited Q runtime `secilc -N` is not executed
or treated as strict validation.

## Build scope

The exact pinned Q `libselinux/Android.bp` selects **44 C translation units**
for its platform shared library. Nine common helpers alone do not establish a
library build. The source parser expands the default and library Android
branches, checks every source and flag, and excludes the host and vendor source
alternatives. Every selected C source is compiled separately for original and
patched variants on ARM32 and ARM64: 176 compile attempts and four links.
No source is replaced with a stub or omitted to obtain a successful link.

`pins.json` binds five exact upstream revisions and root trees. Each fetched
subtree is reconstructed as a Git tree object and checked against its parent;
each blob is checked against that tree. Reviewed SHA-256 anchors additionally
bind Android.bp, the export map, patch inputs and provider headers. The three
frozen backport JavaScript modules are hash-checked before dynamic import;
their exact patched hashes and Q/R function comparisons remain enforced.
The lane imports no shared native-audit or consumer parser.

Actual upstream header symlinks are resolved only within their pinned provider
tree, with cycle/depth checks. Their exact link blobs and complete target chain
are retained; the compiler receives the verified target bytes as a regular file.
Filesystem symlinks are never created. An optional bounded source-text cache is
read-only and receives the same tree/blob validation before reuse.

The native recipe uses NDK `27.2.12479018`, API 29, actual Q provider headers and
the pinned C flags. This is an explicit compiler recipe rather than a complete
Soong platform build. Modern NDK declarations, compiler diagnostics, missing
platform-generated headers, MIUI source differences, compiler runtime changes
or strict ABI obligations can still block it. A build failure remains visible.
The NDK compiler, linker, wrapper, builtins and consumed header hashes are
recorded. No generated platform headers or replacement function bodies are used.

Each successful compile uses `-MD`, including system headers. The report records
the exact source and every consumed header, its length and SHA-256, and its
verified Q tree or NDK provenance. Unregistered Q headers, unexpected external
includes, missing depfiles and omitted translation units block completion.
The eight original/patched init and property-service checks are syntax/header
probes on complete actual source files. Their first missing-header/compiler
diagnostics remain evidence of incomplete dependencies; they do not establish a
full init build, link, consumer relink, policy load or boot.

## Strict donor provider lane

The selected Q libselinux and its five non-bionic providers come from the
existing `.vintf-input` cache. The actual Q libc, libm and libdl come from
`.compat-input/donor/lib{,64}`; the corresponding donor linker provides the
`ld-android.so` obligations. Both exact cache paths, donor MD5/version, manifest
entries, file lengths, SHA-256 values, ELF ABI and SONAME are checked before use.
The workflow restores both existing caches and fails on a miss. It has no ROM
download, extraction or mount fallback.

The bionic hashes are supported by the bounded namespace report from run
48046733908 (576,118 bytes; SHA-256
`a3a1a080eb49ac06e5021ce294eb5c4af860c27eda003dcb1b180c1dbc314359`).
Its `priorHarnessSha256` fields identify the existing bootstrap cache.
**ARM64 cached bootstrap libm differs from the mounted ROM APEX libm.** This
diagnostic provider choice does not establish the ROM's effective namespace.

Links use absolute, verified donor DSO filenames, `-nostdlib`, `-nostartfiles`
and `-nodefaultlibs`, plus an explicitly identified NDK static builtins archive.
No `-l` or `-L` lookup can fall through to an NDK stub DSO. The complete linker
trace must match the eight intended donor DSOs. Link maps and command logs are
retained. Platform CRT integration is not claimed by this recipe.

The owned raw ELF inspector checks little-endian class/machine, ARM ABI flags,
loader/section mappings, dynamic tables, symbol/version tables and actual SysV
or GNU symbol-hash lookup evidence. It retains strong and weak bindings,
visibility, default aliases, exact version-provider names and symbol kinds.
Each complete VERSYM, VERDEF and VERNEED range must have a unique readable,
file-backed PT_LOAD mapping with matching virtual-to-file offsets. Address
arithmetic respects the ELF32 address width and safe ELF64 integers. Unmapped
pointers, missing tail bytes, BSS-only tails, overlaps and aliases are rejected.
OBJECT and TLS obligations require a nonzero, equal applicable size; ambiguous
NOTYPE and IFUNC resolver obligations remain blocked. Hidden/internal undefined
requests cannot be discharged by an external library. Exported function code lengths may differ.
Unversioned exports cannot satisfy version-qualified imports.

The closure recursively inspects every reachable provider and its imports,
including bionic and linker edges, separately for each ABI. Every weak import
is still required. Missing edges, wrong ABIs, duplicate provider choices,
ambiguous symbols, unsupported symbol or loader scope, wrong kinds and
unproved data sizes remain blockers. This deliberately conservative static
model does not prove Android linker behavior or runtime semantics. Original
and patched exports/DT_NEEDED are checked against each other and the actual
pinned donor; an audit failure cannot be converted into a compatibility pass.

## Boundaries and evidence

Native work and real ELF inputs are guarded to the selected GitHub-hosted Linux
x64 workspace in `lyanteo/vayu-miui-a10`, with the workspace also required as
the current directory. Only NDK compiler entry points run. Produced Android
ELFs, the donor linker and init are never executed. Compiler process groups
are killed after exit, timeout or output exhaustion. Each command has a
120-second deadline and a combined 2 MiB console limit; the workflow disables
core dumps and limits individual native output files.

Outputs require a fresh directory inside the approved temporary root. Every
existing path component is checked for symlinks; inputs and outputs reject
multiple hardlinks, special files and traversal. Source downloads have a
16 MiB aggregate ceiling, 4 MiB blob ceiling and bounded tree traversal.
Gitiles 429/502/503/504 responses receive at most two bounded retries. Remote
unavailability remains a recorded blocker. Output ceilings are 512 MiB,
6,000 entries and 64 MiB per file. Exhaustion is sticky. Evidence is retained
on failure; no input cache or original draft is cleaned up or changed.

Owned output inode identities and bytes are checked before replacement;
unexpected same-byte inode substitutes and modified/foreign reports are refused
and preserved. Every compiler object, depfile, linked library, map and probe
depfile is exclusively reserved before subprocess invocation; pre-existing
destinations are refused. Output flags must match those reservations exactly.
The reserved device/inode/type/single-link identities are rechecked after close,
then the resulting bounded bytes are retained for later integrity checks. A
compiler that replaces a reserved inode is blocked. Run `48439976531` observed
an ownership mismatch; the replacement mechanism and compiler cause remain
unknown. The diagnostic correction keeps this mismatch fatal and never adopts
replacement files. Compiler flags, source patches and selected providers are
unchanged.

Child close captures exit, signal, process error, timeout and cleanup facts
before reservation finalization can throw. The first 64 KiB of raw stdout and
stderr are retained separately, with full byte counts and truncation markers;
the existing combined command log remains capped at 2 MiB. Missing-header
summaries retain at most 32 names of 512 characters each. An ownership exception
carries both the command facts and any simultaneous invocation exception, with
`passed=false`, `outputOwnershipValidated=false` and `logPersisted=false`.

The report checkpoint saved with `nativeBuildExecuted=true` now explicitly says
`native-build-in-progress` and `incomplete-unsealed`, with build/ABI validation
and readiness gates false. That field tracks entry into the native build loops;
it does not validate a compilation or the earlier NDK path queries.

Four root-level diagnostic names have a separate guarded writer:
`selinux-q-platform-build.json`, `input-integrity.json`, `error.txt` and
`summary.md`. It owns each file from exclusive creation, pins its directory
ancestors, checks device/inode/single-link identity and byte hashes, and refuses
foreign or changed files. Its sticky budget is independent of invalid native
output. Finalization therefore attempts bounded failure/report/summary and
input-integrity persistence even when `output.failed` is set. Invalid native
output reports `blocked-output-invalid-incomplete`, `outputTreeValidated=false`
and `incomplete-unsealed`; it cannot receive a valid completion seal. If the
diagnostic guard also fails, the original failure is preserved and the guarded
write rejection is exposed to the caller and command log. A valid tree can
still receive a sealed blocked report; the seal binds evidence, not readiness.

The writer binds every directory from the filesystem root through its output
tree and checks their device, positive inode and type before effects and commit.
Directory link counts must be positive safe integers but may change as children
or siblings are created; a count of one is also valid on some filesystems. They
are not stable identities. Ordinary files still require exactly one link.
Enumeration rejects unreserved output directories, while directory or parent
substitution invalidates the writer even if the output root inode is unchanged.

Input integrity is rechecked after success and failure, including owned source,
the frozen module closure, roms.json, selected cache manifests/providers,
source/header inputs and toolchain evidence. A final output manifest binds
every file, and `completion.json` binds that manifest and the report/summary
facts. A missing or invalid completion seal invalidates completion claims,
even when an earlier partial report exists. The owned `verifySealedOutput`
helper checks the complete output tree and the report pair. Bounded report
artifacts contain conclusions and identities; complete source, symbols,
depfiles, maps, binaries and command evidence stay on the runner/artifacts.

Local source-only preparation is available on Android under the approved
temporary root with `--prepare-only`; it cannot open runtime/provider inputs
or invoke a compiler. Pure JavaScript tests use synthetic ELF Buffers that
are never saved or executed, filesystem fixtures, exact small upstream source
evidence and the prior bounded reports. Local source preparation or a green
Node suite is not a native build result.

The local source review exercised all 44 original C source files, 375 pinned
source/header files, the actual libcutils header alias and five exact Q/R
function comparisons. Focused JavaScript controls also verify the four small
policy/backport/namespace/VINTF reports; they retain their original checksums.
The final freeze carries the full test logs, source manifests and all earlier
blocked attempts. An interim preparation correctly reported input drift when
owned source files changed during its download; it is not a successful final
snapshot. The final selected evidence must have unchanged input integrity.

Remaining separate work includes a full Q init/platform build, static and
dynamic consumer coverage/relinks, exact MIUI equivalence, real ROM namespace
and runtime ABI behavior, policy integration and strict neverallow resolution,
Binder/VINTF/AVB requirements, packaging and all device/boot validation. No
phone partition, driver, init, updater, live data or live SELinux action is
authorized by this lane.


Koreksi setelah c5: run48365901955 berhenti pada GNU version requirement auxiliary sebelum native build. Koreksi ownership header/auxiliary dipilih hanya setelah review source dan kontrol malformed. Hasil native/policy load, strict neverallow dan readiness tetap false.
