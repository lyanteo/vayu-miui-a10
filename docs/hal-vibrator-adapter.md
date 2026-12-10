# Q HIDL to R stable AIDL V1 vibrator diagnostic

Status: run `48465150379` passed source verification and host core controls with
unchanged inputs, then rejected donor ARM32 libc metadata before Android
compilation. This source correction awaits parent review and hosted validation.
No service, guest, manager, driver or hardware test has run. All ROM, installation,
packaging, flash and boot gates remain false. The files are independent of the
power adapter and do not change any plan, ROM, policy or existing HAL.

The adapter implements the real Q `android.hardware.vibrator@1.3::IVibrator`
interface, including inherited 1.0, 1.1 and 1.2 methods. It connects to the
existing remote `android.hardware.vibrator.IVibrator/default` generated AIDL
V1 service. These are different protocols; neither the source VINTF fragment
nor any interface name is an alias. Stock AIDL services and fragments remain
necessary. The selected donor advertises HIDL 1.2; its optional framework matrix
permits 1.0–1.3. Proprietary MIUI callers and the final advertised version still
need review.

`core.cpp` and `core.h` are the production translation and session code consumed
by `android.cpp`. The host fixture calls this same code, including the exact
synchronous reply template; its backend boundary represents an in-process
contract fixture, not Binder or a generated service replacement.

| Input or result | Translation |
| --- | --- |
| HIDL 1.0 effects | `CLICK=0`, `DOUBLE_CLICK=1` only |
| HIDL 1.1 effects | Above plus `TICK=2` |
| HIDL 1.2 effects | Above plus `THUD=3`, `POP=4`, `HEAVY_CLICK=5`, `RINGTONE_1..15=6..20` |
| HIDL 1.3 effects | Above plus `TEXTURE_TICK=21` |
| Strength | Named `LIGHT=0`, `MEDIUM=1`, `STRONG=2` switches |
| Invalid or later-version effect/strength | `BAD_VALUE`, zero length, no proxy lookup or side effect |
| Known valid effect absent from successful supported-effects catalog | `UNSUPPORTED_OPERATION`, zero length, no perform call |
| `on(uint32_t)` | Reject values above `INT32_MAX`; preserve zero and valid milliseconds; AIDL callback is literal `nullptr` |
| Amplitude | Accept 1–255 and divide by `255.0f`; zero or larger inputs fail before lookup |
| Perform success | Require `0 < length <= UINT32_MAX`; return length synchronously; the generated R interface actually returns `int32_t`, so values above `INT32_MAX` cannot occur on this wire |
| Unsupported/illegal argument exception | HIDL `UNSUPPORTED_OPERATION` / `BAD_VALUE`, zero length |
| Other service exception or invalid successful length | `UNKNOWN_ERROR`, zero length; bounded diagnostics preserve original service-specific codes |
| Binder death/other transport failure | Discard cached strong proxy; failed synchronous HIDL transaction; local perform reply closure still runs once with `UNKNOWN_ERROR`, zero length before return |

All shared effect, strength, status and capability values have assertions
against the pinned generated types. Arbitrary Q enum integers never become
AIDL enums. The native boundary maps validated names with switches.

Capabilities and supported effects are queried successfully before registration
and cached per strong proxy. The proxy must be remote, alive, exactly interface
version 1 and hash `eeab78b6096b029f424ab5ce9c2c4ef1249a5cb0`. Missing service,
failed query, wrong hash or version cannot register a healthy HIDL adapter.
An empty effects list is legitimate for a timed-only vibrator, but does not
make any effect supported. Unknown returned AIDL effects cannot validate
unknown incoming Q effects.

External control requires `CAP_EXTERNAL_CONTROL` (8). Normal, confirmed disabled
mode selects `CAP_AMPLITUDE_CONTROL` (4); confirmed enabled mode independently
selects `CAP_EXTERNAL_AMPLITUDE_CONTROL` (16). Mask **24** therefore supports
amplitude after a successful explicit enable despite having no normal amplitude
bit, and declines amplitude after an explicit disable. Initial, failed-change
or reconnected state is unknown because V1 has no state getter; if external
control exists, both amplitude bits are required while either mode may be
active. With no external-control capability, the normal bit applies. Queries
never issue a hidden mode change or infer that reconnection reset vendor state.

The production `Backend` cannot accept an asynchronous callback: its signature
uses `std::nullptr_t`, and the actual generated proxy receives literal
`nullptr` for both `on` and `perform`. `performAndReply` keeps the HIDL closure
on the stack, invokes it exactly once before returning, and releases the session
mutex first so callback reentry is safe. No borrowed debug FD, death cookie or
reply closure is retained. On a dead `isAlive()` observation the current request
fails; a later caller request reconnects and preflights. A transport failure
never automatically repeats a possibly applied operation. Return success means
the service accepted a command, not that hardware worked.

`service.cpp` explicitly initializes the actual R `ProcessState` with
`/dev/vndbinder` and checks its reported driver name. It waits for complete
preflight, then registers the generated HIDL service through hwbinder. Startup
and error messages occur at powers of two. The supplied init, Android.bp and
VINTF files are offline source candidates only. Android.bp builds both ABI
suffixes; the candidate init selects the ARM64 executable, and only one ABI may
be registered in a future product. No module was added to a product or image.

The entire immutable source catalog is in
`scripts/hal-vibrator-adapter-pins.mjs`. Source identities include:

| Source | Exact commit | Exact tree |
| --- | --- | --- |
| Q hardware/interfaces | `4dd458dab6c7a29fc5394fd20b1e7931a3caabec` | `133ca50d3bd7365d3f7d5ce77dd08410dc2cc140` |
| R hardware/interfaces | `3fe3ba022e4da87110ca194b3ce6ad03f3c86e23` | `9c23ff5b6a7e2dc1b0ca87cd21b8712cf03e9b8c` |
| Generated VNDK30 bindings | `5f9884aa352825291757dfd6694b874ad8c1805e` | `b4003df94aa31ffc53655ff075857b3486b9ff3d` |
| R frameworks/native | `b8293fd0e0fdf278b0adc7315bf04fafd48b9ca7` | `5bc4942b01f746a803ffe4019217cf97275caa3a` |

Each contract, immutable API V1 snapshot, generated HIDL header, generated AIDL
header/source, Q/R framework JNI caller and inherited IBase contract is hashed
individually. Q libc++, compiler-runtime, Q compiler/Soong and R private loader
source pins are inherited read-only from the Lights profile. Gitiles commit and
tree must match on every run; both ABI snapshots verify every binding anchor.
Every compiler dependency is checked against its immutable Git blob, with
separate SHA-256 records for project and NDK dependencies. No generated
interface is stubbed and no upstream file is patched.

The diagnostic workflow is manual. It refuses phones, ordinary Linux,
self-hosted runners, forks, different workspaces and noncanonical output roots
before real operations. Its first inline guard checks actual cwd and ordinary
canonical workspace/temp directories with no-follow directory descriptors before
checkout or setup. The post-checkout source guard, `--guard`, normal/prerequisite
and summary entry points repeat actual canonical/type/identity checks before
side effects, rather than accepting environment claims alone.
It only restores the existing checksum-pinned caches;
there is no cache save, image overlay, native Android execution or dispatch
from the runner. The stock vendor image is read with debugfs, without mounting
or executing any ROM file. The local validation path only reads small source
and runs Node controls.

Hosted native obligations in the prepared workflow:

1. Verify all source revisions, trees and file hashes; compile the real core
   fixture with ASAN/UBSAN on the host and execute exhaustive version/effect/
   strength, timeout, all amplitude steps, capability, status, length,
   exactly-once reply, cache, death and next-request reconnect controls.
2. Re-run the unchanged Lights build profile as a prerequisite. Its helper
   SHA-256 is fixed at
   `f6714a9820d8e8af94d51a6179b051fc6ee7975c8624bfbc228ce92c62e67883`.
   Actual successful Lights run `48061397603` and its 53 verified source pins
    are precedent only. The corrected catalog contains 74 files and 14 repository
    identities; run `48465150379` verified the earlier 72-file/13-identity catalog.
    The fresh reused build must reproduce default-versus-baseline
   ARM64 API29/API30 atomic IR, LDXR/STXR ordering, real builtins extraction and
   weak `memfd_create` rejection; no Lights result counts as vibrator validation.
3. Preserve the vibrator wrapper and generated `IVibrator.cpp` API29 rejection
   controls for all three actual API30 availability errors. Only after proving
   the exact R Binder NDK exports, compile core/wrapper/service and generated
   `IVibrator.cpp`, `IVibratorCallback.cpp`, `CompositeEffect.cpp` for both ABIs
   with API30 declarations, Q `std::__1`, API29 CRT and real Q core bionic.
   ARM64 uses `-march=armv8-a -mno-outline-atomics`; the final ELF and extracted
   inputs must remain free of outlined helpers, CPU probes and `memfd_create`.
4. Link actual selected R HIDL/AIDL, Binder, utilities/logging and separately
   audited R private loader proxy providers. Preserve exact ABI, requested
   symbol version, each DSO's own transitive DT_NEEDED reachability, and the
   original strong/weak Bionic checks. An additional audit includes every weak
   import, not just Bionic. A second, vibrator-local **binary ELF/GNU metadata**
   gate preserves binding, symbol kind, size, reserved version indices and the
   exact named VERNEED provider. It checks GNU version name/hash agreement,
   correlates dynamic/section metadata with file-backed PT_LOAD/PT_DYNAMIC and
   uses each requester's own transitive ABI/provider scope. An `OBJECT` request
   cannot resolve to `FUNC` or `TLS`; positive encoded OBJECT/TLS storage sizes
   must match exactly. Function code lengths remain evidence and are never used
   as data-size constraints. A same-name/version symbol in another reachable
   DSO cannot substitute for the named version provider. All reachable eligible
   same-name/version candidates remain in evidence, including definitions outside
   the named provider. A correct named provider cannot hide an incompatible
   competitor. Multiple eligible definitions remain an ambiguous binding
   obligation even if their kind and size agree; filenames and SONAMEs alone do
   not prove selection. IFUNC resolver/selected-target ABI is also unproved and
   blocks this static gate. Missing or conflicting
   GNU evidence rejects inspection. Static explanations require unique verified API29
   CRT/LLD-extracted archive definitions and final ELF definitions; no DSO or
   versioned gap gets that explanation. No SDK stub DSO is linked.
   The binary gate applies to service/generated objects, every selected DSO,
   extracted static inputs, the final ELF and actual stock provider closure.
   Unencoded request kinds (`NOTYPE`) remain explicit blocking obligations,
   including ET_REL references; linking does not manufacture caller type proof.
   A zero/missing OBJECT/TLS request size has no positive storage bound to compare
   and remains a blocking unobservable obligation, without inventing a size. Unique unversioned
   ET_REL static explanations additionally require input/final kind and data
   metadata; they never exempt a DSO or versioned request. The existing Lights
   checks and imports remain unchanged. No other worker's parser is imported.
5. Separately read the actual ARM64 stock vibrator service, implementation,
   generated AIDL and transitive effect/soc libraries from the verified vayu
   vendor cache, using the same real provider set. Missing edges or strong/weak
   symbol gaps fail this gate. ARM32 stock service presence is not assumed;
   both adapter ABIs still require independent actual provider audits.
6. Revalidate cached runtime/libc++ inputs even after errors, and hash the vendor
   image before/after its audit. No pass survives failed integrity. Upload only
   bounded `hal-vibrator-adapter.json` and `summary.md` in the review artifact.
   Full build commands, logs, dependency records, static inputs, ELF evidence
   and any cross-built files are a distinct GitHub-only artifact. They must not
   be downloaded to the phone as part of a small-report review.

The original 15-file freeze `cfb366e48f07128b45e4d38684cb2dc949677c8472f1b8921e8643e29e1925ce`
was blocked by independent review, preserved separately, and excluded from
publication. Review SHA-256:
`1cad099a7dbe65d968dd482ea485c3634bacba6bcf471f9a4b35d2444184bfd5`.
This correction addresses its VIB-1 mode-capability selection, VIB-2 missing
binary type/size/named-provider metadata and VIB-3 exception-unsafe finalization.
The source catalog, protocol behavior, API availability controls and Lights
helper hash are unchanged.

The hosted runner and pure-JS regression fixtures now call the same production
orchestration/finalization functions with explicit external boundaries. Cleanup
failure is caught, the first error stays sticky, and the input hashes are
independently rechecked. JSON and summary each receive up to three independent
write/readback attempts, including blocked retries after partial writes or
write-then-throw failures. A summary failure cannot leave a trusted passing JSON.
A coherent output pair carries a shared ID and the exact summary SHA-256; the
always-run prerequisite finalizer checks both files and the prior workflow
status rather than trusting file existence. Only an ordinary single-link inode
created by the live writer can be removed or replaced; its retained descriptor
identity and captured canonical parent must match immediately before each
effect. Observing the current pathname never adopts it. Foreign symlinks,
hardlinks and ordinary substitutes are preserved with bounded diagnostics,
including byte-identical files with different inodes. Exhausted output
storage produces an explicit failure and reports any unconfirmed files that
could not be removed. Output opens use `O_NOFOLLOW`, temporary writes use
exclusive creation. A new process may read a coherent prior pair but cannot
adopt its inodes for cleanup from report contents. If it cannot safely replace
unconfirmed outputs, it reports blocked exhaustion and preserves the entries.
No recursive cleanup is used for report files. Oversized projections fall back
to bounded blocked outputs, while full native evidence stays on GitHub.

Per-writer confirmations are insufficient. The complete pair is re-read after
the later commit, in both initial and alternating retry orders, and again after
the final logging boundary. Expected bytes/digests, ordinary single-link file
identities and the captured canonical directory identity must all still match.
Missing, corrupt, symlink/hardlink or byte-identical inode substitutions feed
the same sticky blocked retry/exhaustion path. A replacement directory is not
treated as the captured output root. The cross-review finding motivating this
additional control is preserved at SHA-256
`bb79a13b89751b3a002209260410210a9ab602443cc5ad82b356ef7125682038`;
no recovery or other worker source was changed.

The second freeze `2206c9b35aad554163cc6599557ced9d491793a6f05eb51e254e22803ef14ece`
also remains preserved and excluded. Its independent review SHA-256
`9db2db62fa8023f5914b37e96a8aa966542983122df78e5ddb4a390b86dce433`
found three further gaps: the named-provider filter hid reachable competitors,
recovery treated foreign substitutes as removable owned files, and canonical
workflow validation happened after setup. This correction keeps every accepted
amplitude/protocol/source/provider control and addresses those exact gaps.

The matching boundaries from the Power source cross-review were checked here
without adopting Power code. HIDDEN/INTERNAL undefined requests cannot bind to
external DSOs; an ET_REL group can discharge them only from a proven definition
in that linked component. Static explanation candidates count individual,
explicitly unversioned verified input definitions and require `.symtab` and
`.dynsym` evidence from the exact same final bytes. The raw GNU reader enforces
version section links, declared header counts, hashes and string-table
associations directly; an identical duplicate string table cannot hide a
conflicting association. `vn_next`/`vd_next` link fixed record headers, not the
end of their auxiliary chains. The parser follows all fixed headers first,
then follows each owner's auxiliary links independently, while claiming
section/file-bounded ranges for every header and auxiliary. Any header/auxiliary
overlap, cross-owner alias, repeat, truncation or count/link conflict remains a
strict rejection. Evidence retains section indices, links, counts and raw
record/auxiliary offsets, so identical names cannot replace the association.

The actual selected-provider audit on run 48349155536 stopped at this boundary
before compilation or provider conclusions. Its bounded diagnostic identifies
base `/vayu/system/lib/liblog.so`, ARM32 `.gnu.version_r` at file offset 3532,
section size 80, two headers, first header at relative offset 0 with fixed size
16, auxiliary offset 32/count 2, and next-header delta 16. It reports the first
auxiliary at relative offset 32. This supports a headers-first layout as a
plausible explanation: the second fixed header can be at 16 while the first
owner's two 16-byte auxiliaries begin at 32. The partial diagnostic does not
include the complete section/ELF or all auxiliary/header fields and therefore
does **not** establish that the actual table is fully valid. Synthetic ELF32
and ELF64 controls exercise headers-first VERNEED/VERDEF, exact provider/hash
and symbol evidence, plus ownership, cycle, count and truncation failures; a
GNU `readelf` comparison is also present in the existing guarded hosted test
path. These controls do not accept the actual provider. The bounded conflict
diagnostic retains selected source role/path, GNU section identity, header and
auxiliary file/section offsets, declared counts, next-header delta, safely
readable fields, provider, ROM version and ABI, distinguishing logical source
path from runner input path. Actual ELF validity, native build and provider
acceptance remain pending a future hosted run with the complete bytes.
NOTYPE, IFUNC, absent positive data bounds and ambiguous competing definitions
remain unresolved blockers.

Run `48465150379` subsequently rejected `/system/lib/bootstrap/libc.so` at the
blanket prohibition on external undefined VERSYM index 0. Existing bounded
readelf evidence from run `48071507057` identifies the exact pinned ARM32 libc
SHA-256 `0b060a0860004daaf90b3dd475c8340c4cba746c8a4c6ad738c38a7da690cef6`.
Its dynamic symbols 12–14 are weak, default-visible, undefined `NOTYPE`
`__cxa_begin_cleanup`, `__cxa_type_match` and `__cxa_call_unexpected`, each with
raw VERSYM 0. This evidence is a small projection of observed symbol/version
rows; the complete actual ELF and relocation uses have not been inspected here.
The same libc's named imports use VERNEED indices 10/11 for `libdl.so`'s
`LIBC`/`LIBC_N`, separate from its own VERDEF indices 2/3 with the same names.

Both Q bionic commit `290c0cb5044b643e5d6cbcb1a5b275541ca3a89e`
(`linker/linker.cpp` SHA-256
`d08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5`)
and the existing R loader commit `050b1b17b292418ca009ff0e07f25d1c036db246`
(same member SHA-256
`df9bbe818852308ffc941436023dd82a859d4d27424db8d6d543eaebb489b899`)
explicitly return no requested version for raw indices `VER_NDX_LOCAL` (0)
and `VER_NDX_GLOBAL` (1) in `soinfo::lookup_version_info`. Their relocation paths
use that result for symbol lookup. Both exact files are now mandatory source
pins. This establishes a parser rejection bug, without establishing that libc's
imports satisfy this diagnostic's stricter provider and kind obligations.

The correction preserves index 0 as `reserved-local`; it never rewrites it to
index 1 or infers a named provider. The audit recognizes this unversioned request
only for raw dynamic GLOBAL/WEAK undefined, default-visible symbols with an
observed VERSYM table and consistent unhidden metadata. Index-0 definitions
remain excluded from exports, hidden reserved indices and index-0 VERNEED/VERDEF
declarations remain rejected, and ET_REL static explanations gain no exemption.
Every strong/weak request still needs its own unique reachable same-ABI provider
and compatible kind/data metadata. Synthetic controls retain the three observed
NOTYPE shapes as blocking kind obligations, including when a FUNC provider
exists. No actual provider is accepted by this source correction; the complete
selected provider audit and both Android builds remain pending on Actions.

Independent review `VIBRATOR-REVIEW-1` (record SHA-256
`ed7498e45270f2cd7148502d0561a0cf670082d73357fb4cf6aed936e8a1d964`)
confirmed the index-0 source interpretation, but found that separate successful
closure audits could hide disagreement between the text and binary readers.
The prior handoff, four changed files and their evidence are preserved under
`localrevision-preservation/revision-1/` before this correction.

The vibrator inspection paths now require GNU `/usr/bin/readelf` header, symbol
and dynamic GNU version evidence to agree with the independent binary reader.
They compare complete external import, definition and export keys as sorted
multisets, preserving duplicates and symbol ordinals: name, binding/weakness,
kind, size, value, visibility, section, version name, exact named provider,
VERNEED/VERDEF/reserved role, numeric index, hidden bit and default status.
ABI, ELF type, selected table/count, VERSYM presence and separately indexed
VERNEED/VERDEF identities must also agree. No field comes from the other reader
to fill missing text. Same-file size/value equality verifies reader agreement;
it does not compare function code lengths as provider data bounds.

This comparison covers selected and stock dynamic providers, service/generated
objects, CRT and extracted archive inputs, and the final dynamic/static tables.
`auditAllImports` repeats it against retained independent metadata and checks the
unchanged helper's import/export projections; missing evidence or disagreement
blocks a result even if both closure audits pass. The existing static linked
component projection still needs proven definitions from those same inputs.
No weak, kind/size, ABI, named-provider, reachability or ambiguity gate is waived.

Both-ABI JS controls call the actual production inspection and audit functions
with only file-read/command-output boundaries injected. Separate synthetic ELF
and GNU text fixtures cover positive full-key equality and omitted, extra,
repeated or conflicting records, including raw index 0, exact provider/version
roles and static tables. Fixture text is authored from declared input records,
never populated from binary-parser output. The guarded hosted GNU test now uses
the same full-key comparison on actual GNU output for both ABIs, including weak
NOTYPE index-0 records and negative output mutations. That native comparison
is skipped locally and remains pending on Actions. Source re-review and the
parent's one exact full suite remain required; no actual provider is accepted.

All six evaluated helper source modules are hash-bound before any helper import,
including `native-audit.mjs`'s `stream-ota.mjs` dependency. The loader checks each
ordinary canonical source and its import edges, then records the full closure;
hosted entry points recheck it. A marker appended to an isolated transitive
module is rejected before evaluation in the JS regression. This uses the
unchanged Lights implementation and no unapproved consumer/Power helper.
The final before/after input ledger includes all six helpers, the vibrator
source/test/workflow files, selected ROM declarations and the project source
files consumed by the reused Lights build. Hashing still runs after a work or
cleanup failure; changed helper bytes explicitly fail input integrity.
The baseline ledger and a failed rehash are still written to the separate full
integrity evidence when the rehash itself throws. Always-run finalization and
artifact handling require the initial canonical and source guards to succeed.
The reused cache helper computes its extractor key by reading exactly
`scripts/audit.mjs` and `scripts/cache.mjs`; the latter is already in the pinned
helper closure, and the former is recorded as a direct project integrity input.
A production orchestration fixture changes the isolated audit source between
the before and after captures and verifies both a changed extractor key and a
blocked failed-integrity output pair.
The bounded-report upload and workflow summary require successful final pair
confirmation; unconfirmed foreign entries stay preserved and are diagnosed,
not uploaded as a trusted passing report.

Local JS controls construct small ELF metadata buffers and inject host/build,
cleanup, hashing and storage boundaries; they neither inspect real native ELF
inputs nor execute compilers or services. Run `48465150379` executed the existing
mask-24 and transition/failure/reconnect host C++ controls. The new index-0 parser
correction has only local synthetic controls until a subsequent hosted audit.

Remaining obligations are pending. Even a passing hosted
static build still leaves the real remote AIDL guest, null callback IPC checks,
process death/reconnect, Q generated HIDL clients through the actual
hwservicemanager, vendor servicemanager/driver selection and interface discovery
unverified. A fake service in the host core fixture does not satisfy those
gates. Binder kernel guest precedent does not test this adapter.

Before integration, the parent must review complete VINTF/Q parsing,
HIDL/AIDL coexistence, MIUI callers, startup ordering, actual ROM namespace,
C++ layout/behavior and SELinux domains, contexts and permissions. Historical
neverallow results remain **5350 available / 16 failing checks / 8 conflicting
allows**. Offline permissive/unencrypted preferences do not resolve them or
authorize current-phone changes in this task. No phone partition, data,
driver, reboot, ROM-init or active SELinux operation is performed here.
