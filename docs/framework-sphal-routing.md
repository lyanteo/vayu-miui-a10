# Framework SP-HAL routing candidate: evidence first

Run `48437860535` produced four candidate config texts and no runtime fixture
observations. Its 206,540-byte small report has SHA-256
`de158803069ca3a0de5673f8bdabe64532fb14b48c085bbbb5e8880e0b9bd611`.
Input preservation, five filesystem checks and cleanup passed. All four
branch/ABI provider prerequisites failed, and none supplied the unique liblog
version gap required by the former fixture. ARM32 retained 482 strong and 111
weak symbol gaps; ARM64 retained 150 and 90, per branch. No candidate was applied
to an image, and actual SKU and required HAL root selection remain unknown.

Status: **local routing/control correction prepared; new hosted execution and
candidate compatibility remain blocked**. The correction uses the already
installed unwind bridge as an explicit first synthetic `DT_NEEDED`, justified
by the actual private libc++ dependency in authenticated system-assembly report
`48008314146`. It does not assume any liblog symbol/version gap. The runner must
reobserve that caller edge and verify each config route before compiling.

Pinned Q linker source also shows that a library already loaded in a linked
namespace is considered before private search paths. The framework probe opens
donor liblog first. The candidate therefore removes selected private names from
the SP-HAL link to default, preventing that direct donor reuse. Framework
default search and permitted paths stay intact. This is a new config hypothesis,
not a claim that actual global load order or HAL binding is known.

Earlier rejected freezes, output-bound corrections and historical results remain
preserved. This successor changes only scoped routing source/tests/pins and this
document. It requires independent review and the parent's exact integration
suite before any hosted retry. No image, original config, ROM cache, live
property, SELinux state or device file is changed.

The successful predecessor is [relocated namespace run 48097663136](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48097663136)
at `093186305049a5e0b0b369f49e9c137d76372330`. Its 579,433-byte report has SHA-256
`30f640d97ec48238c27fa9a862a322229d0a9291ce28e567bbc90e500d167578`.
Both hypothetical SKU branches passed 14 observations: four role/ABI baselines
and ten negative controls. Those are bounded libc++/logging fixtures. In each
branch and ABI, direct framework `sphal` and `vndk` still have **258/293 roots
with gaps and 293/293 relocated-provider identity mismatches**. The new audit
authenticates and preserves those findings. It does not relabel the other roots
as unused or require all 293 providers to be framework HAL roots.

## What the new hosted audit establishes

The [workflow](../.github/workflows/framework-sphal-routing.yml) reads the same
five provisional images from allocation run `48045738217`. It authenticates
all earlier reports, the byte-identical allocation/manifest pair, the separate
combined-vendor overlay report, and the latest relocated report: thirteen inputs
in total. Workflow run/commit/path/event/attempt/conclusion and artifact names
must match before download; file sizes and SHA-256 must match before mounting.
No ROM archive is fetched again and no new ROM cache is created.

The collector reads vendor/ODM VINTF manifests and fragments, public-library
lists and the installed linker config from the authenticated projections. For
each conditional branch and ABI it distinguishes:

- Declared HIDL passthrough interfaces and architecture, their matching `-impl`
  files and observed `HIDL_FETCH_*` exports. Enumeration, override/merge order,
  factory success and actual instance selection remain unproved.
- Property/file candidates for EGL and Vulkan, using each branch's replayed
  image properties. Alternate driver paths, fallback ordering and actual calls
  remain unresolved. Q's mapper 2/3 requirement is separate from any R mapper 4
  declaration; version 4 is not treated as Q compatibility.
- Public-library membership and its ABI/nopreload qualifiers. A public entry
  proves exposure intent, not invocation by a framework HAL consumer.
- Selected donor loader libraries' actual imports, versions and bounded string
  observations. An imported loader API or embedded string does not prove a
  reachable call site or its arguments.

The collector explicitly reports `observedRequiredHalRoots: []` while actual
callers and selection remain unproved. Candidate files are inspected with
`symbolParser: 2`, preserving GLOBAL and WEAK requests, ELF ABI, SONAME,
`DT_NEEDED`, version definitions and every version-need/provider row. Binary
tables are checked against GNU readelf; weak undefined rows are separately
checked by dynsym index. A disagreement rejects the file and retains its header,
partial tables and full readelf output in GitHub evidence. It adds no version
label exception to clear a mismatch.

Each root gets a fresh namespace closure, and each requester then gets its own
transitive `DT_NEEDED` graph. A sibling reachable only from another consumer
cannot satisfy that request. Every traversed edge must be declared, select the
right ABI/SONAME and have a compatible explicit namespace route. A named VERNEED
provider must have a unique directly declared edge and a matching version-need
row. All version needs are checked even when no dynamic symbol references them.

Only a unique compatible definition passes a request's provider prerequisite.
The checks retain and enforce binding, visibility, version/default/hidden state,
symbol kind and applicable OBJECT/TLS/COMMON bounds. Before compatibility or
named-provider filtering, every reachable same-name definition that could bind
the requested version is retained as a binding candidate. A wrong named
provider, incompatible kind or data size, IFUNC, NOTYPE, weak definition, or
competing reachable definition remains unresolved until actual binding evidence
settles it. Only known nonbinding definitions such as a different explicit
version, local/hidden symbol or wrong ABI are excluded from that candidate set.
FUNC-to-OBJECT, IFUNC, unknown NOTYPE, unknown data bounds, mismatched size,
ambiguous definitions, absent weak definitions and missing strong or weak
version requirements are substantive unresolved obligations. Loader-injected symbols have no invented
export table. GNU rows independently cross-check type/binding/visibility/size
and definition status in addition to names, versions and weak row indices.
These checks remain static evidence, not actual relocation binding, global load
order, IFUNC behavior, C++ layout or API semantics.

## Explicit configuration hypothesis

For each observed root, the collector first computes a vendor-process reference
closure using the unchanged installed config. That is labeled a hypothesis,
not the framework's actual load context. It records the exact private provider
names selected in those separate closures and their external dependencies.
Those names produce an explicit text candidate:

```ini
# In [system] only; names below come from the authenticated per-root graphs.
additional.namespaces += vayu_sphal30
namespace.sphal.links = vayu_sphal30,rs,default,vndk
namespace.sphal.link.vayu_sphal30.shared_libs = <enumerated private names>
namespace.sphal.link.default.shared_libs = <original list minus those private names>
namespace.vayu_sphal30.isolated = true
namespace.vayu_sphal30.visible = false
namespace.vayu_sphal30.search.paths = /system_ext/${LIB}/vayu-vendor-runtime
namespace.vayu_sphal30.whitelisted = <same enumerated private names>
namespace.vayu_sphal30.links = default
namespace.vayu_sphal30.link.default.shared_libs = <enumerated existing LLNDK names>
```

The displayed placeholders are a design illustration, not an installable config.
The runner emits complete candidate text files with original/candidate hashes
only after inspecting the actual roots. Empty, unsafe, Bionic-private, unknown
external or overlapping provider allowlists are rejected. Unsupported external
dependencies stay recorded. No `allow_all_shared_libs` link is added. The existing
SP-HAL-to-default list retains its other names and order, including appended
entries. Names removed from it are separately reported. Framework `default`,
existing `vndk` and other process sections remain unchanged.

Every root is then recomputed separately with the proposed config. A union of
providers never satisfies another root's missing edge. The report compares
original versus proposed provider identities, strong/weak gaps and version
requirements. A private provider is marked necessary for an observed name or
version only when its candidate satisfies a request missing from the original
closure. This does not establish that the root is actually selected or that the
private provider's semantics match. Each selected private file must independently
match ABI/SONAME/size/hash/NEEDED in the pinned 586-provider installation map.

Text preparation, a write into an isolated fixture, and an image edit have
separate fields. Candidate files are never installed in images. Even a fully
collected audit retains `candidateCompatible=false`, `optionSelected=false`,
unknown actual SKU, and every ROM/package/flash/device/boot gate false.

## New safe runtime diagnostic

The runner compiles the new constructor-free
[synthetic consumer](../compat/framework-sphal-routing/consumer.cpp) and
[probe](../tests/framework-sphal-routing-probe.cpp) for both ABIs. The consumer
contains only relocated addresses for libc++/liblog/malloc. Its first direct
dependency is explicitly `libvayu_unwind_compat.so`, retained with
`--no-as-needed`. The installed provider map from run `48008314146` records that
same first dependency on private libc++ for both ABIs; run `48437860535` records
the matching relocated provider hashes in all four candidates. The new runner
also requires the actual candidate root graph's private-libc++ caller edge and
exact bridge provider identity, and a fresh bridge lookup under every config
variant. Original, missing-search and removed-link must have no reachable bridge;
candidate and mixing-canary must select its exact private namespace/path. Missing
or contrary observations block the control.

The compiled consumer must have exactly four ordered dependencies: bridge,
libc++, liblog, libc. Its only imports are GLOBAL FUNC address requests for
`__cxa_throw`, `__android_log_write` and `malloc`. GNU readelf independently
cross-checks its tables; initializer tags, extra imports, weak requests, another
ABI, dependency omission or reordering reject it. No bridge function is invoked.

The executable loads donor `libdl_android.so`, obtains the existing exported
`sphal` namespace, and uses `android_dlopen_ext` to load the synthetic consumer
from its staged vendor `hw` path. No namespace is created and no runtime link or
LD path/config override is used. It checks the actual relocated addresses:
private canonical libc++ and liblog, shared donor malloc, plus donor framework
libc++ and liblog before and after SP-HAL load. Direct framework loading of the
private provider must still be denied. The bridge edge is a synthetic diagnostic
dependency, not proof of any actual HAL invocation or liblog version requirement.

Per branch/ABI the controls are unchanged original config rejection, candidate
success, missing private search path rejection, removed SP-HAL link rejection,
and a deliberately mixed framework-search canary rejection. The first three
negative modes require exit 12 at `synthetic-open`, correct donor framework and
Bionic identities, an exported SP-HAL namespace, the exact requested synthetic
object and staged-config hash, and exactly Q's
`library "libvayu_unwind_compat.so" not found` diagnostic. That Q diagnostic has
no requester token: the exact requester is established separately by the verified
first direct dependency, the compiled/staged SHA-256 (rechecked before every
execution), the request marker and the per-mutation namespace lookup. The probe
prints its SHA marker before the load, including negative outcomes. An arbitrary
missing library, wrong object/hash/config, another phase, unrelated trace or
generic ENOENT is insufficient. The existing versioned-symbol diagnostic parser
remains strict for its separate controls; it does not turn a metadata error into
a binding proof. The mixing canary has its own exit 17 and exact marker,
requires both private framework identities plus donor Bionic and the exported
namespace, and accepts no generic failure marker. Framework-open, wrong
identity, arguments, missing namespace/export, signals and timeouts fail every
negative mode. Positive identities and the framework-private accessibility
denial remain mandatory. Original/candidate hashes, actual staged writes and
the restored config are checked separately.

Only an explicit safe dependency list enters the executable root: donor Bionic,
netd, the namespace shim, libc++/logging and the already prepared unwind bridge.
Any extra or vendor/ODM dependency blocks that fixture. Actual vendor HAL DSOs
are **not staged for execution**. No factory, graphics/logging transport, Binder
API, device node, driver or hardware function is called. Tests use the hash-bound
actual donor linker in the approved private mount/network/PID namespaces, private
proc, chroot and UID/GID 65534. There are no host device bindings.

## Reference source and preservation

[Source pins](../compat/framework-sphal-routing/pins.json) identify ten small
AOSP Q files covering `libvndksupport`, HIDL passthrough loading, EGL/Vulkan,
libhardware, mapper fallback, `libdl_android` and the relevant linker routing and
missing-library diagnostic. `linker/linker.cpp` has SHA-256
`d08cf923e13a0937d6218c1ba52287d9989df083401f9ba938ee87203d1fbcc5`;
its loaded-library lookup and preserved missing-library error are explicit source
evidence for this correction. The workflow verifies their
full hashes and exact source anchors. Reference revision
`android-10.0.0_r47` is not established as Xiaomi's donor build source. Actual
import/string observations are kept separate from those reference behaviors.

The three ELF parsing functions are an exact independent projection from the
published `0931863` consumer-audit source (SHA-256
`305f253dc366f50777c42a614eb720c645c89011ddb3e3d8ca8abae87e763d3d`). Their
function hashes are pinned; another owner's changing parser draft is not imported.
The approved namespace helpers are read-only and hash-pinned. No shared plan,
assembly/history, earlier namespace implementation or workflow is edited.

Runner/repository/architecture/effective-root/canonical-workspace guards precede
tool, image, mount, compiler or chroot work. Independent inputs reject symlink
ancestors/files and hardlinks. Images mount `ro,noload,loop,nosuid,nodev,noexec`;
mountinfo and backing-file identity are checked. Canonical ROM symlinks are
interpreted through image projections and installed last in the staged root;
staged mutations reject host symlink traversal.

Hosted completion additionally requires explicit input, filesystem, cleanup,
provider and fixture prerequisites. A strong, weak, version, kind, data-bound,
ambiguous or unsupported-external provider obligation fails the provider
prerequisite even if a synthetic fixture passed. All observations and prepared
text are retained. `candidateCompatible` and every ROM gate remain false even
when these limited prerequisites are satisfied.

All report, summary, candidate and compressed evidence writes use the same
canonical owned-directory contract. Directory descriptors and every parent
identity are checked at each boundary. Existing files are not adopted. New
files use exclusive `O_NOFOLLOW` temporary descriptors; regular single-link
file/path/descriptor identities, bounded exact bytes and SHA-256 are verified
before guarded rename and again after commit. Parent substitutions cannot
redirect writes into an external directory. A new inode with identical bytes
is foreign and cannot be confirmed, overwritten or removed.

The required `/dev/__properties__` fixture basename is admitted as one explicit
exception to the otherwise flat alphanumeric output-name rule. It uses the same
directory identity, ownership, alias, temporary-file and exact-byte checks.

Finalization always attempts reverse mount cleanup, five read-only fsck checks,
and post-audit content/stable-host-metadata verification of thirteen inputs,
including failures. Whole-image hashes cover Android filesystem metadata.
Host access times are reported separately because readers may change them; they
are not claimed as preserved, and no timestamps are rewritten. Final output
failures stay sticky. The initial summary/report and reversed retry report/summary
members are attempted independently; each complete pair is reread after its
later writer for exact inode, bytes and digest. Silent deletion, corruption or
ordinary replacement with identical bytes at a new inode fails the pair. Only positively owned
files and temporaries may be invalidated. Cleanup errors and preserved foreign
substitutions are explicitly diagnosed. Fixed small fallback diagnostics have
their own caps and never resurrect a successful pair; unconfirmed fallback files
are safely invalidated. If cleanup is denied and an earlier success remains,
its observed bytes/hash and `auditCompleted=true` are reported explicitly as
untrusted. External diagnostic exceptions/getters cannot suppress independent
output attempts or cleanup.

Aggregate budgets are enforced before inspection reads, evidence serialization,
tool/probe output and file writes: 2,048 normal files, 512 MiB of stored output,
512 MiB of uncompressed evidence, 4,096 inspection reads / 4 GiB, and 128 MiB per
inspection file. Each final report/summary render and pair reread first reserves
its full per-file serialization cap; failed and retried attempts consume that
reservation. A separate four-file/128 KiB allowance funds bounded exhausted-run
diagnostics, with 32 KiB per fallback member. Final files remain capped at 16
writes / 12 MiB with 2 MiB reports, 64 KiB summaries and at least 16 MiB of disk
headroom. Reports are projected while collected, so no full stringify is used
to decide whether the final report is too large.
Workspace/CWD, hosted-temp and private-work identities are rechecked before
reads, writes and probes. These caps do not authorize downloading inventories
locally; bounded source/report fixtures remain the only local inputs.
Full inventories, root/symbol/version evidence and syscall traces remain in the
separate GitHub evidence artifact. Local work uses small reports and source only.

## Remaining evidence

The corrected source has not run on GitHub. No new five-image scan, Android
compilation or linker control is claimed by local tests. The previously prepared
four texts and their failed provider prerequisites remain historical results.
Local tests use temporary text projections and synthetic binary tables, including
both ABIs and both hypothetical SKU branches with no liblog gap; the historical
integration fixture authenticates only the existing small report.
The worker handoff records its exact final focused/workspace results and frozen
file hashes. That workspace run does not validate the parent's selected snapshot.

After hosted collection, review actual root/caller gaps, Q/R interface contracts,
provider changes and every strong/weak/version obligation before considering a
separate explicit image candidate. Current results do not establish full ROM
namespaces, VINTF compatibility, ART, HAL, Binder driver IPC, SELinux mappings or
historical neverallow resolution, Xiaomi first-stage mounts, AVB trust, hardware
or boot. No ROM init, updater or recovery is executed, and no device work is
assigned or authorized to this worker.
