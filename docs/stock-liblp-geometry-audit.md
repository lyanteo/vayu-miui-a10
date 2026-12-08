# Bounded stock archive liblp geometry audit

Status on 2026-12-08: **source implementation for parent review; never dispatched
or published by this task**. The large archive has not been downloaded here.
No stock archive member name, stock geometry, successful stock native build or
device result is asserted. The existing [source proposal](stock-liblp-geometry-path.md), selected
ROM pair, existing workflows/caches and project readiness records are unchanged.
Only the parent publishes or dispatches this new workflow.

The new files are:

- [`scripts/stock-liblp-geometry-audit.mjs`](../scripts/stock-liblp-geometry-audit.mjs)
- [`tests/stock-liblp-geometry-audit.test.mjs`](../tests/stock-liblp-geometry-audit.test.mjs)
- [`.github/workflows/stock-liblp-geometry-audit.yml`](../.github/workflows/stock-liblp-geometry-audit.yml)
- [`compat/stock-liblp-geometry-audit/pins.json`](../compat/stock-liblp-geometry-audit/pins.json)
- [`compat/stock-liblp-geometry-audit/CMakeLists.txt`](../compat/stock-liblp-geometry-audit/CMakeLists.txt)
- [`compat/stock-liblp-geometry-audit/harness.cpp`](../compat/stock-liblp-geometry-audit/harness.cpp)
- This document.

## Independent archive identity

The fixed evidence input comes from the reviewed proposal:

```text
vayu_global_images_V12.0.6.0.RJUMIXM_20210416.0000.00_11.0_global_b91dae13bb.tgz
4886405744 bytes
MD5 b91dae13bb4cebbfd04b25a38a80556f
https://cdnorg.d.miui.com/V12.0.6.0.RJUMIXM/vayu_global_images_V12.0.6.0.RJUMIXM_20210416.0000.00_11.0_global_b91dae13bb.tgz
```

Whole-archive SHA-256 is still **unknown**. A first authorized runner download
records it as a new observation. The optional `archive_sha256` dispatch input
lets a later parent-reviewed run require that exact digest. No default SHA-256
is invented. MD5/TLS and the public catalog are not OEM signature verification.
The input does not replace `roms.json` or any selected recovery ZIP cache.

Before checkout or output, the workflow checks the exact repository
`lyanteo/vayu-miui-a10`, GitHub-hosted Linux x86_64, numeric run/attempt, commit,
canonical workspace/temp directories and an absent exclusive scratch path.
The Node CLI repeats the guard before creating directories or making requests.
The native executable repeats it before file access or liblp calls. There is no
local CLI execution mode. Repository permissions are `contents: read` only.

All work lives under the exclusive canonical directory
`RUNNER_TEMP/stock-liblp-geometry-audit-RUN-ATTEMPT`, created without reuse.
Archive GETs accept only the exact pinned HTTPS origin/path, identity encoding,
HTTP 200, an exact Content-Length and an exact streamed byte count. Partial
responses, length drift, extra bytes, MD5 mismatch, a supplied SHA mismatch or
any different redirect URL stop the audit. There is no mirror/range/resume
fallback. Fetch has a 45-minute ceiling; the whole job has a 150-minute ceiling.

## Inventory before extraction

The first complete gzip pass validates the gzip trailer/CRC and parses the tar
stream through its two zero end records and bounded zero trailer. Its canonical
JSONL directory records raw names, final PAX/GNU names, types, sizes, extension
hashes and PAX records. The complete inventory and its SHA-256 stay on GitHub.
The small report records only its digest, byte/count bounds and integrity result.

Only ordinary files and empty directory entries are accepted. Both raw and
resolved paths must be safe. Absolute/traversing/ambiguous paths, duplicate
normalized ordinary names, files shadowing directories, symlinks, hardlinks,
devices, FIFOs and sparse tar extensions are rejected. One leading `./` and a
directory trailing slash normalize consistently for duplicate detection.
Bounded local PAX `path`/matching `size`, descriptive PAX fields and one GNU
long-name record are supported. Global path/size, conflicting name extensions,
PAX link/sparse keys, mismatching size overrides and orphaned extensions fail.
Base-256 tar integers and other unimplemented layouts are explicit format
blockers. Extension pseudo records are inventoried and never extracted.

After this full successful pass, the script fixes an exact extraction allowlist
from the actual directory. The selection policy recognizes only
`images/super.img`, `images/super_empty.img` and `images/super_metadata.img`,
optionally beneath one observed top-level release directory. These are
**candidate patterns, not observed member names**. Unknown naming schemes,
retrofit layouts and split sparse images require further review. Their bounded
inventory remains available; the audit never concatenates or reconstructs them.

Every selected member has a separate coverage row, including its observed
signature, native-call status and exact reason when unsupported or interrupted.
An unsupported signature does not prove metadata is absent. One valid native
candidate cannot establish aggregate archive geometry while another selected
plausible super candidate is unsupported, or any split/alternate index remains
unresolved. Valid per-candidate evidence is retained under a blocked aggregate
result; the full unresolved name inventory stays in the GitHub allowlist.

The second complete pass must reproduce the first inventory digest. Only the
exact allowlisted ordinary members are copied to fixed flat `member-N.img`
names, using exclusive/no-follow creation and single-link regular-file checks.
The script does not give archive paths to a filesystem extractor. Extracted
bytes get SHA-256 identities and read-only modes. Scripts/updaters from the
archive are never executed. No candidate or recognized serialized format means
a blocked report, with the inventory digest; no geometry is manufactured from
operation lists, transfer lists, assumed reserves or `lpmake` defaults.

## Declared resource ceilings

| Resource | Maximum |
| --- | ---: |
| Compressed input | Exactly 4,886,405,744 bytes |
| Decompressed tar / ordinary member | 32 GiB / 16 GiB |
| Extracted candidates | Four members, 32 GiB total |
| Normalized sparse outputs | 16 GiB per image and aggregate |
| Tar entries / ASCII name | 4,096 / 512 bytes |
| PAX or GNU name extension | 16 KiB |
| Canonical inventory | 4 MiB |
| Tar zero trailer after end markers | 1 MiB |
| One metadata maximum / slots | 1 MiB / eight, also subject to the combined bound |
| Entire front metadata region or control prefix | 16 MiB |
| Decoded native JSON | 8 MiB |
| Command stdout or stderr | 8 MiB each |
| Separate GitHub evidence | 96 MiB aggregate, checked before each output |
| Small JSON report / Markdown | 256 KiB / 16 KiB |

Disk-space preflights precede the archive, extraction, source/build and sparse
normalization stages, retaining a 2 GiB free-space margin. Resource limits are
audit blockers, not proof that stock geometry is invalid. The job does not
remove runner software or unrelated files to gain space. Standard hosted disk
availability can therefore block a valid archive. Full images and source/build
directories remain on the runner and are excluded from uploaded artifacts.

## Actual pinned liblp reads

The independent source pins duplicate the reviewed Android R provider revisions
without importing or editing the other audit. Exact commit/tree and critical
file SHA-256 checks run before build and afterward, including failure paths.
Every compilation input is separately hashed. The host build uses unchanged
core, extras, fmtlib and Android R BoringSSL implementations, including the
complete Linux x86_64 crypto source/assembly list. Ubuntu zlib is recorded as a
host provider. The existing visible BoringSSL array-parameter warning handling
is copied with its Clang-version/target restriction; no AOSP file is patched.
The later `t_x509.c` unused-but-set-variable diagnostic is demoted from error
only for that unchanged C source with Clang >=13; the warning remains visible
and other sources/diagnostics retain `-Werror`. Its additional source anchor is
`4bf058acf71d35da8b6b2ba5b1d82b7543233293ad465ebfd7d6346870d5cfb5`.

Core retry `48084868141` at `ac3976b3ccdc846fee55abd9437a28dc328d958b`
passed that BoringSSL stage, then failed at the unchanged `utility.cpp:266`
`std::find` call. The pinned source uses the algorithm without including its
standard `<algorithm>` declaration. This stock CMake supplies `-include
algorithm` only for that C++ translation unit, preserving its upstream hash and
all warning policies. This is a host build correction, not a successful native
result; the separate core audit remains owned by its parent and worker.

Core revision is `6072de17cd812daf238092695f26a552d3122f8c`, complete tree
`a8c5c6b5144cb27cd55cb602c231840dd3d1905e`. All provider revisions, trees and
anchors are in the new `pins.json`. Three additional independently fetched
small-source anchors are:

| Source | SHA-256 |
| --- | --- |
| `fs_mgr/liblp/images.h` | `48b049098884147555aaba7304fc3aeb4910918697555d3969bdc6544c7f13dc` |
| `libsparse/sparse_read.cpp` | `6bd2dd78b7341f3cd32a55fe6396bc1f4c5d1ec3f8ddcca83c97225b6ee1b93a` |
| `libsparse/include/sparse/sparse.h` | `4e079ed39752361dd318beed0aea8f2ed332453b05ea9fe3579d799ebdac1005` |

Formats are classified by bytes. For a compact geometry-first metadata image,
the harness uses actual `ReadFromImageFile(fd)`. Exact compact serialized length
is required for accepted evidence; a successful prefix read cannot hide trailing
bytes. A compact table proves only its stored geometry/tables, not every raw
slot/copy or any absent allocated contents.

For raw super, the harness uses actual `ReadPrimaryGeometry`,
`ReadBackupGeometry`, offset helpers, `ReadPrimaryMetadata` and
`ReadBackupMetadata` for each supported geometry view and every slot. It preserves
raw names, fixed-array bytes, flags, checksums, table descriptors, block devices,
groups, partitions and extents before suffix adjustment. Conflicting valid
geometries, invalid copies and differing tables are retained with their own
hashes. Valid tables are not required to be identical across slots or copies.
Raw image length must agree with its recorded metadata backing device.

The normal `ReadMetadata` receives only a retained read-only ordinary FD through
an `IPartitionOpener` adapter. It allows one fixed mapped name and `O_RDONLY`,
duplicates that FD, and denies runtime geometry/device path resolution. The
default `PartitionOpener` is only an unchanged compiled dependency and is never
instantiated by the harness. Native inspection opens no device nodes and calls
no write/flash/allocation APIs. The sparse decoder writes only a newly created
exclusive ordinary runner file.

Two pinned R limitations are handled explicitly. `ReadMetadata` always calls a
slot suffix helper supporting only slots 0/1; direct copy APIs inspect higher
slots, while the normal reader is not called for an in-range slot above 1.
Also, R omits a block-device entry-stride check. The harness preflights all four
table ranges/strides, overlap, aggregate entry count and metadata region bounds
before any potentially unsafe native read. A safety-preflight refusal is labeled
as such, with `liblpCalled=false`; it is not claimed to be a native rejection.

A single Android sparse image first gets a bounded header/chunk/address-coverage
preflight. The unchanged pinned `sparse_file_import(fd, true, true)` and
`sparse_file_write` APIs decode it, verifying CRC chunks when present. Because R
does not consult the sparse header's whole-image checksum, the script separately
checks a nonzero header checksum against CRC32 of all normalized bytes. Both
sparse-member and raw-normalized SHA-256 identities are retained. Split image
ordering/overlap semantics are deliberately unresolved and are never guessed.

## Controls, comparisons and acceptance

Independent JavaScript checks verify actual original geometry/header/table
checksums and compare the serialized digest to liblp's original byte spans.
They validate exact uint64 arithmetic, names/padding, every group/partition/
extent/device index, ownership, bounds, first usable sectors, metadata separation,
512-byte sector units, logical-block size, recorded alignment/offset, group
limits, extent sums and per-device nonoverlap within each slot. Audit-side
checks remain labeled separately from native liblp acceptance.

For original accepted metadata, the native memory reader must reject corrupt
geometry/header/table checksums and truncated metadata. A full raw image with
both original slot-0 copies valid additionally gets separate bounded ordinary
prefix fixtures: corrupt primary metadata then read its backup, corrupt both
metadata copies then reject, corrupt primary geometry then fall back, corrupt
both geometries then reject. The actual normal reader must also reject the
out-of-range slot. Only copies are mutated; original inputs are rehashed after
all native activity. Geometry-copy fallback is not exercised on a compact image.

The inventory pass streams whole SHA-256 hashes for available `boot.img`,
`dtbo.img`, `vbmeta.img` and `vbmeta_system.img` under observed `images` paths.
Nothing is extracted for those comparisons. Exact byte counts and hashes are
compared to the reviewed selected recovery OTA components. Missing, ambiguous,
different or differently padded members remain mismatches. Even four matches
only establish those four component comparisons: this workflow keeps
`selectedRecoveryOtaGeometryLinked=false` pending further build/logical evidence.
The selected OTA report identity and every expected component hash are embedded
in the new script and reported with the actual fastboot paths.

Only complete native/independent/control/input/source integrity evidence may set
the narrowly scoped `archiveDefinedGeometryKnown`. It is false for incomplete
reads, missing controls, multiple independent candidates or integrity failures.
The project gates `stockMetadataGeometryKnown`, `hardwareGeometryValidated`,
`liblpGeometryValidated`, `finalAllocation`, `finalPartitionAllocationValidated`,
readiness and device-test fields remain false in this source task. No GPT CRC,
absolute GPT placement, UFS LUN, phone geometry, current device metadata,
final allocation, flashable artifact, boot or functioning hardware is established.
No running phone data or SELinux state changes. The historical 16 neverallow
failures across eight allows remain visible.

Finalization closes all project gates before rendering either output. Any final
summary or JSON write/flush/close error also clears aggregate archive geometry,
records a bounded failure and keeps the run failed even if recovery succeeds.
Both outputs receive one blocked retry, replacing partial or write-then-throw
success bytes. On exhaustion, unconfirmed files are removed where possible;
bounded stderr diagnostics explicitly identify any possibly stale file whose
removal failed. Removal/diagnostic cleanup errors cannot bypass the other output.
Per-candidate observations and coverage survive in a confirmed blocked report.

## Artifacts and verification boundary

The small `vayu-stock-liblp-geometry-audit-reports` artifact contains JSON and
Markdown only. It includes the archive identity, inventory digest, candidate
identities, decoded geometry/copy summaries, component comparisons, evidence
digests, failures and closed gates. This is the only artifact eligible for
local review. `vayu-stock-liblp-geometry-audit-evidence` retains the bounded
complete directory, exact allowlist, native decoded table JSON, actual control
results, source/compile identities and logs on GitHub. It contains no full ROM
archive, extracted image or normalized raw image. Archive/images and bounded
corruption fixtures stay in the runner's `inputs` directory.

Local verification uses small invented in-memory fixtures and temporary report
text. The same production orchestration runs with replaced external I/O/native
boundaries to exercise both ambiguity cases, partial writes, write-then-throw,
retry exhaustion and cleanup exceptions. The CLI guard remains unchanged:

```text
node --test tests/stock-liblp-geometry-audit.test.mjs
node --test tests/*.test.mjs
```

The original worker's historical first focused run passed all 16 new tests. Its full workspace run found
440 tests: 431 passed, one unrelated relocated-namespace summary expectation
failed (`tests/relocated-namespace-audit.test.mjs:287`, actual diagnostic adds
`attempt: 1`), and eight existing integrations skipped. That owner's files were
not changed. That worker freeze remains historical; corrected source hashes and
focused/full verification logs are recorded in the new parent handoff. No local
test compiles/runs liblp or fetches any archive/image; actual AOSP build,
archive inventory, metadata reads, disk feasibility and native controls still
require a parent-authorized hosted run. The existing audit's historical native
build failures remain independent and are not rewritten as successful results.
