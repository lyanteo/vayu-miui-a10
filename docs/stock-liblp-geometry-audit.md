# Bounded stock archive liblp geometry audit

## Hosted reallocation blocker, 2026-12-12

Run `48958855827`, attempt 1, failed on commit
`8e11d4ecc5fe244dd95cdab867fbb8eb4c2f7a94` after archive authentication and
native execution, not during transfer or compilation. The archive was
4,886,405,744 bytes with SHA-256
`b791ff88f16dd3731717701728ffc54555cecd81a3b9e5c45e14c422c8b5010b`.
Both geometry copies and all eight metadata-copy observations were accepted.
The final report still correctly closes geometry/reallocation/readiness claims
because the independent overlap control failed.

Native decoded names include both `name` and exact fixed-array `nameHex`.
The synthetic overlap control renamed a cloned partition but retained its old
`nameHex`. Validation therefore rejected name padding before testing overlap.
The correction updates only that synthetic duplicate's fixed-name bytes;
production name-padding, overlap, overflow and output checks remain unchanged.
The regression uses native-shaped names through the real replay boundary and
also requires invalid original name bytes to fail without confirmed output.

Targeted inert tests pass 7/7, including a RED reproduction before the fix.
Existing native metadata from all eight identities reproduces the stale-name
failure and reaches the intended overlap/overflow rejections after correction.
These JSON checks do not reexecute liblp, verify missing compact output bytes or
turn the failed hosted run into a validated reallocation result. Fresh reviewed
source and actual-commit Node/native checks remain required. Do not rerun the
failed commit or repeat completed APEX/fstab workflows for this narrow change.

## Authentic-stock candidate reallocation source, 2026-12-12

The latest adopted stock result is run `48694509159`, report SHA-256
`6bdfd403ecd1a07f0c0cf68b33b774c63b34bcc514c8f7c020e2a78aa2c1c7a1`.
It authenticated the archive and read the original metadata. The historical
transfer failures below no longer describe the current geometry evidence. See
`docs/assembly-plan.md` and `docs/integration-results-r1-2062bfe.json` for the
adopted results. This new reallocation delta has not been built or executed on
a hosted runner; the coordinator owns review, publication and any dispatch.

The stock `system` allocation is 2,658,725,888 bytes. The AVB-complete candidate
requires 4,464,414,720 bytes. Summing free capacity cannot prove this resize.
The existing native reader now has a runner-only `reallocate` operation:

1. Read each original geometry/slot/copy again using the pinned raw or compact
   APIs. Import the resulting native `LpMetadata` with
   `MetadataBuilder::New(original, nullptr)`. JSON is output evidence, never an
   input used to reconstruct stock metadata. Preserve every accepted identity,
   even when two geometry views read the same physical copy.
2. Require the supported unsuffixed single `super` backing record. Check the
   original indices, extent ownership, sector arithmetic, physical/group bounds
   and overlap before import. Unknown flags, multiple backing devices, conflicting
   raw geometry or unsupported slot suffixes block this replay. No default opener
   or backing-device constructor supplies substitute geometry.
3. Verify geometry and every backing-record byte before and after removing all
   original groups/partitions. Add the reviewed `qti_dynamic_partitions` group
   with maximum 9,122,611,200 bytes. This maximum is a project choice, not the
   original stock group maximum of 9,126,805,504 bytes. Add all five readonly
   partitions, then resize them in the exact candidate-plan order:

   | Partition | AVB-complete allocated bytes |
   | --- | ---: |
   | system | 4,464,414,720 |
   | vendor | 1,610,612,736 |
   | product | 1,225,023,488 |
   | odm | 1,179,648 |
   | system_ext | 187,146,240 |

   The total is 7,488,376,832 bytes. Sizes match the already audited AVB-complete
   candidate plan, but no logical image payload or AVB trust is checked here.
4. Export through pinned liblp. Serialize each independently replayed copy with
   `WriteToImageFile` on a preopened `O_EXCL|O_NOFOLLOW` ordinary FD. Flush, close,
   reopen read-only and use `ReadFromImageFile` for actual readback. Geometry and
   backing records must still equal the original. Retain separate compact
   outputs, not a fabricated raw-super image or a selected device slot update.
5. For every replay, require actual native group/physical capacity rejection and
   corrupt geometry/header/table/truncation rejection. Independently check exact
   serialized output bytes and SHA-256, geometry/header/table checksums, the
   complete five sizes, readonly/group policy, extent ownership/nonoverlap and
   uint64 bounds. Runtime JavaScript controls deliberately duplicate an extent
   and overflow its sector count; their rejections are labeled audit-side, not
   native parser rejection. Existing original-copy fallback and invalid-slot
   controls remain unchanged.

No `UpdatePartitionTable`, `FlashPartitionTable`, updater, mapper, default
device opener or device-node operation is called. The original archive, sparse
member, normalized input, source tree and native binary are still checked after
all native work. Every accepted slot/copy has its own replay/readback result;
compact output does not establish a complete raw-super transaction or the
contents of any logical partition. The original raw tables remain untouched.

### New result fields and limits

- `reallocationInputs` records the fixed decimal sizes, group choice and total.
- `candidates[].reallocation` records accepted-copy count, aggregate ordinary
  output bytes, each original geometry/copy/slot identity and serialized hash,
  compact output identities, native controls, separate audit controls and a
  digest for full `reallocation-N.json` GitHub evidence.
- `ordinaryFileReallocationValidated` is true only after complete aggregate
  original evidence, all replay/output checks and final source/input integrity.
  Failures leave original per-copy observations available but clear this claim.
  Output-finalization failure also clears it.
- Each native result identifies `kind=ordinary-file-candidate-reallocation`,
  `importedWithNullOpener=true`, `partitionTableWriterUsed=false` and
  `logicalImagePayloadsRead=false`. Each replay records import/export/readback
  geometry/backing preservation, actual readback metadata and output digests.
- New limits are 32 accepted replay identities per candidate and 16 MiB of
  aggregate compact outputs across the audit. Each output is bounded by its
  original metadata maximum plus one 4 KiB geometry block. Existing 1 MiB
  metadata maximum, eight-slot, 8 MiB native/log and 96 MiB evidence caps are not
  raised. Before native replay the script reserves each accepted copy's original
  metadata maximum plus 4 KiB against the remaining aggregate output allowance;
  a conservative reservation can block a layout even if its actual serialization
  would have been smaller. Outputs stay under runner `inputs/`; artifacts include only
  small reports and bounded JSON/log evidence, never output images or ROMs.

`selectedRecoveryOtaGeometryLinked`, `hardwareGeometryValidated`, `finalAllocation`,
`finalPartitionAllocationValidated`, `readyToPackage`, `readyToFlash` and
`deviceBootTested` remain false regardless of ordinary-file allocation. No phone
partition, data, driver, reboot, ROM init or SELinux operation is authorized.

Local TDD uses invented inert metadata and replaced native boundaries under Bun.
It proves validation and failure reporting only. The new native API calls,
actual allocator behavior and authentic-stock reallocation still need the
coordinator-reviewed hosted build/run. No archive was downloaded or native code
built/run on the phone for this delta.

The owned-file inert comparison under Bun 1.4.5 ran 55 tests: 51 passed and four
failed. The untouched baseline ran 49: 45 passed and the same four failed. Those
failures are the existing short-write and three gzip descriptor monkeypatch
fixtures under Bun's builtin-ESM binding behavior. All six added tests passed.
One existing loopback HTTP test was filtered from both comparison commands to
honor the worker's no-network constraint; no test was disabled or edited to
suppress these failures. Node 22 full-suite and native checks remain coordinator
gates. RED/GREEN logs and the exact owned-file manifest are in the Task4 handoff,
not a claim of an authentic-stock replay result.

## Historical transfer status

Status on 2026-12-11: run
[48613111722](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48613111722)
exhausted its 90-minute whole-transfer budget before archive authentication.
This source candidate starts from frozen baseline `EMY6W1` (published commit
`e4c1b258b11a2e8cfa558125963697a3e465aba1`) and raises only the whole-transfer
budget to 150 minutes and hosted job ceiling to 240 minutes. It has not been
published, dispatched or run. Active integrator `ses_d9df33101ffeWvaY3tjRLj2a4c`
owns review, exact snapshot validation and any future dispatch. Stock geometry,
native-reader results and all readiness/device gates remain unestablished.

## Historical implementation and transfer corrections

Status on 2026-12-09: the original seven-file implementation was published by
the parent at `4d08ce1d5d1cc971e670590ae6a87c4c59548e63`. Its unique run
[48092829879](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48092829879)
failed during archive download. This transfer correction is source work for
the then-current sole parent `ses_da93b3390ffeIJeZl2bRfMDBMe`; it had not been
published or dispatched by this worker. The large archive has not been
downloaded to the phone.
No stock archive member name, stock geometry, successful stock native build or
device result is asserted. The existing [source proposal](stock-liblp-geometry-path.md), selected
ROM pair, existing workflows/caches and project readiness records are unchanged.
Only the current parent publishes or dispatches this workflow.

The prior transfer freeze `VJh12p` (module SHA-256
`583f81ef30dae98e5c2e45e65f1be2269734fea4c1315e68c4869a30ce813397`)
is blocked and excluded from publication/dispatch. Independent review record
SHA-256 `d39867f61fab7a462e310a8dee016ee219ab5b8ef8a7ddbb4abd9a0176c6e1a4`
identified cancellation, deadline, detail-output and retry-classification defects.
The corrected final reproductions are the review evidence; initial private
extraction rows that omitted `validateDownloadHeaders` were harness failures,
not findings. Historical freezes, reviews and reproductions are retained.

The subsequent `JZ8l0l` review passed 77 other transfer-boundary cases but
requested one remaining correction: transfer detail was a JavaScript string
passed to the existing Buffer-offset write loop. A successful short string
write used the string overload's file-position semantics on the next call,
corrupting retained JSON despite a confirmed intended length/hash. Review record
SHA-256 `748b7e46d7ab72ebd42577934ef62d675001b8e6e0c2da83623f0f6f0cb37d8d`
and both independent reproductions remain historical evidence. The detail
writer now converts its payload to a UTF-8 Buffer at that call boundary; the
protected generic writer and other transfer behavior are unchanged. A new
regression calls the real exported detail helper and downloader with a first
successful 32-byte write followed by the normal filesystem write, then verifies
retained JSON, exact UTF-8 bytes, length, digest and confirmation/trust fields.
Its directories and payloads are newly created tiny synthetic fixtures, not
stock archive or native evidence. This corrected source still requires fresh
independent review and parent-selected snapshot validation before a hosted retry.

## Observed failed transfer and limits of the diagnosis

The actual small report is 8,695 bytes, SHA-256
`e273c1782ae4a0ff31f4e7b4f5dd5723bd9611e71e5d1d1b252bd1906e2c0df2`.
It reports `blocked-stock-geometry-audit`, stage `archive-download`, with
`The operation was aborted due to timeout`. Archive authentication, archive
geometry and native build/execution are false; candidates and extracted members
are empty. `githubEvidenceBytes=0` means no command/transfer evidence was produced.
The false unchanged flags indicate no completed integrity evidence; they do not
show that an input was mutated.

Job `147570817514` log SHA-256
`52c37aba854c613a1fa05650466c40665fe884dd370fbd0553958b4bc791fb94`
records command start at `15:23:16.8849837Z` and the timeout message at
`16:08:16.9402055Z` on 2026-12-08, about 45 minutes later. The old per-request
absolute 45-minute fetch signal covers both headers and body. Neither the log
nor report retains response headers, received bytes or progress, so the failing
phase and throughput are unknown. There is no basis to infer that no bytes were
received or that a slow body rather than headers caused the timeout.

A separate public HEAD observation on the phone returned HTTP 200, expected
Content-Length `4886405744`, `Accept-Ranges: bytes`, strong ETag
`"8FF29A541EF755168B7F6174F3831348-400"` and Last-Modified
`Thu, 29 Apr 2021 08:21:47 GMT`. It retained no body and followed no redirect.
That metadata is a reason to test exact ranges on the hosted runner, not an
observed archive digest, proof that ranges work, or a hosted throughput result.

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
The downloader retains the exact pinned HTTPS origin/path and redirect rules.
No mirror, query, credential or different redirect URL is accepted. A fresh HEAD
must return HTTP 200, exact complete Content-Length, identity encoding, a bounded
strong ETag and a canonical HTTP-date Last-Modified when present; empty values
and JavaScript date shorthands such as `0` are rejected. Every GET sends `If-Match`
and requests one exact absolute range of at most 16 MiB. It requires HTTP 206,
exact Content-Range start/end/total, exact Content-Length, identity encoding and
the same validators. A whole HTTP 200 fallback, overflow, encoding/identity drift
or unreviewed redirect is rejected. Range support advertised by HEAD alone is
never enough.

Only a complete verified-length range is appended to the newly and exclusively
created ordinary partial file. A retry discards its incomplete in-memory range
and resumes at the last committed range boundary; it never reuses prior-run
partials or caches, concatenates unvalidated prefixes, or treats a partial hash
as an archive identity. Global exact byte count, published MD5 and computed
SHA-256, plus an optional reviewed SHA-256, still authenticate the entire file
before gzip/tar or native work. Response validators are transport consistency
checks, not cryptographic archive authentication. Partial files remain untrusted
and stay on the runner.

The candidate whole transfer has a finite 150-minute budget within a 240-minute
hosted job ceiling. The 90-minute difference is a nominal allowance for source
retrieval, native work and other job stages; setup, tests, archive inspection,
integrity checks and artifact retention also consume that ceiling. It is not
a measured duration or an additional native/source deadline. Header wait is
bounded at 30 seconds, body idle time at 60 seconds,
and each range attempt at three minutes, all clipped by the whole budget. Each
range/HEAD gets at most three attempts; there are at most 32 retries and 2,048
requests overall. Only explicitly recognized transient transport causes,
header/idle/attempt timeouts, truncation and HTTP 408/429/500/502/503/504 are
retried with bounded delay. Transport classification is limited to fetch/read
boundaries and bounded cause chains: reset/refused/timed-out connections,
temporary DNS/network reachability, broken pipes and the selected Undici socket/
timeout codes. Permanent certificate/TLS errors, unknown causes, local byte
conversion/parser/output errors, malformed headers, changed identity and
complete-file checksum mismatches are terminal. No extra timeout
or retry is assumed to solve the historical unmeasured failure.

Timeout attribution uses the actual earliest absolute deadline, including when
both attempt and whole deadlines fall within an idle window. Reads returning
`done`, cancellation, buffered-range construction, sink writes, hash updates,
complete authentication, progress, file flush/close and successful evidence
persistence are followed by deadline checks. Synchronous work cannot be
preempted; crossing a deadline prevents trusted completion afterward. Cleanup
waits are clipped to the existing attempt/whole budget, including an immediate
confirmation check when a failed attempt has already expired. There is no extra
one-second extension after a deadline.

The small report retains bounded request/redirect/retry/error counters, the last
response headers/status, phases, received/discarded/committed bytes, elapsed time
and complete identity only if actually computed. A bounded `archive-transfer.json`
in GitHub evidence contains every request/redirect result (maximum 2 MiB).
Progress lines are written at start, retries, committed ranges and completion or
failure. Request evidence distinguishes confirmed cancellation, an expected
rejection from that same errored read or known abort, and genuine unconfirmed
cleanup. Genuine cancellation rejection/timeout increments a blocking counter
and retains the request's primary failure; it cannot lead to a trusted partial
or successful transfer. Expected stream rejection does not suppress a permitted
transport retry. A late progress failure also clears the helper's authentication
state. Cancellation and file/evidence finalization failures are reported;
failed transfer cannot bypass the existing blocked JSON/summary finalizer.
Separate integrity statuses distinguish `not-performed`, incomplete or failed
comparison, and completed `unchanged` evidence while preserving the conservative
existing boolean gates. These are observations from the next run, not invented
measurements of the failed run.

Full transfer detail has its own persistence confirmation. A write/flush/close
or post-write deadline failure clears trusted flags, removes only the newly
created owned ordinary file, and makes one exclusive blocked retry. All detail
writes retain canonical-parent, no-follow, exclusive-create, single-link and
per-file/aggregate bounds. Exhaustion removes unconfirmed owned bytes where
possible; failed removal emits a bounded explicit possibly-stale diagnostic.
The small report references a digest/status only for confirmed detail bytes;
possibly stale output is marked unconfirmed without a claimed digest. The
separate existing small-report/summary finalizer remains strict.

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

Run `48263349776` passed the complete hosted JavaScript suite, then reached the
45-minute whole-transfer deadline. It received 3,448,242,176 bytes and committed
3,439,329,280 of the required 4,886,405,744 bytes across 207 requests, with zero
retries. The archive was not authenticated and no native reader ran. The next
source candidate allowed 90 minutes for the whole transfer inside a 150-minute
job ceiling. That earlier observed rate implied about 64 minutes for the payload
alone, conditional on maintaining the same rate.

The later actual run `48613111722`, attempt 1, source
`1b1021aba26996f45720fcf61359501491ae936d`, exhausted that 90-minute budget in
the body phase at 5,400,002 ms. Report SHA-256:
`f2369774e2f2b741a3577e0e9fdf2b9791e1523c0803548f7cfb297d336c81aa`.
It made 235 requests with zero retries, completed 233 ranges, received
3,918,233,066 bytes and committed 3,909,091,328 of 4,886,405,744 bytes (about
80%). The incomplete 9,141,738-byte range was discarded; 977,314,416 required
bytes remained uncommitted. `WHOLE_BUDGET` is the reported failure, with no
cleanup failures and one expected stream rejection. Authentication, archive
geometry, native build/execution and all readiness gates are false; candidates
and extracted members are empty.

Using committed bytes rather than the incomplete received range, the average is
`3,909,091,328 / (5,400,002 / 1000) = 723,905.53 bytes/s`. A fresh complete
transfer at exactly that average would take
`4,886,405,744 / 3,909,091,328 * 5,400,002 / 60,000 = 112.501 minutes`, about
113 minutes. The prepared limit is 150 minutes (9,000,000 ms), within a
240-minute hosted job ceiling: `240 - 150 = 90 minutes` nominally available to
source/native and other stages. This projection assumes unchanged throughput;
the remaining transfer, full authentication, gzip/tar passes, source retrieval
and native checks have not completed under the new limits. The old partial is
untrusted and is not a reusable authenticated source; any future authorized run
starts fresh under the existing exclusive scratch policy. Range size,
per-request/header/idle limits, retry counts, complete archive checksums and
geometry/readiness gates are unchanged. A larger finite budget does not establish
future download success, geometry or boot readiness.

| Resource | Maximum |
| --- | ---: |
| Compressed input | Exactly 4,886,405,744 bytes |
| One range payload / transfer evidence | 16 MiB / 2 MiB |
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
The later core run `48100473375` at
`2d2499ed5100a9fc521801f4b3a7241df140d963` passed controls across four assumed
geometries. That separate result provides no stock geometry, archive transfer
or stock-native-reader result; this task does not change the core prefix.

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
retry exhaustion and cleanup exceptions. Transfer tests use only tiny invented
responses and one loopback HTTP server with real fetch; no public archive GET
or native execution is involved. They cover exact range framing, partial-body
resume, response/validator drift, terminal malformed input, time budgets,
conservative retries, checksum failure and persisted transfer diagnostics.
Additional review regressions exercise standard stream cancellation failures,
virtual-clock final read/sink/hash/cleanup/file/evidence overruns, the earlier
attempt deadline with a valid idle cadence, fetch-shaped permanent/transient
cause chains, and late detail write/flush/close recovery and exhaustion. These
checks establish local behavior only and do not authenticate the stock archive.
The CLI guard remains unchanged:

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
