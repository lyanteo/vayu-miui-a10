# Recovery installation compatibility prerequisite

Status: **a bounded static contract, with installation blocked**. The five logical
ext4 candidates are the provisional relocation/AVB option, not a selected ROM
layout. Active recovery remains unidentified. Nothing here runs a recovery,
updater, installer, ROM init, flash script, driver, mount, loop or device mapper.
All recovery, installation, package, flash and boot readiness gates remain false.

The new [validator](../scripts/recovery-install-contract.mjs) binds existing small
reports, reviewed raw source text and the [candidate metadata plan](../compat/recovery-install-contract/candidate-plan.json).
It creates only a bounded JSON report and Markdown summary. It has no network,
native execution, image input, artifact upload, workflow or dispatch capability.
Exit zero means the static prerequisite report is complete. Its result is always
`acceptedForInstallation=false`, including a well formed candidate plan. It does
not replace or invoke [the existing packaging guard](../scripts/recovery-package.mjs).

## Exact evidence binding

The file name is part of the evidence identity. The allocation run's
`partition-assembly.json` is the reviewed contract; its differently hashed
`logical-avb-allocation.json` is not interchangeable with it.

| Run / ordinary JSON report | Bytes | SHA-256 |
| --- | ---: | --- |
| `48007731929/recovery-audit.json` | 31615 | `50abda801b3b07ed4080264ed9142f6f0f6ed23c43c4eb2dc5f9745391db460b` |
| `48045738217/partition-assembly.json` | 19866 | `70cbde0d36c6dca37a775416c70095568272065ca4814442262dd967350bc86b` |
| `48045738217/source-integrity.json` | 3324 | `c6ef7414b33e924ba0eb8b5428ac4d9342e7d1cd7f03adc67ac747f11f4a65ec` |
| `48046912665/avb-candidate.json` | 35250 | `0db861cd54203095a013dbf7a3a6c952a0e4aa386f9589280bd394c508376bd0` |
| `47996562939/boot-path.json` | 28228 | `32dff4e8edda1b21fd3edaa8c78836e152b063b414f9fd58d1560f5f8ac58c91` |

The validator checks allocation-to-candidate run/report references, all eleven
allocation input-integrity observations, AVB preserved filesystem prefixes, raw
source image identities, five ext4 mount declarations and the selected stock OTA
checksum. It separately pins the unchanged `roms.json`, recovery audit and package
builder bytes. No image is downloaded or rehashed by this text-only audit;
previous image verification remains attributed to its original report.

| Logical candidate | Final allocated/image bytes | AVB-complete image SHA-256 |
| --- | ---: | --- |
| system | 4464414720 | `54e01f654122b768e0967f445066a0b298e5375cab9216b0323cf8547750f98b` |
| system_ext | 187146240 | `be3e49678360cab7f4e65da1dc159a6f992baa790c5a042148bfa53e0d466545` |
| product | 1225023488 | `18a9f914c27c05e27d3b8f670b39ff05757874696ec90bd0bf2d3810003e3b00` |
| vendor | 1610612736 | `a3ae0f4b4cbca08899a92efb114b9d23412966dfcc16a9b223f44802b75875d6` |
| odm | 1179648 | `9094d4642812dc58e38cc743dcd02a158e589dbbbba93d14bc5aaed557764539` |

The allocation totals **7488376832 bytes** against the project-selected group
maximum **9122611200 bytes**. The latter reserves 4 MiB from the reviewed
`9126805504` super constraint; neither the reserve nor the sum supplies missing
stock geometry. Vendor's preserved ext4 prefix is `1585115136` bytes and ODM's
is `1073152`; their remaining bytes include AVB space. Raw allocation image
hashes differ from the AVB-complete image hashes and are checked separately.
The metadata operation order matches the pinned package builder's logical order:
system, vendor, product, odm, system_ext. Changing allocation order requires a new
reviewed contract. This model includes no physical-image or firmware operation.

## Reviewed immutable source references

[pins.json](../compat/recovery-install-contract/pins.json) records exact repository,
commit, tree, path, byte count and SHA-256 for 12 raw source files, plus exact
line text for the relevant observations. Four bounded public commit JSON replies
bind each commit to its tree. Those replies and source texts were read over HTTPS;
they are not signed source authenticity or reproducible recovery-build evidence.

| Reference | Commit | Tree |
| --- | --- | --- |
| [TeamWin recovery](https://github.com/TeamWin/android_bootable_recovery/tree/03989a88a646f623d6cd16cdb0b31faccd84f907) | `03989a88a646f623d6cd16cdb0b31faccd84f907` | `f9d4eff18074124a46ed943b33ffc08e660eb234` |
| [TeamWin vayu device](https://github.com/TeamWin/android_device_xiaomi_vayu/tree/5c406d54af60a62c15f183e6cd18c182def3b021) | `5c406d54af60a62c15f183e6cd18c182def3b021` | `765899268afcda72d52298d3dfbef295bc3bef93` |
| [AOSP Android 11 recovery](https://android.googlesource.com/platform/bootable/recovery/+/1ed404b31fa668bdb6569fc7ba4e8009a0938ee6/) | `1ed404b31fa668bdb6569fc7ba4e8009a0938ee6` | `b17101211153d9af76b6c8e49c05cb573936c142` |
| [AOSP Android 11 system/core](https://android.googlesource.com/platform/system/core/+/6072de17cd812daf238092695f26a552d3122f8c/) | `6072de17cd812daf238092695f26a552d3122f8c` | `a8c5c6b5144cb27cd55cb602c231840dd3d1905e` |

Source observations that define the next offline contract:

1. TeamWin `twinstall.cpp:128,186` extracts and executes the ZIP updater;
   `installcommand.cpp:278–280` supplies recovery API, status pipe and ZIP path.
   This is distinct from TWRP GUI partition handling. API 3 is not Android 3.
2. TeamWin and AOSP `updater_runtime_dynamic_partitions.cpp` are byte-identical
   (`1e8ce683…0171536`). Line 303 imports existing metadata with
   `MetadataBuilder::New(PartitionOpener(), super_device, 0)` and line 350 calls
   `UpdatePartitionTable(..., 0)`. The map path separately derives a metadata
   slot from the runtime suffix at line 78. That distinction must be retained;
   this contract does not silently assume slot zero or invent a suffix.
3. `PerformOpAdd` gives partitions `LP_PARTITION_ATTR_READONLY`; new runtime
   mappings request `force_writable=true`. An already active mapping only returns
   its existing path at line 89. It does not prove that mapping is writable or
   unmounted. `remove_all_groups` first tries to unmap each existing partition.
4. `dynamic_partitions.cpp:87,105–111,128` uses a stash-directory retry marker and
   may skip a metadata update when retrying. This adds a stateful requirement
   beyond operation parsing; it is outside the metadata-only model.
5. `liblp/builder.cpp:167–182` can refresh stored block-device information through
   `opener->GetInfo`. The ordinary-file model must import the retained metadata
   using **`MetadataBuilder::New(metadata, nullptr)`**. Using default runner disk
   geometry would discard the archive provenance.
6. `partition_opener.cpp:45,71,77` resolves `/dev/block/by-name` and probes block
   I/O alignment. `writer.cpp:326,350,362–393` opens writable storage, checks
   existing geometry, reads primary/backup metadata, can synchronize a damaged
   copy, and writes metadata. Neither `UpdatePartitionTable` nor
   `FlashPartitionTable` belongs in the proposed read-only-source model.
7. `images.cpp:70,113–123` provides compact geometry+metadata file reading and
   serialization to an already open descriptor. This compact serialization does
   not reproduce full raw super copy offsets or device-mapper behavior.

The official image/signature/static 246-ELF audit remains valid within its
reported scope. The image source revision remains unattested, the active
recovery remains unknown, and the static Xiaomi updater has not executed.
TeamWin/AOSP source equality does not identify Xiaomi's implementation.

## Next offline-reproducible prerequisite

The parent already owns stock geometry run `48092829879` and its sole watcher.
This task does not dispatch, poll or duplicate it. Its completed report must be
reviewed independently; the contract never infers success from a run ID.

After authenticated serialized stock geometry is available, a separate hosted
ordinary-file harness can make the following narrow diagnostic concrete:

1. Bind exact archive/member hashes, selected-OTA matching components, metadata
   format/version/checksums, every original geometry and metadata slot/copy,
   backing records, flags and extent tables. Reject ambiguity and unsupported
   topology. Keep declared geometry separate from actual phone geometry.
2. Open only retained read-only ordinary descriptors through an explicit
   allowlist; deny default path resolution and device fallback. For full raw
   input, read original slots using a read-only opener without calling hardware
   `GetInfo`. Preserve all parsed records before import. A compact empty-super
   file has a narrower scope and cannot prove absent raw slot copies.
3. Import with `nullptr`, replay the exact plan's remove/add/resize builder
   sequence and readonly attributes, export, serialize through `WriteToImageFile`
   to an exclusively created new ordinary descriptor and read it back. Never
   call the updater's runtime operations, mapper or either partition-table writer.
   Keep original input hashes unchanged.
4. Validate 512-byte extent units independently of filesystem 4096-byte blocks;
   check safe arithmetic, per-device bounds/first usable sectors, metadata
   separation, indices, extent sums, nonoverlap and group limits. Retain the
   original backing records/alignment/offset/geometry; report unsupported
   slot-suffixed cases rather than substituting defaults.
5. Exercise real native controls for malformed metadata/checksums, impossible
   allocation and invalid slots; independently exercise audit controls for
   overlap/index/overflow and stale image identity. Separate native rejection
   from audit-side rejection and record original success plus every actual result.

That future result could validate an **extent-table/file serialization model**.
It cannot validate TWRP mappings, a busy active mapping, writable access, stash
retry state, live storage topology, interrupted-write behavior, installation or
boot. A later rawfile payload reconstruction test would require five exact image
hashes before/after, complete transfer-list v4/Brotli bounds and negative controls;
it still must not execute bundled updaters or recovery init. No native harness or
payload reconstruction was implemented or executed in this task.

Missing ROM obligations remain explicit: real first-stage/DT selection and Xiaomi
binary equivalence; namespaces; stock-vayu Binder/framework and HAL; full VINTF
ABI/semantics; AVB trust and rollback; plaintext/permissive boot. The historical
**5350 neverallows, 16 failed checks/eight allows** remain unresolved.

## Reproduce the static audit

Use the five existing ordinary small reports under
`REPORT_ROOT/vayu-reports-RUN/FILENAME`. Store each pinned raw source as
`SOURCE_ROOT/ID.txt` and the four raw public commit replies under their pinned
`file` names. TeamWin source URLs are
`https://raw.githubusercontent.com/TeamWin/REPOSITORY/COMMIT/PATH`; AOSP URLs are
`REPOSITORY/+/COMMIT/PATH?format=TEXT`, decoded once from base64 before checking
the raw byte hash. Commit metadata URLs are recorded verbatim in the pin file.
Keep all images, ROM archives and full native inventories on GitHub.

```sh
node scripts/recovery-install-contract.mjs \
  --reports-root /data/data/com.termux/files/usr/tmp/opencode \
  --sources-root /data/data/com.termux/files/usr/tmp/opencode/recovery-install-contract-sources-EfJ7kT \
  --output /data/data/com.termux/files/usr/tmp/opencode/recovery-install-contract-review
```

The output must be new and directly under the approved temporary root, with the
`recovery-install-contract-` prefix. On local Linux use the canonical system
temporary root. An Actions invocation additionally requires exact
`lyanteo/vayu-miui-a10`, GitHub-hosted Linux and canonical `RUNNER_TEMP`, before
opening inputs or creating output. This is a text-only audit on either platform.

Files are bounded to 128 KiB for JSON/project references, 256 KiB for source, and
2 MiB aggregate. Symlinks, noncanonical paths, hardlinks, special files, NUL and
invalid UTF-8 are rejected. Inputs are rehashed after success or failure. Invalid
input/contract and report-finalization failures return nonzero. Refusal before
creating a safe exclusive output directory prints a diagnostic and writes nothing.
No arbitrary output root, preexisting directory or binary-input mode exists.

Every initial and retry output attempt checks the 128 KiB byte ceiling, creates
a fresh exclusive `O_NOFOLLOW` ordinary temporary file, writes through its
descriptor, verifies its identity/link count/length, and commits by rename.
Canonical directory identity is checked throughout. An existing destination must
be a single-link ordinary inode created by this invocation; a substituted symlink,
hardlink or unowned file is refused. No retry truncates or writes through the
existing final path.

Each confirmed attempt retains its expected ordinary-file identity, exact bytes
and SHA-256. After the later writer finishes, the complete pair is read again
through bounded no-follow ordinary-file checks and compared with those exact
attempts. This runs after both the initial report→summary order and the reversed
summary→report retry order. A missing file, changed identity, alias, changed
length or changed content makes the pair incomplete even if both writes returned
normally. Pair failures enter the same sticky bounded retry/exhaustion path;
there is no additional self-retry. This checks the last controlled output boundary
and does not prevent external changes after the audit returns.

The two outputs have independent attempts. Any output failure makes the audit
permanently incomplete and invalidates its initial outputs before one bounded
retry per output. The retry writes the blocked summary before the JSON so the
JSON includes any exhausted summary failure. Exhausted or unconfirmed outputs
are removed only after verifying ownership and the canonical ordinary-file/link
boundary. Every write, close and cleanup failure is recorded. A failed removal
can leave an unconfirmed or stale path; the CLI then emits an explicit bounded
JSON diagnostic on stderr, including attempt, exhaustion and cleanup results.
The diagnostic is at most 8192 bytes and reports the count of earlier error
messages omitted from that bounded view; the returned report retains all errors.
Retained files alone do not establish a completed audit after output failure.

Tests cover evidence identity drift, stale raw-versus-AVB sizes/hashes, forbidden
backends, unsupported claims, path confinement, hosted guard order, current
project rejection, failure reports and input rehash. Output fault controls start
from clean, passing actual evidence and cover both output orders, isolated
pre-write/write-then-throw/commit-then-throw failures, exhausted retries, explicit
removal failure, initial/retry symlink and hardlink substitution, exclusive
temporary-file creation, retry byte limits and the CLI's bounded stderr diagnostic.
Pair controls silently delete or replace the earlier output during the later
commit without throwing, in both orders. They also check unowned byte-identical
replacement, same-inode/same-length corruption, interference in both bounded
passes and the actual CLI's response to the original silent-deletion reproduction.
External ordinary fixture bytes must remain unchanged. With
`RECOVERY_INSTALL_CONTRACT_REPORT_ROOT` and
`RECOVERY_INSTALL_CONTRACT_SOURCE_ROOT`, they additionally authenticate actual
small reports/source text and run the CLI without opening any image. They do not
provide recovery, installation or boot evidence.
