# Offline R-first / Q-next candidate contract

This new lane checks the existing candidate without changing its paths or
contents. Its [script](../scripts/first-stage-candidate-contract.mjs),
[pins](../compat/first-stage-candidate-contract/pins.json),
[focused tests](../tests/first-stage-candidate-contract.test.mjs) and
[workflow](../.github/workflows/first-stage-candidate-contract.yml) are owned
under `first-stage-candidate-contract`. The frozen fstab native audit,
init-proof files and boot builder are read only. Integrator
`ses_d9df33101ffeWvaY3tjRLj2a4c` owns review, the exact integration suite,
publication and dispatch. This worker did not publish or dispatch.

## Concrete unresolved prerequisites

The selected source combination retains the `/apex` tmpfs gap described in
[the source review](first-stage-source-path.md): Q creates that mount in first
stage, whereas R creates it during second stage. R first stage followed by Q
next stage reaches neither of those two creation locations. The pinned Q
`MakePrivate` function changes mount propagation; it does not create tmpfs.

There is also an explicit ordering constraint: Q `init/init.cpp:697–706` calls
`SetupMountNamespaces()` and treats failure as fatal **before**
`LoadBootScripts()`. An RC-only correction cannot supply this prerequisite in
time on that source path. An empty `/apex` directory also does not issue the
required mount. These are authenticated source observations, not native replay,
Xiaomi binary equivalence or an observed boot failure. No directory/path patch
is selected, including `/first_stage_ramdisk` or DT/fstab overrides.

The actual small DT report from run
[48108421719](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48108421719)
binds five boot DTBs and twenty unapplied DTBO entries. Boot trees 0–3 expose
vendor-only fstab text at the default directory. If that DT is accepted on the
pinned source path, the ramdisk entries are not appended; `/system` and other
candidate logical mounts are absent from that list. R `TrySwitchSystemAsRoot`
returns true when `/system` is absent, so the checker does not falsely report a
specific mount failure or successful donor-root switch. The fifth tree's
default-directory observation rejects DT. Actual bootloader/overlay selection,
full cmdline and Xiaomi selection remain unknown.

The existing candidate has `/fstab.qcom` in the initial ramdisk, five logical
first-stage entries and metadata, but no `first_stage_ramdisk` subtree. Its
force-normal-boot exact-file fallback view is empty. These remain conditional
visibility scenarios. The native parser run
[48617029200](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48617029200)
passed **7/7 synthetic controls**, not candidate-fstab parsing or DT selection.
The new lane authenticates that report without repeating the native audit or
interpreting the separate init callback report.

## What the hosted check verifies

Only the fixed GitHub-hosted Ubuntu x86_64 repository/workspace may read the ROM
cache or run the host ZIP reader. No local-image or arbitrary-path CLI exists.
Preflight requires the fixed Q/R pair, the requested offline unencrypted /
permissive profile and false project readiness gates. Missing or expired pinned
artifacts/cache block the check; no alternate run, ROM download or cache save
is used.

The workflow restores the existing vayu ZIP, authenticates its MD5/SHA-256,
reads only stock `boot.img` into runner memory and checks stock boot/kernel/DTB
hashes and boot ID. Historical run `47998854348` has one combined artifact,
`vayu-a10-experimental-profile` (ID `16139054313`). The workflow downloads it once
on the runner to `first-stage-candidate-contract-input/profile/`. Its report is
`experimental-profile.json`; the checker directly consumes
`candidate/profile-manifest.json`, `candidate/ramdisk-no-encryption.cpio.gz` and
`candidate/boot-cmdline.txt` below that same directory. No input relocation or
separate candidate artifact is needed. Exact profile/boot/DT/native report pins bind
those inputs to the historical candidate. Candidate gzip and decoded stock /
candidate CPIO hashes must all match. No diagnostic boot image is downloaded.

The independent newc reader checks bounded framing, names, supported member
types, checksum and trailer. It never extracts members or follows Android
symlinks. Comparison preserves member count/order, exact header/name bytes and
all thirteen header fields for untouched members, plus their complete raw
records, payload and padding. Fstab alone may change `filesize` and CRC `check`;
its remaining eleven fields and exact header/name bytes must match. Its payload
must equal the existing unencrypted-fstab transformation, with no AVB, mount,
path or extra comment edits. The trailer stays byte-identical. Zero archive
tail padding may change length and is reported separately. This is a member
metadata guarantee, not a claim that the two complete archives are identical.

Before report authentication or source fetching, the script independently
attempts bounded registration of every required restored/repository input.
This includes candidate manifest (512 KiB), gzip (4 MiB) and cmdline (2048 bytes),
even if the cache, another candidate file or a later report is missing/rejected.
The repository list includes the loaded transitive `scripts/stream-ota.mjs`.
Registration establishes a baseline; it does not authenticate candidate bytes.

`inputCoverage` lists every required restored/repository path, its bound,
baseline status (`registered`, `missing`, `rejected` or `not-attempted`) and
whether final integrity contains its rehash. Rejections retain bounded identity
diagnostics. `requiredInputCoverageComplete` requires every such baseline;
`inputRehashCompleted` additionally requires every rehash. Missing/rejected
baselines or partial/failed rehash cannot yield `allInputsUnchanged: true`.
A corrupt but bounded manifest can have an unchanged baseline while its byte
authentication fails; `auditCompleted` still remains false.

The script records the Ubuntu unzip package owner/version and binary hash,
uses no ROM executables, hashes every successfully tracked input again even on
analysis failure, and removes its empty private work directory. Generated source
evidence and any registered host tool are also rehashed. The original cache is
opened read only. Full decoded CPIO, images and executable inventories are not
outputs. Small JSON/Markdown reports have a readback-verified pair, with the
JSON hash in the summary; uploads require that flag. Authenticated source text
has a separate bounded artifact. Output failures withhold the unverified pair.

A successful job may report
`completed-offline-check-candidate-contract-unresolved`. It means this bounded
check completed; `candidateContractSatisfied`, `candidateReadyForHandoff`,
actual DT/fstab selection, Xiaomi equivalence, first-stage handoff/mounts,
permissive/unencrypted boot, package/flash/device gates remain false. Historical
neverallow **5350/16/8** remains visible. No candidate correction, image output,
init execution, Android mount, phone access or partition/data/SELinux action is
performed.

## Focused validation and next proof

Run `node --test tests/first-stage-candidate-contract.test.mjs`. Optional
`FIRST_STAGE_CANDIDATE_CONTRACT_REPORT_FILES` is a JSON map of the four existing
small report paths by pin ID; `FIRST_STAGE_CANDIDATE_CONTRACT_SOURCE_TEXT` points
to the existing decoded source-text directory using `q-init-init.cpp` naming.
They enable text/provenance tests only, never the guarded hosted audit. Local
CPIO tests use synthetic inert text, including mutation rejection for ownership,
inode/device fields, header bytes, CRC, names, ordering, unrelated payloads and
directory-only edits. Actual CPIO comparison is unexecuted until a hosted run.
Memory regressions run the actual `main` control flow with inert input text and
the unchanged shared identity/read/rehash implementation through memory I/O.
They cover a missing later report, failed workflow tests, source-fetch failure,
corrupt manifest, independent missing/over-budget/symlink candidate rejection,
relative ESM import coverage and transitive-input mutation. Analysis dependencies
are placeholders in that model; no archive/image bytes or host tool are used.
The combined artifact regression retains its exact 595 bytes of ZIP directory
metadata (eight members), checking the fixed workflow download and direct input
mapping. Memory fixtures seed those actual member names independently of the
checker plan and exercise each required combined member missing, corrupt
manifest/cmdline and inert invalid gzip rejection. Directory membership does
not authenticate payload hashes; actual gzip/decoded-CPIO comparison stays
pending the hosted check. The optional report fixtures also require the existing
small `candidate/profile-manifest.json` and `candidate/boot-cmdline.txt` below
the profile report's directory; neither test reads or downloads a real gzip.

The [specific next native proof](../compat/first-stage-candidate-contract/next-native-proof.json)
pins exact Q namespace functions and their pre-RC call site for a future
memory-backend source projection. It also specifies the actual candidate fstab
input and unchanged R selection-function replay needed beyond synthetic parser
controls. Neither proposed proof executes init or real mount/device operations;
Xiaomi static equivalence remains separate. No source change or directory
correction is justified by those future controls alone.

Revision 3 validation completed **41/41 pass, zero fail/skip**, using the four
existing small reports, two existing candidate text files and seven source
texts. Revision 2's F1/F2 coverage fixes were independently resolved; this
revision addresses the separate F3 combined artifact mapping. Exact source
hashes, prior preservation and focused results are recorded in
`revision3-handoff.json`; independent source re-review is still required before
integration. The earlier revision handoff (33/33), `focused-tests.txt` (24/24),
`small-report-review.json` and 349-file baseline check are historical receipts
from the original worker. That worker snapshot predates the integrator's latest
baseline: overlay only the six owned files, preserving newer shared files.
`rawCpioCompared` and `ramdiskMetadataValidated` remain false for local evidence.
No full suite, hosted run, native replay or actual image/CPIO read was performed.
