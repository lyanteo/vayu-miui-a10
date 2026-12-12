# Native host first-stage fstab source replay

Task3 candidate-file changes are prepared for sole coordinator
`ses_d96ec8853ffeaz6ODVEFCHxMIy`. **No native build, ELF inspection, native
execution, workflow dispatch or publication has been performed by this worker.**
Local checks use inert JavaScript and the authenticated complete candidate text.
The workflow is the only native entry point and rejects local/phone environments.
Earlier hosted controls do not validate these new candidate scenarios.

The input is successful DT inventory run
[`48108421719`](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48108421719),
commit `66b7e5c54415fa0f2871668c385025e7633e2645`. Its complete report is
143942 bytes, SHA-256
`6531d9406beb9bc0f037dad6eda75e4df5ed8ac133293c9c6116c183fa6e35aa`.
That run validated five boot DTBs and twenty unapplied DTBO entries with libfdt.
It did not execute these AOSP fstab functions. This replay adds a concrete
host native diagnostic without selecting a boot tree or applying an overlay.

The eleven owned files are four `scripts/first-stage-fstab-replay*.mjs` modules,
`tests/first-stage-fstab-replay.test.mjs`,
`.github/workflows/first-stage-fstab-replay.yml`, this document, and
`compat/first-stage-fstab-replay/{pins.json,candidate-fstab.qcom,backend.h,harness.cpp}`.
Existing DT/init/analyzers, SELinux, shared plan and core files remain read only.

## Source and provider boundary

The replay compiles **function projections**, rather than the original complete
fs_mgr/init translation units. All bytes in the selected complete line ranges
are retained, including every parser/selection function body. The generator
authenticates each complete source file and Git blob, compares each range's
length and SHA-256, then adds only includes, namespaces and explicit I/O macros
outside those ranges. Persisted provider, projection and fixture files must
compare byte for byte before compilation. Compiler entry/exit instrumentation
and the memory-stream mock record one bounded ordered trace without inserting
trace statements into source bodies. Each generated stream must precede the
parser entry in the same DT attempt; both failed parser attempts must complete
before fallback file parsing. Generation failure is a separate evidence state.

[`pins.json`](../compat/first-stage-fstab-replay/pins.json) contains 13 full source
hashes, their Git blob IDs, commits, root trees and every intervening directory
tree. The runner reconstructs Git tree object hashes from each complete Gitiles
listing and checks ancestry and ordinary leaf mode, in addition to full SHA-256.
The core revision is R `6072de17cd812daf238092695f26a552d3122f8c`, root tree
`a8c5c6b5144cb27cd55cb602c231840dd3d1905e`. Its three primary source identities
also have to match the authenticated DT report. The genuine libgsi constants
header comes from gsid `dfe4505bc9a0193a514510e38974128a9cc8e6f7`, root tree
`fff470c5da67fffdcc44c43193b6bffd85a39801`; that independently pinned provider
is not asserted to be the MIUI build's header.

| Source on pinned core R | Inclusive lines | Preserved contents |
| --- | --- | --- |
| `fs_mgr/fs_mgr_fstab.cpp` | 52–509 | Constants/flag table; CalculateZramSize, ReadDtFile, ParseFileEncryption, SetMountFlag, ParseMountFlags, ParseFsMgrFlags, InitAndroidDtDir, IsDtFstabCompatible, text ReadFstabFromDt, GetFstabPath, **ReadFstabFile** |
| same file | 659–822 | EnableMandatoryFlags, ReadFstabFromFile, parsed ReadFstabFromDt, conditional SkipMountingPartitions, ReadDefaultFstab and entry lookup functions |
| same file | 861–877 | Cached get_android_dt_dir and is_dt_compatible |
| `fs_mgr/fs_mgr_boot_config.cpp` | 29–119 | Actual cmdline tokenizer and DT/property/cmdline boot-config functions |
| `fs_mgr/fs_mgr_slotselect.cpp` | 25–76 | other_suffix, slot getters and fs_mgr_update_for_slotselect |
| `base/properties.cpp` | 50–57 | Genuine GetIntProperty template; GetProperty is the explicit mock boundary |
| `init/first_stage_mount.cpp` | 159–173 | ReadFirstStageFstab only; no mount class or loop |

The seven range hashes are in the pins and generated evidence manifest. The
generated projection is 29795 bytes, SHA-256
`244112dd691c327dd62577bc715c1e5eda255ffad44b2a4972e5c88cd465ff5d`.
The native build links unchanged genuine `base/strings.cpp` and
`base/stringprintf.cpp`, and uses unchanged genuine `fstab.h`, `strings.h`,
`parseint.h`, `properties.h`, `stringprintf.h` and `libgsi.h` providers. It does
not replace the fstab or flag parser with JavaScript or a C++ reimplementation.
Full downloaded originals retain their AOSP copyright/Apache 2.0 notices in
the source evidence artifact. Ubuntu's compiler, standard C++/C libraries and
system headers remain host dependencies; package versions and selected tool
hashes are measured. This is not a hermetic Android build.

`backend.h` and `harness.cpp` are deliberately mocks. The replaced boundaries
are `ReadFileToString`, `GetProperty`, `access`, `fopen`, `opendir`, `readdir`,
`closedir`, `fmemopen` observation and logging. `fopen` supplies memory streams;
`fmemopen`, getline, libc tokenization and the genuine fs_mgr parser execute
on those bytes. No absolute Android path is mapped into the host filesystem.
Missing paths in the explicit closed fixture maps return ENOENT. `/proc/cmdline`
must be supplied explicitly; properties and directories are explicit maps too.
Directory entry types are fixture `DT_DIR`; unknown real filesystem behavior
is not inferred. DSU transformation and host-memory percent-zram queries throw
if reached; they are outside this bounded diagnostic.

After bounded stdin fixture ingestion, an x86_64 host seccomp allowlist permits
memory management, pipe I/O and process exit only. Actual opens, stat/access,
directory enumeration, mounts, devices/ioctl, exec, reboot, sockets and policy
operations cannot execute. Each build must pass an ordinary-path open control
that dies with SIGSYS before opening it. Direct forbidden filesystem/device/
Android imports are also rejected by the hosted ELF check. No ROM executable,
Android library, init, recovery, updater or phone driver is run.

## Inputs and conditional controls

The workflow first checks exact repository, GitHub-hosted Linux x86_64,
`/home/runner/work/vayu-miui-a10/vayu-miui-a10` workspace and CWD, and canonical
`/home/runner/work/_temp`, including every directory ancestor. The script repeats
those guards before input, output, network and native actions. It requires the
fixed Q/R ROM pair, no partition-write authorization, the offline plaintext/
permissive profile and closed project readiness gates. There is no CLI path
override, local native bypass, ROM/cache restore or replacement ROM download.

The checked-in `candidate-fstab.qcom` is the complete **3537-byte** text with
SHA-256 `dd863280d5efc5ede94abda7d7af1589aef39e83fa1e30b69b218282ff7143ca`.
The coordinator authenticated historical run `47998854348`, commit
`1a2fc3833dac583075c1e5e589bd2dfad964640e`, combined artifact
`vayu-a10-experimental-profile` (ID `16139054313`). Its ZIP is 838513 bytes,
SHA-256 `5dbe2d33f4edd904e7e5fbe567f6408e67a3d7b286c8c58990bc29fad706c2de`.
The selected text member `candidate/vendor/etc/fstab.qcom` equals the complete
`ramdisk-fstab.qcom.txt` bytes. The original `experimental-profile.json` is
20353 bytes, SHA-256
`0599a170a15a4dac71bad2432a53a6caa394b6fdac4a0b13706e790fb3f32ecd`.
These identities are recorded in `pins.json`; no gzip/CPIO was decoded or
executed to prepare this fixture. The worker independently checked the supplied
text and profile size/hash. Hosted preflight and report authentication recheck
the full checked-in candidate bytes, not the original ZIP or profile payload.
The reviewed provenance record binds the historical export; it is not a fresh
hosted artifact download. This avoids adding another download or ROM-cache lane.

Only the small report artifact is downloaded first. Complete size/hash and
run/commit authentication must pass before the separate full evidence artifact
can be downloaded or read. Full inventories stay on the GitHub runner. Each of
the five boot inventories must match its report length/hash, tree SHA-256,
container size and counts. Node/property duplicates, missing ancestors,
malformed rows and length errors block replay. The fixture selects raw property
bytes and immediate directory children beneath `/firmware/android`, bounded to
64 nodes, 256 properties and 64 KiB. It never reconstructs DT bytes, processes
DTBO entries or applies overlays. The rest of each full authenticated inventory
is checked for row completeness and bounds; it is not downloaded locally.

The 49 legacy scenarios and 13 complete-candidate scenarios run under both
skip-enabled and `NO_SKIP_MOUNT` parser builds, for **124 expected native
observations** if the new hosted run completes.
Every registration is an independent deep-frozen snapshot, including its
expectation and binding. Its encoded length/hash is checked at registration and
again against the persisted bytes immediately before the native subprocess.
They include:

- The five hypothetical unmodified boot trees at the default directory, each
  through ReadFirstStageFstab and direct ReadDefaultFstab. DTBs 0–3 are expected
  to parse their vendor-only DT text without ramdisk supplementation on the first
  entry point. DTB 4 has no Android node and exercises the conditional fallback.
- Explicit absent/ok/okay/disabled fstab status, ok/okay/disabled children,
  compatible missing/wrong, every mandatory DT field missing, optional mountpoint
  and lexical sorting, including a disabled incomplete child.
- Generated DT text with an empty fifth column and a malformed file: **native
  ReadFstabFile**, not JS, must reject them. Call traces require the failed first
  DT attempt, ReadDefaultFstab's second DT attempt and file parsing in that order.
- Successful DT-only selection versus direct default's DT-plus-file append,
  fallback first_stage_mount filtering, file failure while DT remains usable,
  and DT success skipped to an empty list without triggering fallback.
- Suffix key order, ODM/vendor/root path order, unavailable suffix files,
  DT over preexisting property over cmdline, hardware.platform fallback,
  explicit android_dt_dir override and recovery presence/missing recovery fstab.
- The measured empty force-normal-boot view as an explicit hypothetical fixture;
  no ramdisk root switch is executed or inferred.
- The exact `/system/system_ext/etc/init/config/skip_mount.cfg` path, a wrong
  path, early visibility, and a separate hypothetical post-switch view. The
  harness directly calls the same skip source function for that post view;
  it does not execute switch-root or the init mount loop. Parser variants do
  not prove which variant Xiaomi built or that an entire init links that way.
- Actual slotselect helper behavior with explicit `_a` or missing suffix,
  bounded malformed/duplicate native protocols, and the syscall-filter control.

Legacy fallback input remains six report-derived first-stage rows, including
metadata. Those 49 snapshots and expectations are retained as controls, not
relabeled as candidate evidence. The new `candidate-*` scenarios bind the
entire original file, including comments, spacing, the final newline and all
16 rows. Ten initial cases expose it for each of five hypothetical boot trees
at `/fstab.qcom`. Trees 0–3 must still return DT-only `/vendor` from
ReadFirstStageFstab without opening the candidate. Direct ReadDefaultFstab must
append all 16 file rows after the DT row, including repeated SD mountpoints.
Tree 4's first-stage fallback must parse the full file before retaining its six
first-stage rows; its direct default view must retain all 16 rows.

The remaining three candidate scenarios keep the measured empty
force-normal-boot view separate from two hypothetical post-switch skip-only
views. The latter start with the complete initial candidate and expose either
no skip file or a synthetic `/system` line at the exact skip path after the
initial parse. The line is not a recovered Xiaomi configuration. The enabled
variant must reflect that visibility change, while `NO_SKIP_MOUNT` must not.
No root switch or mount loop runs, and no scenario decides which Xiaomi branch
executes. Properties and header-only cmdline remain hypothetical; bootloader
mutations, selected DT/overlays and actual post-switch visibility are unknown.

Candidate text is authenticated before scenario creation and again from each
visible candidate fixture immediately before native execution, independently
of the complete encoded fixture hash. A rewritten fixture hash cannot turn a
truncated or edited candidate into accepted input. Hex encoding and persisted
stdin readback preserve the full file byte for byte. The empty force-normal
view records the same source provenance but explicitly contains no candidate
file; its absence is not a successful full-file parse.

## Failure finalization and artifacts

Every consumed or failed baseline input attempt is retained. Ordinary inputs
require `nlink=1`, canonical parent directories, O_NOFOLLOW and stable
device/inode/mode/owner/link-count/size/mtime/ctime across open and hashing.
After any auth/source/build/control failure, all recorded attempts are rehashed
independently. Fresh private runner work is removed with bounded traversal that
rejects symlinks or linked/nonregular leaves. Final status is calculated after
rehash and cleanup. Native byte/row/trace/stream limits and JS input/evidence
budgets fail closed; no exhausted partial pass is accepted.

Both JSON and summary are attempted independently on each of at most two final
output attempts. The canonical output directory's device/inode/mode/owner is
captured. Each committed single-link ordinary file is bound to its created
device/inode, length, exact bytes and digest. O_NOFOLLOW descriptor readback
checks the complete pair after the later writer on both initial and blocked
retry paths, then confirms stable entries and the captured directory. Any
failure is sticky, including silent corruption/substitution and write-then-throw.
Exhaustion attempts cleanup of every owned final/temporary file independently,
with bounded explicit cleanup failure details. Foreign entries, even identical
bytes on a different inode, symlinks and external hardlink aliases are preserved.
A directory identity change prevents cleanup through its replacement.

The workflow emits/shares the summary and uploads final reports only if the
script returns the exact readback-confirmed-pair marker. A verified blocked
pair is eligible as failure diagnostics; exhaustion/foreign-entry failures emit
no marker and cannot upload a retained foreign passing JSON as this run's
report. Evidence logs remain separate. No protection against uncontrolled
changes after the final verification returns is promised.

`vayu-a10-first-stage-fstab-replay-reports` contains only JSON/summary, each
bounded to 1 MiB. `vayu-a10-first-stage-fstab-replay-evidence` separately contains
authenticated source/trees, projections, fixtures, ELF metadata and native
stdout/stderr/build/control logs, bounded to 24 MiB total. Executables remain in
private runner work and are deleted; neither artifact contains binaries,
partition images, ROMs or an installer. The original full inventory artifact
remains separate on GitHub.

`nativeReplayCompleted` can become true only for this hosted source mock
diagnostic after all controls, integrity and cleanup pass. Actual DT/fstab
selection, Xiaomi/native binary equivalence, mounts, permissive/plaintext boot,
SELinux, Binder, full VINTF, ROM, package, flash and device-test gates remain
false even then. The R-first/Q-next `/apex` creation gap, missing Q
MountMissingSystemPartitions fallback, four init binary proofs and historical
SELinux neverallow 5350/16/8 remain visible and unresolved.

The evidence artifact also retains the exact candidate text; the small report
records its full length/hash/provenance and each candidate scenario's visibility.
Post-skip report scenarios retain both before/after entries.

Local focused tests use `bun test tests/first-stage-fstab-replay.test.mjs` on this
phone, with ordinary JavaScript fixture files only. The runner uses Node22.
Optional `FIRST_STAGE_FSTAB_REPLAY_SMALL_SOURCE` supplies only small pinned source
texts/tree listings and `FIRST_STAGE_FSTAB_REPLAY_SMALL_REPORT` supplies the
completed small DT report. They do not enable native tools or full inventory
downloads. Earlier YAML review used the parent's supplied pure JS yaml 2.8.2;
Task3 syntax and unchanged hosted/authentication ordering were checked with
Bun's built-in YAML parser, without installing a dependency.
The original `first-stage-fstab-replay-freeze-20261209` was rejected as
FSTAB-R1/R2/R3; its files, review and reproductions remain unchanged. Those old
19/19 focused and 772/716/2-fail/54-skip shared-suite results describe old bytes.
Correction controls check every intended case entry/file/cmdline/hash and object
identity, silent retained-byte/entry/directory interference in both output
orders/attempts with foreign preservation, and missing/misordered DT parser
stream evidence. They use the exact production JS functions through a VM with
in-memory filesystem fixtures; no parser, native code or full inventory executes.
Optional `FIRST_STAGE_FSTAB_REPLAY_REPRO_OUTPUT` saves these bounded synthetic
observations as a new exclusive JSON file for the fresh freeze.
The final required full JS suite uses the parent's relocation/allocation fixture
environment. **Compilation, link/provider closure, seccomp positive/negative
controls, instrumentation traces and all 124 results for this changed source
remain pending on GitHub Actions.** No hosted result is claimed by this Task3
preparation. The candidate byte/authentication and scenario registration
regressions were observed RED before implementation and GREEN afterward.
The focused Bun check finished with 55 pass, 3 preexisting optional-evidence
skips and 0 fail. Inverting the new per-scenario candidate guard caused the
retargeted-fixture-hash mutation regression to fail; the guard was restored.
