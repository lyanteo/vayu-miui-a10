# Native pinned AOSP fstab parser audit

When dispatched, this lane compiles and runs one unchanged AOSP Android 11
`fs_mgr` fstab parser path against bounded synthetic text held in memory on
GitHub Actions. It does not consume ROM archives, partition images, or native
inventories, and no native result exists until a hosted run completes.

Actual hosted run [48349146300](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48349146300)
failed with exit code 1. The authenticated job log (job 148464511007, SHA-256
`a74ee75455d1595b3040f9718cdfcea9b08147c8d79612db68ee0c3a3c38baf6`),
lines 6579–6587, records successful JavaScript/tool prerequisites and the final
readback-verified pair marker, followed by exit 1 without an error message.
The workflow withheld the report/evidence artifacts. The cause and native stage
reached remain unknown; elapsed time establishes neither. No successful native
result is claimed for that run.

## Fixed source identity

The source pin file records AOSP `platform/system/core` revision
`6072de17cd812daf238092695f26a552d3122f8c`, root tree
`a8c5c6b5144cb27cd55cb602c231840dd3d1905e`, complete tree ancestry for every
source, full file lengths/SHA-256/Git blob IDs, and exact parser-range hashes.
The hosted runner authenticates the commit, all pinned tree listings and source
bytes before compiling. It keeps the downloaded original source bytes, selected
parser ranges, compiler logs, fixture bytes, ELF metadata and native observations
in a separate GitHub Actions evidence artifact.

The commit-to-root-tree association is taken from commit JSON returned by the
fixed Gitiles HTTPS endpoint; the raw Git commit object is not downloaded and
rehashed locally. Pinned tree listings and source bytes are independently
reconstructed and checked against their fixed IDs and hashes.

Each pinned HTTPS request allows at most three attempts under one 65-second
monotonic deadline, including fixed 1-second and 2-second backoffs. Each attempt
has an abort signal capped at 20 seconds or the remaining request time, covering
both headers and body reads. Deadline checks also reject late headers, chunks
and stream completion. A retried response starts with an empty byte buffer;
partial bytes from a failed stream are discarded.

Retries are limited to HTTP 429/500/502/503/504, explicit timeout/abort errors and
the transient transport codes `ECONNRESET`, `ETIMEDOUT`, `EAI_AGAIN`,
`UND_ERR_SOCKET`, `UND_ERR_CONNECT_TIMEOUT`, `UND_ERR_HEADERS_TIMEOUT` and
`UND_ERR_BODY_TIMEOUT`. Error-body cancellation is best effort and cannot replace
the original error or stall a retry. Other HTTP errors, redirects, permanent TLS
or DNS failures, unclassified errors, response-size violations and source
length/hash/blob mismatches fail without retry. Authentication remains mandatory
after transport and outside the retry boundary. Synthetic JavaScript tests use
injected fetch/clock/pause functions and controlled abort signals; they perform
no network requests and do not establish hosted availability or native behavior.

The native executable contains the unchanged `ParseMountFlags`,
`ParseFsMgrFlags` and `ReadFstabFile` source ranges from
`fs_mgr/fs_mgr_fstab.cpp`, plus unchanged pinned `android-base/strings.cpp` and
the genuine `fstab.h`, `strings.h`, `parseint.h` and `file.h` headers, including
the pinned `macros.h`, `off64_t.h` and `unique_fd.h` dependency headers. The only supplied
parser dependency is a deliberate slot-update stub: it accepts ordinary rows
and rejects any fixture requesting slot selection. A bounded `sysconf` stub
throws if percentage-zram parsing tries to inspect host memory.

The harness calls `ReadFstabFile(stream, false, ...)` only. This is one parser
path (`proc_mounts=false`); no second variant such as `proc_mounts=true` or a
`NO_SKIP_MOUNT` build is compiled or exercised.

Fixtures cover ordering, comments, mount flags and filesystem options, logical
and first-stage flags, AVB fields, encryption/metadata fields, malformed input,
slot-selection boundary rejection, comment-only input with no rows and the
blocked percentage-zram host query. The harness serializes a selected
`FstabEntry` projection: block device, mount point, filesystem type, mount
flags, filesystem options, logical partition name, key location, metadata key
directory, metadata encryption, encryption options, vbmeta partition, AVB keys,
length, reserved size, zram size, and the `wait`, `check`, `first_stage_mount`,
`logical`, `avb`, `formattable`, `crypt`, `force_crypt`, `force_fde_or_fbe`,
`file_encryption`, `slot_select`, `slot_select_other`, `quota`, `late_mount` and
`no_fail` flag booleans. Fixture equality is exact only for this emitted JSON
projection, return status, stderr and input/output metadata; it is not equality
of every member of the complete `FstabEntry` structure. A valid bounded
synthetic fstab row reaches the seccomp control, where an ordinary `openat`
attempt dies with `SIGSYS`; ELF imports are also checked for direct filesystem,
device, mount, init and policy operations.

## Evidence limits

These results establish behavior of the single pinned AOSP parser path and
support library for the listed synthetic inputs and serialized projection only.
Historical run 48129382363 was a separate source-function replay with mocked
filesystem/property/directory I/O; it is not evidence of actual Xiaomi DT/fstab
selection or mount behavior. Neither run establishes Xiaomi's proprietary
binary equivalence, selected fstab, DT/default-file selection, overlays,
mount/device behavior, encryption compatibility, init execution, SELinux
acceptance or boot.
No phone operation or partition write occurs. Historical SELinux neverallow
results remain **5,350 checks, 16 failures and eight conflicting allows**; this
lane has no `-N` path and does not change that result. `readyToPackage`,
`readyToFlash` and device-test status remain false.

The workflow is manually runnable only in the fixed GitHub repository and
hosted x86_64 workspace. Its JavaScript tests validate input authentication,
runner guards, nested include staging, the seccomp control wiring, JSON boolean
serialization and native-result verification; they do not execute native code.
The native result exists only after a hosted Actions run completes and its report
is reviewed. Report summary append and report/evidence upload require both a
successful audit step and the final readback-verified pair marker. If that gate
is absent, the workflow withholds the uncertain pair and publishes only a
bounded standalone failure notice.

On failure, the script writes one JSON diagnostic line to stderr, capped at
4,096 serialized UTF-8 bytes including its newline. Only an already
readback-verified final report pair supplies error strings and stage facts
(`nativeHarnessBuilt`, `nativeHarnessExecuted`, `parserExecuted`, and control
count). At most four errors are included. A failed native compile/link may also
include its exit code, signal/spawn error code, and up to four normalized compiler
diagnostic lines (900 serialized bytes total); absolute runner paths are reduced
to basenames and terminal controls are escaped. With compiler details present,
the ordinary error strings have a smaller per-item cap so the whole record stays
within budget. These failure-only facts establish no parser execution, audit
success or readiness. Successful audits emit no such diagnostic. Missing or
unverified pairs, including guard and persistence failures, emit one fixed
bounded notice without their uncertain paths or error details. The nonzero
failure status, closed gates and failed-report/evidence withholding policy remain
in force.

Hosted run [48437866555](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48437866555)
passed source tests and compiler-tool setup but failed the pinned parser compile/link
with exit 1 before producing a native executable. The readback-verified failure
record confirms all three native execution facts false; the actual compiler text
was not retained in its small failure artifact or job log. No C++ or flag change
is justified by that run. The new bounded diagnostic is source-only until a
reviewed snapshot and future hosted run verify it.

Run [48463416593](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48463416593)
now records the concrete compile error: `ReadFileToString` was undeclared in
`android::base`. The pinned helper range contains `ReadDtFile`, whose body needs
that declaration even though the selected memory-parser path does not call it.
The correction includes the original `file.h` and its three dependency headers,
all authenticated against the existing AOSP tree and full byte/hash/blob pins.
Parser ranges, compiler flags, sandbox, fixtures and native acceptance checks
are unchanged. No substitute file I/O function is added. Compilation and parser
execution still require a new hosted result; no Xiaomi DT/fstab or boot result
is established by the header correction.

Run [48505296367](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48505296367)
failed while fetching pinned AOSP source with HTTP 503, before compilation. The
bounded retry correction and its synthetic tests do not change the source pins,
parser ranges, compiler flags or harness sandbox. The header correction and
native parser execution remain unvalidated by that run; a reviewed changed
snapshot and a future hosted result are still required.

The recovered authenticated job log for run
[48537844553](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48537844553)
(job 149121827488, 521,415 bytes, SHA-256
`067e7b8e798b4d833ae23368e16e19b95184e6e9c565b92b655ef0ca95378112`)
contains the final pair marker and a verified failure diagnostic at line 7113.
It records `nativeHarnessBuilt`, `nativeHarnessExecuted` and `parserExecuted`
true, three completed controls, and
`missing-fs-manager-column process metadata/stderr differs`. The control order
establishes that the blocked-open control and both valid parser fixtures passed
before the first rejection fixture failed verification. The failed pair and
raw native output remain withheld; the failure artifact contains only a notice.

The authenticated parser source at line 479 writes
`LERROR << "Error parsing fs_mgr_options";` without a newline. The host adapter
previously expanded that expression to bare `std::cerr`, so it could not satisfy
the fixture's exact newline-terminated stderr contract. The source correction
uses a temporary host log-line object that appends one newline at the end of
each logging statement, retaining chained stream insertion. All three rejection
fixtures still require their exact messages, one newline, exit status zero,
no signal and an empty rejected parser result. The pinned parser ranges and
headers, compiler flags, seccomp policy, final-pair publication gate and source
retry bounds are unchanged. This diagnosis follows from the authenticated source
and adapter; the historical raw stderr is unavailable. Focused JavaScript
regressions exercise the actual rejection-fixture verifier and check adapter
wiring. Native validation of the corrected adapter and all six fixtures still
requires a reviewed changed snapshot and a future hosted run. The recovered
partial parser result establishes no Xiaomi selection, mount/device, init or
boot behavior, and every readiness gate remains false.
