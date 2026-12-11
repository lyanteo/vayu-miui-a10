# Pinned Q APEX namespace source probe

This is a separate, prepared source candidate. No native result or workflow run
is claimed. It has no dependency on the frozen first-stage, fstab or init audit
helpers, workflows or candidate files. It does not patch a ROM or choose an
installation transaction. All binary equivalence, handoff, boot and readiness
gates stay false. Historical neverallow counts remain 5350 checks, 16 failures
and 8 conflicting allows; this probe neither loads policy nor resolves them.

The workflow is manual and restricted to the canonical GitHub hosted Linux x64
workspace for `lyanteo/vayu-miui-a10`. Native C++ compilation and execution are
exclusive to that workflow. Local verification is pure JavaScript and text:

```sh
node --test tests/apex-namespace-source-probe.test.mjs
node scripts/apex-namespace-source-probe.mjs preflight
```

## Exact source and extraction

Repository: `https://android.googlesource.com/platform/system/core`, revision
`5aa0e4241029c80617a8e98b07f7f48ab6b3a3d7`. The collector fetches only these
two small Gitiles `?format=TEXT` members, once each, with a 20-second timeout and
an exact encoded-byte budget. Redirects, noncanonical base64, extra bytes,
different raw length, SHA-256 or Git blob are rejected before projection.

| Member | Raw bytes | Raw SHA-256 |
| --- | ---: | --- |
| `init/mount_namespace.cpp` | 5493 | `8bbc7633fb38a328172366e0a9327cc266588434b90ed18c77f313341d80e1e6` |
| `init/init.cpp` | 28332 | `6b63a57a736a6f586fbc990fc978b4e5156eddafeb2e7f73765cc9d4a9c264f8` |

`compat/apex-namespace-source-probe/pins.json` also records their Git blob IDs
and every complete-line range length/hash. Projection preserves unchanged
`MakeShared` (36–46), `MakePrivate` (48–58), `OpenMountNamespace` (60–66),
`GetMountNamespaceId` (68–75), `IsApexUpdatable` (77–80), namespace globals
(82–86), and `SetupMountNamespaces` (90–134). The full raw file is authenticated
before any range is extracted. There is no body replacement, newline
normalization, macro substitution of syscall names or removed error branch.

The unchanged `init.cpp` range 697–706 is wrapped in
`ProbeSecondStageOrdering`. It calls the extracted setup, uses the original
`PLOG(FATAL)` branch, then reaches mocked subcontext/manager/script functions.
The log adapter records the fatal event and throws a private C++ marker to stop
the wrapper. This binds fatal-before-`LoadBootScripts` to pinned source ordering;
it is not execution of full init or proof about the Xiaomi `/init` binary.
An RC action cannot satisfy this prerequisite on that pinned source path.

## Adapters and explicit model assumptions

`backend.h` provides lexical `mount`, `open`, `unshare` and `setns` bindings in
the projection's namespace. Their implementations only record and update
in-memory state. `Readlink`, `ApexProperties::updatable`, `IsRecoveryMode`,
`unique_fd`, logging and the four subsequent init functions are memory adapters.
The original namespace helper bodies are preserved too. Mock file descriptors
are integers starting at 10; namespace inode-like IDs are `mnt:[3101]` and
`mnt:[3102]`. There is no host `/proc` access, fstat/inode lookup or real FD
ownership. The source asks for IDs with `Readlink`, not a stat call.

The backend deliberately requires a preexisting independent mount at `/apex`.
An absent path and an ordinary directory both reject `MS_PRIVATE`. This is a
modeled prerequisite, not observed kernel behavior. The probe creates neither a
directory nor a mount. A successful independent-mount fixture therefore does
not establish that any actual first-stage path provides one.

Every case runs in a fresh process because the unchanged property helper caches
its first result in a function-local static. The event contract checks argument
flags, order, short-circuiting, namespace IDs/handles, return/fatal results and
whether script loading is reached. The 22 source controls cover:

- Shared-root and private-APEX failures, absent `/apex`, and directory-only `/apex`;
  no namespace open, ID read, property read or later init call may follow.
- Independent `/apex` with false/absent updatable property; ordinary namespace
  handles and IDs are recorded, without a recovery query or namespace clone.
- Recovery with updatable property, a separate updatable namespace, unshare
  failure, and setns failure. Recovery short-circuits cloning; clone/switch
  failures are fatal before scripts.
- Failure of each of the two opens or ID reads in flat and updatable cases.
  The pinned setup does not check these helper results: flat cases can return
  true with invalid descriptors or empty IDs. A missing bootstrap descriptor
  causes the modeled updatable setns to fail. A missing default descriptor or
  ID alone is not rejected by the extracted code.
- Direct shared/private helper calls with recursive true/false, checking exact
  propagation flags independently of setup's fixed calls.

`harness.cpp` installs a mandatory x86-64 seccomp allowlist before the projected
functions execute. It permits memory/runtime operations and writes to existing
stdout/stderr only; filesystem opens, readlink, mount, unshare, setns, exec,
device I/O, policy operations and networking are absent from the allowlist.
A harmless real `getpid` syscall must be killed with SIGSYS in a separate denial
control. There is no real privileged-operation denial test. ELF imports are
checked for forbidden native backend calls. This process is a host harness;
no Android ELF, ROM init, phone driver or phone partition is opened/executed.

## Dependencies, integrity and outputs

The nine files in `PROJECT_FILES` are the complete source integration list:
three lane scripts, one focused test, three compat files, this document and one
workflow. Node built-ins are `fs`, `path`, `url`, `crypto`, `child_process`.
`port-plan.json` is read only to keep project gates closed. The lane has no
npm, Python, external repository helper, ROM, image or full inventory dependency.

Runner dependencies: Node 22, g++/gcc 13, libstdc++ 13 development headers,
glibc/kernel development headers, binutils and dpkg-query. Package versions,
tool versions and tool hashes are recorded; this does not pin the moving host
packages byte-for-byte in advance. Compilation uses `-MD` to capture every
transitive host header, and hashes the canonical ordinary dependency files.
Compiler/link arguments, undefined imports, ELF headers/dynamic dependencies,
source copies, adapter/projection hashes and case logs remain in the evidence
artifact. A final hash/identity check runs on captured inputs even after an
audit failure. C++ standard/runtime DSOs are identified separately from source
headers; no Android provider or binary equivalence claim follows.

Outputs belong to an exclusive run/attempt directory under `$RUNNER_TEMP`.
The bounded JSON report, summary and completion hashes must pass readback before
the workflow uploads reports or evidence. A failed source control leaves the
job failed while retaining a verified report marked incomplete. Small review
reports are separate from full evidence. This prepared candidate has not been
published, dispatched, natively compiled or natively executed.
