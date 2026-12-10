# Pinned Q init source and generation prerequisites

Observed run [48609271085](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48609271085)
completed four libselinux links but passed **0/8** original/patched init syntax
probes. Its 119,462-byte report has SHA-256
`a840c4bedec6dc62d3d80c6e9f1863b7f86076d42ad104dc442064c62d4a86df`.
The first missing headers were `fs_avb/fs_avb.h` and
`system/core/init/subcontext.pb.h`. This new lane is prepared source collection;
it has no new hosted result, generated header, compiler result or init build.

The separate `init-source-probe.yml` workflow collects bounded public AOSP source
on the selected GitHub-hosted Linux x64 workspace. It needs no ROM/cache input,
NDK installation or libselinux rebuild. It does not run compilers, generators,
restored scripts or Android executables. Source text is data. The existing
libselinux build, projector and their flags/providers remain untouched.

## Exact source and include trace

All revisions below belong to the Android `android-10.0.0_r1` source baseline.
The release manifest is pinned separately at
`151c2f06174ef1fc0cd05f4df6fa359c0138a63c`, root tree
`8fe6d51c750b3f3ad97668f31c18bcb4193528b3`.

| Provider | Exact revision | Evidence and use |
| --- | --- | --- |
| `platform/system/core` | `1dea9a052b7f214c10a77d5ed6ffd3602722a817` | `init/Android.bp`: `libinit` selects 37 complete C++ files and two proto inputs; `init_second_stage` adds `main.cpp`. `selinux.cpp:63` includes `fs_avb/fs_avb.h`; `subcontext.h:29` includes the canonical generated header. |
| `platform/external/avb` | `61b7929b46a59ed155512c960f94be014926fd3b` | Authentic `libavb` public headers required by `fs_avb/fs_avb.h:26`. |
| `platform/external/protobuf` | `72d4b92eaca9390c6f857103c6c8f7b2ee1b6e29` | `Android.bp:285` selects the complete 143-source host `aprotoc` target. `libprotobuf-cpp-lite` exports `src`; `stubs/common.h` identifies version and minimum compiler/library version as **3000000 (3.0.0)**. |
| `platform/build/soong` | `8fa121dc8905d109dc9461c7810c8d70449132f8` | `cc/proto.go:116-143` selects `--cpp_out=lite:` and `-DGOOGLE_PROTOBUF_NO_RTTI`. `android/proto.go:94` defaults canonical paths to true; `:138` selects the host **`aprotoc`** module. |

`init_defaults.shared_libs` contains `libfs_mgr`.
`fs_mgr/Android.bp:64-67` reexports `libfs_avb` and `libfstab` headers;
`fs_mgr/libfs_avb/Android.bp:22` exports its `include` directory and
`:36-38` reexports `libfstab`. Thus the actual source roots are
`system/core/fs_mgr/libfs_avb/include` and
`system/core/fs_mgr/include_fstab`. The external AVB root supplies
`libavb/libavb.h`. Their complete bounded header subtrees are collected with the
init headers and matching protobuf headers/configuration.

`init-source-pins.json` records root tree identities and reviewed SHA-256 anchors.
The source reader reconstructs every intervening Git tree and authenticates each
blob against that chain. Symbolic source aliases, if present, retain their link
blob and target evidence and become ordinary copied target bytes. Filesystem
aliases, corrupt cached data and replacement source providers are not accepted.
There is no source cache or override argument in this lane.

## Genuine generation remains required

The collector retains both original proto inputs and all 143 `aprotoc` source
files, including its upstream default/configuration declarations. It also writes
`init-source-generation-plan.json`, with the source identities, module/provider
requirements, canonical layout and **prepared-only** argument lists. The actual
required outputs are:

- `system/core/init/subcontext.pb.h` and `subcontext.pb.cc`;
- `system/core/init/persistent_properties.pb.h` and `persistent_properties.pb.cc`.

These paths are relative to the generated proto root. Both that root and its
`system/core/init` subdirectory are include roots in Q's Soong recipe. Generating
`subcontext.pb.h` at a flat root would fail the observed literal include.

There is no retained authenticated Q `aprotoc` executable or host provider
closure in the available small evidence. A future lane must build/authenticate
the pinned host target with its `libz`/static C++ runtime providers, then execute
the real generator and retain argv, dependency files and generated hashes. A
distribution or SDK `protoc`, an unverified prebuilt, handwritten `.pb.h`, or a
different protobuf version cannot stand in for that proof. No native generation
is attempted by this source-only collector, and it makes no MIUI toolchain claim.

The collected source does not establish every init header, generated sysprop,
static library or dynamic provider. For example, `libinit` also names
`com.android.sysprop.apex`, `bootimg_headers` and other platform dependencies. The
37 C++ files, generated C++ pairs and `main.cpp` still need real compilation and
link evidence, with the original/patched variants and appropriate Android ABIs.
The eight failed syntax probes remain the only measured init compiler result.

## Bounds and review

The workflow is manual and fixed to `lyanteo/vayu-miui-a10`, with read-only
repository permission. Its source reader retains the existing 4 MiB blob,
16 MiB aggregate decoded source and 256-tree ceilings. This collector adds a
1,200-request ceiling, 32 MiB successful response-body budget, 1,000-file and
192-tree limits, and a 20-minute source deadline. Temporary Gitiles availability
failures use the existing three-attempt retry handling. Header traversal excludes
test trees. Output uses an exclusive fresh directory inside `RUNNER_TEMP`, with
32 MiB/2,400-entry bounds, confined ordinary files and independent small failure
reports. Downloaded files are never evaluated. Source inputs receive final hash
checks; a failed collection cannot receive a completed-source status.

The reports artifact contains `init-source-probe.json`, input integrity, source
identities and the generation plan. Source/tree/alias contents remain in a
separate GitHub artifact; only necessary small reports should be downloaded.
Successful collection can report only source collection complete, with generated
source proof pending. It cannot set build, policy, package, flash or device gates.
Historical neverallow **5350/16/8** remains unresolved. No phone operation is part
of this lane.

Focused local validation uses `node --test tests/init-source-probe.test.mjs`.
An optional `INIT_SOURCE_PROBE_FIXTURE` points to the small authenticated
`work/sources` and `tree-evidence` layout for actual recipe/tree-chain controls;
the workflow runs that check after collection. The full integration suite,
publication and dispatch belong to the integrator after review.
