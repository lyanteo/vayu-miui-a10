# Android Q `system_ext` SELinux source backport

Status as of December 8, 2026: **isolated source controls passed in run
48061377975; full Android source builds and ROM integration remain unproved**.

This task adapts the pinned Android Q init and libselinux source paths that do
not discover `system_ext` policy and context files. The patch follows the
corresponding Android R source selectors and preserves the Q fallback branches.
It does not synthesize policy, alter a ROM image, run Android init, load policy
into a kernel, or change the phone.

The source basis is the completed hosted static audit **48029499436**. Its JSON
report is 706,404 bytes with SHA-256
`6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938`. That
report matched the actual vayu `system_ext` policy inputs:

| Input | SHA-256 |
| --- | --- |
| `vayu/system_ext/system_ext_sepolicy.cil` | `90e0f49c9ac3075889be5c178c05a717dbea9c680383f3f014027137cd9e4f4b` |
| `vayu/system_ext/mapping/30.0.cil` | `4da6c1e3cdfae502600c03ecf7b4cb72a05268cf5460265a64315da5d8f7e312` |

The same audit found five Android Q context readers that ignore the actual
stock `system_ext` context files: file, property, service, hardware-service,
and seapp contexts. It also recorded 5,350 stock neverallow statements, 16
historical candidate conflict checks, and eight conflicting candidate allows.
The stock policy compiled with strict checks; the unchanged candidate did not.
Those historical failures remain visible and are not bypassed by this source
task. The runtime Q `secilc` invocation still contains its historical `-N`
flag, which is recorded as unvalidated and is not a strict policy gate.

The reviewed source pins are:

| Patched source | Upstream pin | Original SHA-256 | Reviewed patched SHA-256 |
| --- | --- | --- | --- |
| `q-init` | system/core `1dea9a052b7f214c10a77d5ed6ffd3602722a817` | `d43ef97f27a60d3249da52d302163f069a4c6d09b24ecbaba4e4689ce48d15f0` | `41f1e65e53618296b0c3a2b731d2e671cc82a31d5f225b27a2f70d7bcea93743` |
| `q-property-service` | system/core `1dea9a052b7f214c10a77d5ed6ffd3602722a817` | `76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d` | `ce4624b70cb8a6670772735dbfbb0e73002c96b2c5349fb475caf0d41d114e04` |
| `q-platform` | external/selinux `c4d3d93c335fbcd34b589b008ee27e5a2a590a43` | `bda1186c9ae85c00b062ac995eeda5c9addbe11d04d6f4a099da43d6eee6288f` | `cfc967171209ef3519f2ed006a17b3b26aa7e6e1a0983fd9531c87c34db45308` |
| `q-services` | external/selinux `c4d3d93c335fbcd34b589b008ee27e5a2a590a43` | `223e4d4f5b0b485f349451d8a9f7230fced3ee7550dc60716e4b00e7617b4943` | `f3f3cab2edb6a8dc9811737a0695d9f7d4df37580b08293072186d9243b5fe4c` |

The four edits are intentionally narrow:

- `q-init` adds the `system_ext` policy and mapping CIL inputs before product
  inputs, and makes the three-way precompiled hash match require the actual
  and companion `system_ext` hash files. Missing or mismatched required hashes
  reject the precompiled policy path. The existing ODM-first selection and Q
  vendor fallback remain in place.
- `q-platform` and `q-services` raise the selector capacity to five and add
  `system_ext` before product for file, property, seapp, service, and
  hardware-service readers. Each partition still chooses its first readable
  canonical or legacy path.
- `q-property-service` reads the mounted and rootfs `system_ext` serialized
  property-context paths before the existing vendor/nonplat fallback. The
  optional read behavior follows R; a failed optional read does not invent a
  new failure policy.

The host control unit is rendered from complete functions and selector slices
from the pinned files. Its boundary doubles only file access, first-line
reading, label-handle opening, property-info loading, trie construction, file
writing, and restorecon. It does not open host paths, invoke `secilc`, load a
policy, execute Android init, or present a fake ROM service as integration.
The controls separately exercise required precompiled hash pairs, ODM
precedence, independent optional CIL files, old vendor/nonplat branches, all
five context readers, open errors, property path order, and property error
handling. The generated output must contain the exact case list in
`CONTROL_CASES`.

`scripts/selinux-system-ext-backport.mjs` verifies every pinned input and every
patched checksum before writing source text. Compiler execution is guarded to
Linux GitHub-hosted runners in `lyanteo/vayu-miui-a10`; local `--prepare-only`
is limited to bounded source/report text under the approved temporary root.
The hosted workflow uses Android NDK `27.2.12479018`, downloads only the small
completed audit report, runs the focused and full Node suites, compiles the
isolated host controls, and runs syntax-only probes against the actual patched
files with real NDK headers. Missing Q platform/provider headers are retained
as precise blockers; generated platform-header stubs are not used.

The following gates remain false even when the source controls pass:

- full Q init and libselinux builds;
- relinking every static and dynamic libselinux consumer;
- ABI compatibility and exact MIUI source equivalence;
- actual `system_ext` policy/context loading, labels, service registration, or
  framework behavior;
- strict policy compilation and resolution of the historical 5,350/16/8
  neverallow record;
- ROM image integration, namespace/VINTF/Binder/AVB checks, boot, packaging,
  flashing, and device testing.

The source patch is therefore a reproducible reviewed input for the next
runner phase, not evidence that the Android 10 vayu ROM boots or that its
SELinux policy is accepted by the kernel.

The first actual workflow run
[48061377975](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48061377975)
on `d5c602e630efff63b2f266ca232fb6f64e4d8115` verified the pinned audit and all
four patched checksums/five exact function comparisons. Both original and
patched host controls compiled and passed all 12 cases with address and
undefined-behavior sanitizers. The run report SHA-256 is
`5922c66f7411133c110e3b9315aa6b444fee3cce4c86420264368a5d86552df8`.

All eight Android source syntax probes stopped on real missing headers:
`android-base/chrono_utils.h` for init, `property_service.h` for the property
unit and `openssl/sha.h` for both libselinux units. The workflow's success
records the isolated controls and those precise build blockers. It does not
establish a whole-library build, consumer relinks or policy loading. Historical
5,350/16/8 neverallow results are unchanged.
