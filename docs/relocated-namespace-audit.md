# Bounded relocated linker namespace audit

The first run, [48071539941](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071539941)
at `9ced87705ea2a0d5c3d981b1f0ef6604cb9174f8`, failed while initializing its
report before host-tool inspection. A flat relocation commit pin was accessed
as a nested object, causing `Cannot read properties of undefined (reading
'commit')`. No input artifacts, images or linker probes were reached, and no
report artifact was produced. The corrected production report factory is now
tested before any host preflight; the failed run remains failed.

The corrected retry [48083691800](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48083691800)
at `71837f8e6b21f16e393125d86bf4df1337a94ed8` passed host prerequisites and
authenticated the twelve pinned inputs, then failed with `Unsafe confined input
path` before creating the audit work directory or running linker probes. All
twelve input hashes remained identical, all five read-only filesystem checks
passed and cleanup reported no retained image mounts. Its report SHA-256 is
`5ef827b43f07300ebd880c1276e56914e7bce9d739b451f8f5de7470b7561ca2`;
both final JSON and summary correctly report the blocked result.

The path validator rejected `@`, which is part of ordinary versioned HIDL
library names in runtime inputs. The report did not retain the rejected member,
so that particular runtime path remains unobserved. The revised validator
accepts this character while retaining the relative-segment, traversal, symlink,
ancestor and independent-file checks. Invalid path diagnostics now include a
bounded escaped member. A regression exercises the same stock-control manifest
validation used by production with HIDL names for both ABIs and unsafe/linked
inputs. This correction still requires a hosted retry.

This workflow checks the linker subset around the provisional five-image
layout. It uses the exact images from allocation run
[48045738217](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48045738217)
and treats them as read-only inputs. It checks the actual combined vendor image,
including its seven graphics, media and fstab overlays. No image is patched.

The source reports are pinned by SHA-256 and their Actions run, commit, workflow
path, conclusion and artifact names are checked before download. The allocation
contract and image manifest must be byte-identical. Its eleven upstream input
hashes are checked against the allocation integrity report. This audit checks
those inputs again after cleanup and read-only filesystem checks; its own input
set has twelve files, including the separate vendor overlay report. All five
images receive read-only `e2fsck` checks. Images, full provider lookups, closure
inventories and syscall traces remain in GitHub artifacts.

## Scenarios and probes

The audit replays Q property imports from the five supplied image projections.
The actual candidate SKU remains `unknown`, and actual init selection remains
false. It runs two conditional branches when their source files are available:

- **SKU absent:** assume the preexisting boot property is absent. Q logs the
  expansion error and skips the two SKU imports.
- **SKU `vayu`:** assume the preexisting boot property is `vayu`, then read
  `/vendor/build_vayu.prop` and `/odm/etc/build_vayu.prop` in Q import order.
  The value matches the read-only Android 16 observation
  (`ro.boot.product.hardware.sku=vayu`, SHA-256
  `a784e2571ae0161a298bb31337d233a4ce5c39a1414a2c988e1ac1e3c858ad52`).
  Carrying it into the Android 10 candidate is an assumption: the current phone
  observation does not prove candidate init receives or selects that property.

Each eligible branch runs framework and vendor probes for ARM32 and ARM64 with
the unchanged pinned `rom-namespace-probe.cpp` and the donor Android 10 linker.
The staged tests require the expected canonical `dladdr` paths for libc++ and
liblog, the transitive unwind bridge where expected, successful linker-config
selection, property echoes and namespace-denial controls. When a vendor branch
selects the VNDK 30 private bridge, it also uses five negative controls per ABI:
config path drift, section drift, VNDK 29, missing config and stock libc++. A
branch selecting another linker config runs a canary proving that config 30 was
not read. These run in private mount, network and PID namespaces with a private
proc mount and UID/GID 65534. No ROM executable, init, service, graphics driver
or Binder transport is started.

The 586 relocated providers are individually checked against their pinned
source identities and ELF ABI. Legacy `/system/lib*` runtime aliases must
resolve to canonical `/system_ext/lib*` paths without changing provider bytes.
The report keeps canonical search paths separate from literal permitted paths,
retains direct framework SP-HAL/VNDK closure gaps, and computes transitive
dependencies within each namespace and ABI. Providers are never combined into
a synthetic fallback pool.

The earlier original-system audit, run
[48046733908](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48046733908),
remains a failed actual replay with successful hypothetical fixtures. It is
used only for prior expectations and is not repeated here.

## Reading the result

Workflow success means the eligible conditional relocated subsets and their
controls completed. If an imported SKU file is missing or the replay is
incomplete, that branch is reported as blocked; no empty filename or guessed
property is used. The report always leaves relocation `optionSelected` false
and all ROM readiness gates false. A failure during final input/cache hashing,
read-only filesystem checks, mount cleanup or temporary-directory removal also
changes the final status to blocked, even when the earlier linker probes passed.
Finalization applies that blocked state before rendering the summary.

A final summary or JSON write error keeps the run failed even if a retry
succeeds. Both outputs receive one retry so a write that persisted success bytes
before throwing is replaced with blocked output. If either output still cannot
be confirmed, its partial or stale file is removed where possible and a bounded
diagnostic is written to stderr. A failed removal is explicitly reported as
possibly leaving stale contents. An unavailable JSON output is not claimed as a
produced report; the exit remains unsuccessful. A summary is confirmed blocked
only when its rewrite succeeds. Partial probe diagnostics are retained in JSON
when writing it succeeds.
These local reporting tests use temporary text files and injected failures; they
do not execute the ROM linker, inspect images or establish any native result.

Local regression verification passed 27/27 relocated-audit tests with the actual
pinned small-report fixture, including complete `validateSources()` execution.
The full suite completed with 450 tests: 443 passed, seven skipped and zero
failed. These results cover local script behavior; no new image or native audit
was run.

This is bounded linker execution evidence. It does not establish complete ROM
namespace compatibility, ART operation, VINTF, HAL or hardware behavior,
SELinux mappings, resolution of historical neverallow failures, Binder driver
IPC, Xiaomi first-stage mounts, native liblp geometry, AVB trust or boot. It
does not change the running phone or write any phone partition.
