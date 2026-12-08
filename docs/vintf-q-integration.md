# Q framework VINTF integration gate

Status: **actual donor-consumer gate failed at a required Q import** in run
[48050021883](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48050021883).
No Q ABI facade or isolated C implementation has been built.
The [new workflow](../.github/workflows/vintf-q-integration.yml) deliberately fails
while the integration obligations remain open and preserves its findings.
It does not repeat the successful parser fixture run.

Run [48041621348](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48041621348)
at `c0e74cb0019bc5a769514e787f1ba769be391eaa` established 71 parser fixtures and
five AIDL model controls per ABI, with donor runtime/helper controls. Its full R
ELFs still lack 57 ARM32 and 44 ARM64 donor export names. These export counts
include implementation/template symbols and do not tell us which symbols actual
Q consumers import. The new gate produces that concrete subset before a facade
is chosen.

## Pinned evidence and reproduction

[`vintf-q-integration.mjs`](../scripts/vintf-q-integration.mjs) uses fixed inputs;
there is no latest-run lookup or selectable replacement artifact. It verifies
repository/run/commit/workflow/conclusion, artifact identity, expiration, length,
and the entire downloaded ZIP SHA-256 before extracting named members.
Only the hosted runner downloads native inventories and ELF artifacts.

| Input | Run / artifact | Pinned SHA-256 |
| --- | --- | --- |
| Corrected native report ZIP | `47853570265` / `16073344807` | `5b597ad2e7fa96f3f5de3c90ec94d05bb751d40f47b659e33b9656a0aa1d09c0` |
| Backport report ZIP | `48041621348` / `16159506024` | `463e7a0d26609af3f9b579b530d3f0a284106af640496965d5c9d57268d8ceea` |
| Backport binary ZIP | `48041621348` / `16159257896` | `7a579e098955dbb1e14c3e4dba1fb9fc7f16355f29c7bc7f33c935a5989a6ab8` |
| Backport JSON member | same report artifact | `50ae29fc732506d008dbf2cbcc1a5cba083bf8f74e3a5c4394023fbdf05ec853` |
| Full R ARM32 ELF | same binary artifact | `df67e4e892d7e8bd225ea2a0d7e52666f256aa780799a51b2459f152b6114077` |
| Full R ARM64 ELF | same binary artifact | `4a7be420b1df2280c48237639490e4298bd0d572a9348b230676d34ea0016ed7` |

Artifact metadata was read on 2026-12-08. The native artifact currently expires
2026-12-14. Expiration or any different digest blocks the workflow; an expired
input requires an explicitly reviewed new pin, never an automatic substitution.
ZIP digests above come from GitHub metadata; the new workflow independently
verifies actual archive bytes before trusting their contents.

The script requires `symbolParser: 2` and both selected ROM versions. It compares
the exact `/system/lib/libvintf.so` and `/system/lib64/libvintf.so` donor inventory
entries with `readelf` output from the pinned full R ELFs. It also reproduces the
entire 57/44 missing-name sets from the pinned report. It does not restore,
modify or invalidate the existing ROM caches, download ROM ZIPs, or run ELF code.

The sole parent may publish and dispatch the workflow once. A red job with
`blocked-required-donor-imports` is a substantive result to read, not permission
to relax the gate. A green parser workflow is a separate, narrower result.

## What the consumer gate measures

For each ABI, the gate intersects each observed strong import with the exports
of that one original donor provider. A donor library with `DT_NEEDED libvintf.so`
is a direct consumer. The report lists its exact uncovered name/version requests
and paths, with readable demangled names. Consumers with no direct dependency
and stock vayu vendor consumers remain separately identified in detailed
evidence. Unused missing donor export names remain distinct from consumed ones.

Only the selected R candidate's own definitions can cover a request. Neither
another ABI, unrelated library exports nor a hypothetical union can fill it.
Named symbol versions must match exactly; unversioned fallback is explicitly
unproven until a real linker control establishes it. `DT_NEEDED` and symbol
intersection establish a conservative API-retention obligation, not proof of
the runtime binding to a particular provider or an actual device link failure.
The report never claims selected-provider binding or namespace validation.

The pinned audit's own source shows that donor system/product library trees were
scanned but system/product executable trees were omitted. Undefined weak symbols,
dynamic `dlsym` uses, symbol type/size, version-to-provider indices, inline object
access and layout were not recorded. Those are explicit coverage gaps even if
all observed strong imports become covered. The gate stays closed for them.
In particular, lack of a recorded `hwservicemanager` import is not evidence that
the executable has no VINTF dependency.

## Q/R source findings and implementation obligations

[`source-pins.json`](../compat/vintf-q-integration/source-pins.json) pins 21 small
files by SHA-256, plus Q/R commit/tree identities. Q is
`b97e5e203e886abdad78f6589943262a3a4aa94a` (`android-10.0.0_r1`); R is the builder's
existing `051c48ed6675fcc009bec5ae1d41108dbb4cf332`. The native audit source is
anchored to its actual run commit `2beabcf23392bce091f8ba493909865d0f47efd0`.
The report includes precise source excerpts and lines. No upstream source is
patched, and the snippets are not treated as actual layout tests.

| Actual source change | Required independent obligation |
| --- | --- |
| Q `VintfObject::CheckCompatibility(vector<string>, error, flags)` dispatches to a package-XML path that creates `VintfObjectAfterUpdate`. R removes the vector path and the static entry point. | Preserve replacement metadata, fallback to existing metadata, duplicate and malformed-XML rejection, incompatible results, error strings and runtime flags. Aliasing R's instance check cannot preserve these inputs. |
| R changes `HalGroup::forEachInstanceOfVersion` to take `HalFormat` and adds a new virtual HIDL method. | Preserve Q virtual call signatures and slot behavior with independently Q-compiled clients on ARM32 and ARM64. |
| R prepends `HalFormat mFormat` to `MatrixInstance`. | Preserve Q object construction/copy/destruction and callback ownership; raw Q/R object casts are unsupported. |
| R removes `HalManifest::mMetaVersion`, adds `KernelInfo::mLevel`, and embeds that extended object in `RuntimeInfo`. | Check actual offsets, allocation, nested object lifetime, inline access and returned ownership; equal `sizeof` or equal mangled names cannot prove these. |
| R implements AIDL identity/format conversion and kernel FCM behavior. | Preserve these real semantics through the eventual implementation; parser acceptance alone cannot establish FCM5 or full ROM compatibility. |

A direct substitution of the full R DSO is unsupported by these findings.
Backporting into Q would require preserving its public members and virtual
interfaces while extending AIDL representation and kernel behavior, with actual
donor callers as controls. That is a separate implementation task; changing XML
metadata versions cannot perform it.

An isolated R implementation would need private model ownership behind a proper
C boundary: explicit byte lengths, plain status values, opaque handles and
explicit release operations; no STL, `shared_ptr`, exceptions or Q/R model
objects may cross. The Q facade must implement the actual consumed Q signatures
and their contracts. R parsing plus a success stub or a case-changing symbol
alias is insufficient. Neither route has been selected before the hosted
consumer findings exist.

The minimal next implementation is to use the generated exact missing-import
list to bound that Q facade, retain the package-XML path where required, and
implement separate negative compatibility/duplicate/malformed controls with
real Q callers. Supplement the omitted executable/weak/data inventory first
where it affects that boundary. Both routes still need actual per-ABI ownership,
virtual-call and semantics controls before an integration gate can open.

## Artifacts and checks

`vayu-a10-vintf-q-integration-reports` contains only the small JSON and summary.
`vayu-a10-vintf-q-integration-evidence` keeps exact per-consumer imports and full
R `readelf` output on GitHub. Full native inventories and original ELFs remain
in their pinned upstream artifacts. Only small reports should be reviewed on
the phone.

Local verification is `node --test tests/*.test.mjs`; real inventory and ELF
checks require this repository on a GitHub-hosted Linux x64 runner. Every run of
the current implementation exits nonzero because there is no facade, object
layout proof, semantic integration or complete consumer inventory. Full VINTF,
FCM5, HAL, ROM namespace, package/flash and device-boot gates stay false. This
task does not modify shared plans, publish/dispatch, run ROM init, access phone
drivers/partitions, alter SELinux, or reboot.

Local checks on 2026-12-08 passed: 12/12 task tests; full workspace suite 329
tests, 325 pass, zero fail, four skips owned by other hosted integration tasks.
The actual pinned 21 source files and both commit/tree identities were verified,
and the historical report passed its pinned full-R identity assertions. The
Android CLI was rejected before runtime output creation. These local checks
preceded the hosted result below and did not themselves measure donor imports.

## Actual hosted consumer result

Run `48050021883`, commit `6061af40189d276ce26b181a248efb49257422c6`, verified
all three pinned artifact archives, their exact JSON/ELF members and all 21
source anchors. The result is a substantive failure
`blocked-required-donor-imports`; report SHA-256:
`4abbdc9d92cb2d77cb4be6e82e614a6fbf98ce1ec51a19401b6d6400debe2204`.

| ABI | Direct donor consumers | Observed strong requests | Required missing requests |
| --- | ---: | ---: | ---: |
| ARM32 | 1 | 25 | 1 |
| ARM64 | 2 | 45 | 1 |

Both missing requests are the original static
`VintfObject::CheckCompatibility(vector<string> const&, string*, CheckFlags::Type)`
from `/system/lib/libandroid_runtime.so` and
`/system/lib64/libandroid_runtime.so`. The full R provider has no matching
definition. Its total missing export sets reproduce the historical 57/44
counts. Those totals include symbols outside this observed direct-consumer
subset and do not represent measured boot failures.

Executable, weak, dynamic lookup, provider binding, object/vtable ownership and
package-XML semantics coverage remain incomplete. The next audit supplements
those actual consumer inputs before a safe implementation boundary is chosen.
There is no symbol alias, new wrapper, library replacement or device result.
