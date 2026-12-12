# Init handoff proof follow-up

Status: **last hosted static collection complete; next owner/string collection not run; global proof obligations blocked**.
Run `48946615386` completed on commit `a4c8e7c7763ed9508f9107e3483acb078bb44644`.
That report includes the callback, cleanup word, APEX references and mount-call
candidates. The prepared source adds two fixed owner windows and pointed/dispatch
string observations. These new additions have not been collected on a runner yet.
This separate follow-up owns only the four paths with the
`init-handoff-proof-followup` prefix. The previous analyzer and report remain
historical evidence; readiness flags remain false.

## Bounded target

The runner rechecks the exact pinned ROM and ELF identities and retains raw
bounded observations for the unresolved relations recorded after run
`48127701380`:

| Evidence | Requested bound | Interpretation kept separate |
| --- | --- | --- |
| First-stage reader | donor `0x9ba24..0x9bc5c` (142 words) | Complete bytes/FDE overlap only; ReadFileToString, parser, callback, and memory-lifetime behavior remain unknown. |
| Setup | donor `0x72690..0x72bd0` (336 words) | Complete bytes/FDE overlap only; status preservation across reader/destructor calls remains unknown. |
| Alternate destructor slot | donor `0xb5248` relocation target `0x24214`, one-word thunk `0x24214..0x24218`, direct PLT target `0xb10d0` | Raw slot, relocation, thunk/PLT bytes and load/RELRO metadata are retained; destructor identity/effects are not inferred. |
| Donor startup/dispatch | `0x24000..0x2405c`, `0x2405c..0x24210` | Entry and dispatch bytes/FDE observations are adjacent evidence, not entry reachability or dispatch proof. |
| Helper tail | donor accepted helper `0x7358c..0x75178` (1,787 words) | Full accepted bound is collected; unsupported instructions, calls and imported semantics remain barriers. |
| Cleanup word | donor `0x24210..0x24214` (one word) | The old dispatch window ended just before this address. Raw bytes do not prove cleanup or preservation effects. |
| Cmdline callback | donor `0x752c4..0x75364` (40 words) | Bound comes from the historical accepted callback FDE. Bytes, FDE overlap and slot `0xb5250` are recorded separately from capture aliasing, compare semantics and invocation. |
| Mount owner (pending collection) | donor `0x3ffa4..0x415b0` (1,411 words) | Fixed accepted owner bound from run `48946615386`, including `0x40b48`; complete requested bytes do not prove CFG, argument flow, reachability or function identity. |
| Mount caller owner (pending collection) | first-stage `0x2644dc..0x265c2c` (1,492 words) | Fixed accepted owner bound from run `48946615386`; imported semantics, actual first-stage handoff and pre-RC ordering remain unresolved. |
| Referenced PLT/GOT | direct call/branch targets in those windows | Only raw PLT instructions, GOT slot bytes and relocation identity are recorded. Dynamic implementation semantics remain unknown. |

The report also keeps all ten donor slots `0xb5210..0xb5258`, marker-byte
occurrences, ELF file offsets, accepted/rejected FDE records, source and ROM
hashes, and raw words. The reader is the donor first-stage handoff path in the
existing report terminology; no new first-stage ELF identity is substituted.

## Pinned inputs and runner boundary

The workflow downloads only the previous small report from Actions run
`48127701380`, requiring 330,820 bytes and SHA-256
`1cf00f49c654593dbc36d2c62990b5684da0691070e46f86210b9870e38c5f81` before
restoring either ROM cache. It restores the existing cache entries without a
download fallback:

- vayu `V12.0.6.0.RJUMIXM`, MD5 `eccd7da42b35f027c314b508d4675e31`, SHA-256
  `f719ac40851716032ed5ae85a073537511839603ddb8b926ba854ce772439339`;
- raphael `V12.0.6.0.QFKMIXM`, MD5 `07255317488e52a0962470a8e2622475`,
  SHA-256 `a62da1906f49eff0bbea7c992a75742577e7681f2b2d497fba44ca8ee549dd56`.

Extracted bytes must remain vayu first-stage init 1,778,624 bytes with SHA-256
`8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f` and
raphael donor init 771,760 bytes with SHA-256
`9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069`.
The read-only ELF parser source remains pinned to
`5a2ce00064858d9a9cb0ccf5b64210f6f48921a85ab6865e850a3c2bd66f5f3d`.

Before the first helper import, the runner authenticates a complete seven-file
static import closure by exact length and SHA-256: `init-permissive-audit`,
`cache`, `layout-audit`, `native-audit`, `stream-ota`,
`build-boot-candidate` (`a699fe6598dc6b0a563fe1ca633ab1c3b070e711f3598191668441b5149788ac`),
and `boot-path-audit` (`0c68f14941252e0dd0595b708f62660ab53b91a99597b88848fc44b09cd5250b`).
It also authenticates `roms.json` against its expected digest. `port-plan.json`
is bounded to 512 KiB and parsed before helper import. Only the three readiness
flags, requested permissive/unencrypted profile and historical `5350/16/8`
counts are validated. Unrelated integrator metadata may change between runs.
The plan's size and SHA-256 are recorded before helper import and again during
finalization; any change during collection blocks the report. These are field
validation and before/after byte observations, not authentication against an
independently expected plan digest. The whole plan is not externally
authenticated: only the selected fields are validated, with the plan's
before/after bytes and hashes recorded. No full-plan identity or validation of
its other fields is claimed.

The collector bytes are checked against the explicit workflow SHA-256
environment pin. All seven helper files are copied to a new mode-0700
runner-temp tree as mode-0400 files, verified again, and imported only from that
copy. The preflight record keeps `importedFromAuthenticatedCopy: false` until
those imports complete successfully, then records `true`; a failed import never
gets that claim. Source and ROM-selection identities are rehashed in finalization
on success or failure. The copied helper tree is itself rechecked and then removed.

The runner-local donor `system.new.dat.br` extractor has a 25-minute deadline,
12-GiB image/data-plan caps, a 16-MiB transfer-list cap, a compressed member
budget of planned data plus 512 MiB, and bounded SIGTERM/SIGKILL/close-reap
windows of 2/5 seconds. A transform/write/deadline error aborts the pipeline,
requests child termination, and waits only through those bounds while retaining
the first failure. If child close cannot be confirmed, that uncertainty remains
in the blocked report. This is a bounded handling mechanism; it is not a claim
that the pinned archive is malformed or that a previous real run hung.

Output is written under a newly created, exclusively owned report directory.
The summary is written and read back first; the JSON completion record is last
and is not attempted if summary creation/readback fails. Both are bounded,
exclusive/no-follow/single-link files with fsync and exact identity/byte/digest
readback. Any later transaction failure removes only this invocation's
positively identified files, then independently attempts a blocked pair with the
original failure retained. Foreign files/directories are never removed.
The workflow uploads only when collection exits successfully; a fallback blocked
report is retained locally on the runner but does not become an artifact from a
failed collection step. A failed fallback cannot leave an uploaded success JSON.

The script refuses local, self-hosted, non-Linux, non-manual, differently
canonicalized, or differently rooted execution before input/cache/helper/child
access. It uses `unzip`, `debugfs`, `readelf`, and Node parsing only for data
collection. It never runs init, a ROM, a syscall, an updater, a kernel, a
device operation, or a phone interaction. Temporary extracted images and ELF
files are removed and both original archive hashes are checked again.

## Explicit barriers

Complete raw windows do **not** prove:

- argv/envp no-clobber or first-stage handoff;
- actual donor entry reachability or conditional dispatch;
- parser/string-object semantics, destructor behavior, callback reachability,
  or status lifetime;
- cmdline-to-enforcement argument flow, kernel acceptance, policy loading,
  permissive control flow, boot, packaging, flashing, or device behavior.

All global proof, readiness, boot, execution, and phone-operation fields are
overwritten to `false` in the output, including on error. Historical
neverallow counts remain 5350 statements, 16 conflict checks, and 8 conflicting
candidate allows; they are not treated as passing policy evidence.

## Local validation

The owned focused suite is:

```sh
node --test tests/init-handoff-proof-followup.test.mjs
```

The focused regressions replay the rejected-review C07/C08 output failures and
C10 transform/deadline controls using Node, filesystem fixtures and inert child
process doubles only. They also import the authenticated copied closure in a
temporary test fixture. Plan regressions accept unrelated metadata/formatting,
reject altered or missing selected fields, and preserve before/after hashes
without claiming plan authentication. The exported source-check functions read
only small files for those fixtures; `collect` remains behind the exact hosted
runner guard. The Actions workflow runs that suite, then
`node --test tests/*.test.mjs`, before downloading the previous report or
restoring ROM caches.

The inert ELF fixtures preserve the eight previous donor requests (2,439 words)
and check the new donor owner (1,411 words) and first-stage owner (1,492 words).
They check final words, exact bounds, absent/overlapping FDE coverage, unmapped
code, NUL termination within 256 bytes and missing/discontinuous string mappings.
A small fixture uses the real pinned PLT mapper through mount-call collection
and independent raw PLT/GOT reread, including rejection of a mismatched ADD.
Output regressions force all 22 global proof/execution/readiness gates closed.
These are collector regressions, not execution or dataflow proofs. Local Bun
validation does not replace the workflow's Node 22 focused and full-suite gates.

## Hosted observations, 9 December 2026

The small report from [run 48338263677](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48338263677)
is 664,880 bytes, SHA-256
`49d3829b8ef871a11fb99e22a60676d470e278cb8df5db0e5fb736dd361ea344`.
Collection reported no errors. Seven helpers were authenticated before import,
the private copies and selected inputs remained unchanged, extraction finished
within its bounds, both original ZIP hashes matched, and cleanup passed. Plan
provenance remains selected-field validation and before/after hashes only.

All six requested donor windows were collected: 2,398 raw words, including 394
words unsupported by the decoder. Of 132 direct transfer targets, 60 matched
raw PLT/GOT/RELA records and 72 did not match a PLT entry. Those 72 targets do
not establish a missing provider. The alternate slot `0xb5248` relocates to
`0x24214`, whose one-word thunk branches to the `_ZdlPv` PLT at `0xb10d0`;
this observes bytes and relocation identity, without proving destructor effects.

The setup contains a local CMP/CSET/call candidate. Reachability, status lifetime
across earlier calls, argv/envp preservation, actual dispatch, cmdline provenance,
policy loading and kernel acceptance remain unresolved. No init, syscall, kernel,
device operation or boot was executed. Historical SELinux neverallow 5350/16/8
and every package/flash/boot gate remain unresolved or false.

An independent local check decoded ten raw words at `0x72750..0x72778` and the
branch target `0x72788`. With unconstrained block inputs `R=[sp+32]` and `S=W20`,
the branch bypasses the call when `(S==1)==(R==1)`. On local fallthrough, the
argument at BL `0x72774` is `W0=(R==1)`, targeting PLT `0xb2410`. Both zero and
one remain possible. The derivation reconstructs bytes from the pinned report,
without independently rereading ELF or executing its instructions. It assumes
normal execution of that local block only; earlier reader/destructor effects,
actual reachability and cmdline provenance remain unknown. The reproduction
record SHA-256 is
`24bf71f31420409957ac6b741aa166ffdfe35e874d8488eeda978382731f0272`.


The next read-only upstream derivation decoded 229 raw words from the same pinned
report. BL at `0x726f0` is relocation-bound through PLT/GOT to
`security_getenforce`; `0x72700` copies the arbitrary returned W0 into W20.
The caller writes 1 to `[SP+32]` before the reader, then passes a capture that
can reach that word. This establishes pre-reader definitions only. Reader calls,
saved slots, return paths and cleanup callees still require preservation proof.
The observed normal epilogue yields W20=G only under those explicit premises.
With subsequent preservation, the earlier predicate permits substituting S=G;
final R remains unconstrained. No zero argument, cmdline provenance or global
reachability is established. In that historical report, raw callback body
`0x752c4` and cleanup word `0x24210` were absent from every donor window. Result SHA-256:
`fa153633a151979ecd5f70218a3c7783093a1d2aaec72f5293c3a94644ffa6e8`. Init and kernel were not executed.

## Historical callback and cleanup extension

The source revision after run `48338263677` requested those 41 missing words in
addition to the six existing donor windows. It preserved the pinned ROM/ELF/helper identities,
the ten pointer slots and the existing report budget. Named window lookups keep
the helper-tail observation bound to `0x7358c..0x75178` after the new windows are
appended. New relation flags describe collection, callback-slot relocation and
accepted-FDE overlap only. Every no-clobber, handoff, enforcement, policy, boot
and readiness proof remains false.

Run `48946615386` includes these callback and cleanup bytes. Their separate
raw-word/dataflow interpretation remains necessary before any status-preservation
premise can be discharged. The owner/string additions below are the pending
revision, not a request to repeat that completed run.

## Bounded APEX address references

The collector now retains `/apex` and `tmpfs` string observations from both pinned
Xiaomi init ELFs. It scans existing executable sections for direct ADR and adjacent
64-bit ADRP+ADD address materialization, plus bounded non-adjacent ADRP+ADD syntax
candidates. The existing decoder and raw-window collector preserve evidence. It
allows at most 512K executable instruction slots per ELF, with separate 64-entry
budgets for retained direct/adjacent references and non-adjacent candidates.
Unmapped code or overflow fails collection rather than hiding omitted results.

Each match keeps raw instruction words, a bounded code window, available FDE
coverage, and any independently matched PLT/GOT binding in that window. These
limited patterns do not cover every reference or prove mount arguments, branch
conditions, pre-RC execution order, function identity, or a safe patch location.
Those fields remain false, as do the existing boot and readiness gates. Original
handoff/callback windows and all ROM/source/cache checks remain unchanged.

## Mount-call-site candidates

The collector also scans authenticated executable sections for direct PLT transfers.
Mount matching uses `/(?:^|_)mount(?:_|$)|umount/i`; namespace matching uses
`/setns|unshare/i`. It retains
each bounded call-site window, raw call word, PLT/GOT relocation evidence, and direct
transfers that target a uniquely covering accepted FDE start containing one of
those candidates. Absent or overlapping FDE coverage remains explicit and does not
create a function-entry target.

For static syscall stubs, it keeps only `svc #0` immediately preceded in the same
executable section by a non-address constant definition of X8/W8 whose value is
39 (`umount2`), 40 (`mount`), 41 (`pivot_root`), 97 (`unshare`), or 268 (`setns`).
These numbers follow Linux v4.14's
[`include/uapi/asm-generic/unistd.h`](https://github.com/torvalds/linux/blob/v4.14/include/uapi/asm-generic/unistd.h).
The pair's raw words, file offsets, local context, and FDE coverage are retained.
Counts of all scanned SVC sites and excluded sites make the filter explicit.
This is an adjacent syntax observation, not proof that the definition executes,
that no branch enters at the SVC, or that a kernel accepts that syscall. Non-adjacent,
dynamic-number, other-number, and nonzero-immediate SVC sites are not collected.

Non-adjacent ADRP+ADD candidates allow up to seven intervening instructions. Their
raw intervening words are retained, but register clobbers are not analyzed and
`defUseProven` stays false. A syntactic candidate is not a confirmed string use.
Direct transfers to FDE starts do not prove caller reachability or execution order.
Direct/adjacent references, non-adjacent candidates, mount/namespace PLT transfers,
retained relevant SVC candidates and direct FDE-entry transfers each have a separate
64-observation budget per ELF. Excluded SVC sites are counted but do not spend the
retained-candidate budget. Overflow or unmapped code blocks collection. The existing
2 MiB output bound remains active.

PLT/GOT evidence is also collected from the non-adjacent string candidate windows.
Inert tests cover the syscall filter, raw X8 pair, direct inbound transfer, ambiguous
or missing FDE coverage, and candidate overflow. No fixture executes a syscall.

These observations do not prove mount arguments, that `/apex` is created, pre-RC
ordering, kernel behavior, or a safe patch location. The `restorecon` binding stays
distinct from mount-related PLT calls. All such proof fields and every package,
flash, boot and device-readiness gate remain false.

## Pending exact owner and pointed-byte collection

The reviewed local copy of [run 48946615386](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48946615386)
is 1,129,945 bytes, SHA-256
`af63147b1480d80482603721242d6799fb6b373698427cf4e1ee00eb72d20e9a`.
It completed without collection errors. Its conditional local interpretation
reaches the `mount` binding at donor `0x40b48` only under a stated local-fallthrough
premise. X4 is then an ELF pointer to `0xb48b`; the report does not contain the
pointed bytes. The `selinux_setup` dispatch interpretation conditionally skips
the call to owner `0x3ffa4`; it does not prove actual entry or handoff.

The next source retains every existing window and adds exactly 2,903 words:
donor `0x3ffa4..0x415b0` and first-stage `0x2644dc..0x265c2c`. There are nine donor
windows (3,850 words) and one first-stage window (1,492 words). Each still uses
the existing 4,096-word per-window bound and records fresh accepted-FDE overlap
separately from complete requested bytes. Referenced bindings use the unchanged
512-entry PLT/GOT bound. The actual serialized report must fit the unchanged
2 MiB output limit; overflow blocks collection rather than truncating evidence.

Five fixed donor targets receive `pointedStrings` observations:

| Raw target | Reason for collecting bytes |
| --- | --- |
| `0xb48b` | Conditional mount-data pointer candidate at `0x40b48`. |
| `0xc2f2` | Raw ADRP/ADD target before dispatch comparison at `0x24098`. |
| `0xe1f4` | Raw ADRP/ADD target before dispatch comparison at `0x240b8`. |
| `0xd2c3` | Raw ADRP/ADD target before dispatch comparison at `0x240cc`. |
| `0xca12` | Raw ADRP/ADD target before dispatch comparison at `0x240e0`. |

Each request reads at most 256 bytes including the required NUL. Every prefix
must have one complete, contiguous file-backed ELF mapping. Missing or ambiguous
mapping, a segment boundary before NUL, or missing bounded NUL blocks collection.
The report retains the exact raw hex, address, file offset and byte count; no
literal content is assumed and `runtimeUseProven` remains false. These addresses
are pointed bytes, not aligned relocation slots. The ten existing slots remain
unchanged.

The donor retains its four original marker observations and adds `ueventd`,
`subcontext`, `second_stage` and `/system/bin/init`. First-stage marker observations
cover `selinux_setup`, `second_stage` and `/system/bin/init`. Marker-byte matches
retain loaded addresses and raw NUL bytes; absent markers remain explicit. A
marker match does not establish a compare argument or an executed dispatch.

All observations still come after authenticated ELF/ROM/helper checks on the
runner. No helper pin, cache behavior, extraction bound, readiness field or
historical policy count changes. Source review and the coordinator's integration
gate must precede one useful changed-source collection. Only that authentic new
report can establish the missing bytes and its actual size. Separate raw-word
analysis must then resolve branch premises, unsupported instructions, imported
semantics and argv/envp preservation before claiming mount argument flow or pre-RC
ordering. No safe patch location, package, flash, boot or device result is claimed.
