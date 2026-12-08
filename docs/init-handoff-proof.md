# Bounded static init handoff proof

Status: **conditional machine relations verified from the pinned small report;
first-stage handoff, actual donor entry, complete cmdline dataflow and
kernel/policy acceptance remain blocked**. This work owns only the new
`init-handoff-proof` prefix. The historical init analyzer/report and the separate
DT audit remain unchanged. Integration/publication/dispatch belongs to
`ses_da9579c27ffehqT4cmpy7k7WJH`.

The earlier seven-file freeze `JGoG4i`, manifest SHA-256
`2918b52d7ae6c1c187c22dd05002d93df98b2be7cbdbcfc14aa9c40c594fb76a`,
was rejected by independent review and remains historical and excluded from
publication. Its files, review and reproductions are preserved. The corrections
below require a fresh independent review of the new frozen bytes before inclusion.

The later freeze `AIzAMb`, manifest SHA-256
`27a41f542c749886c587e64289e1928ad607daf47114572a87cb359d4698a8f5`,
also remains rejected and preserved. Independent review record SHA-256
`1e5fe0363ae8f6f636dd19a13559c8ecb7d7147f5f44b0871666070b3714e38a`
identified INIT-R4 (a failed diagnostic artifact skipped the main output retries)
and INIT-R5 (an owned temporary unlink failure was discarded). The current
revision changes only output recovery, its regression controls and this document;
accepted raw-word, guard, cap, AL/NV and complete-pair checks retain their scope.

The input is the actual 473,509-byte `init-permissive.json` from run
[48082060990](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48082060990),
SHA-256 `734221083c27de7263ce13dd8efb3e78cbce259f268b64106be80697326e8d9e`.
Its local bytes were rehashed before review. Both recorded init identities
remain fixed: vayu first-stage 1,778,624 bytes,
`8d1953f2c6c1d7b8c671dff8472395f40d0b054673003a39abbd9c58da53ee6f`;
raphael donor 771,760 bytes,
`9b3598d47639fdbb37277036450a0be9f715ae0071863c1a32714adc6751a069`.
The original ELF bytes were not downloaded or independently rechecked locally.

`compat/init-handoff-proof/report-projection.json` contains 237 selected raw
instruction words plus the reported string addresses/import bindings, not a
full disassembly or ELF. `projectReport()` first checks the exact original
report hash/size, then reproduces this projection. Each selected window retains
its reported accepted FDE bounds; windows themselves are narrower than functions
where possible. Local proof means replay of these raw words and stated symbolic
inputs, with historical report metadata for strings/PLT. It does not mean a new
ELF extraction or proof that Xiaomi built the pinned AOSP source.

## Results and their exact scope

| Relation | Bounded result | Dependency still blocked |
| --- | --- | --- |
| First-stage array initialization | Entering `0x2658e8`, raw ADRP/ADD/STP/STUR establish `{ELF+0x20d744, ELF+0x20454c, integer NULL}` at `fp-0x30`, `fp-0x28`, `fp-0x20` before `0x265910`. The report identifies the first two addresses as `/system/bin/init` and `selinux_setup`. | Array contents at the later handoff call are unknown after intervening calls. String bytes are report metadata until the runner rechecks them. |
| First-stage arguments | Before `BL 0x3387c8` at `0x26593c`, `x0=ELF+0x20d744`, `x1=fp-0x30`, under returning-call AAPCS64 preservation of `x19`, `x29` and SP. | The calls at `0x265910`, `0x26591c`, `0x265928`, `0x265930` each invalidate mutable memory. Their no-clobber behavior is not established. |
| Wrapper and syscall boundary | `0x3387c8..0x3387d4` preserves `x0/x1`, computes `x2=load64(load64(ELF+0x3a39f0))`, then tail-branches to `0x350fe0`. | The environment slot/relocation and raw syscall stub are missing locally. The old report has only textual MOV/SVC context at `0x350fe0/0x350fe4`. Actual entry/mount/switch-root reachability is unproved. |
| Donor conditional dispatch | Entering FDE `0x2405c`, preserving the observed earlier compare outcomes, signed `argc>=2`, and setup `strcmp` returning zero: `x0` is the value loaded from `[entry_argv+8]`, `x1=ELF+0xd2c3` at `0x240cc`; `CBZ W0` targets `0x24174`, which passes the original argv pointer to `BL 0x72690`. | Actual ELF entry is `0x24000`; no proof connects that entry to this FDE. Imported `strcmp` semantics and string bytes remain separate from the register/branch relation. |
| Closure construction | Starting at getenforce call `0x726f0`, its symbolic return reaches `w20`. Before reader call `0x72724`, `[sp+0x20]=1`, `[sp+0x40]=ELF+0xb5220`, `[sp+0x48]=sp+0x20`, `[sp+0x60]=sp+0x40`, `x1=sp+0x40`, `w0=0`. | This proves the values at that boundary, not preservation or lifetime across reader/parser/destructor calls. |
| Callback compare arguments | Entering `0x752c4` with symbolic closure/key/value pointers, raw definitions reach both compare calls. Key compare: `x0=key`, `x1=0`, `x2=UINT64_MAX`, `x3=ELF+0x13be1`, `x4=19`. Value compare: `x0=value`, `x1=0`, `x2=UINT64_MAX`, `x3=ELF+0xfb8a`, `x4=10`. | The C++ object/tag layout, imported compare implementation and strings' actual bytes are not proved by these arguments. |
| Callback branches and store | All four mismatch branches (`0x752e8`, `0x75310`, `0x7532c`, `0x7534c`) reach the RET instruction via `0x75358` without executing `0x75354`. With all four checks falling through, `0x75350/54` load `[closure+8]` and store a 32-bit zero through that pointer. | RET target validity, actual callback invocation, and identity of this pointer with the caller's captured status at invocation are not established. A branch target numerically above a store is insufficient; the epilogue path is replayed. |
| Reader indirect arguments | Supplying the setup memory snapshot as an explicit hypothetical input to `0x9bb54`, the conditional dispatch passes `x0=setup_sp+0x40`, `x1=pair`, `x2=pair+0x18`, and loads its target from `ELF+0xb5250` before `BLR X8`. | The small report contains no raw relocation for slot `0xb5250`. Snapshot preservation through the actual reader is an assumption, not a proved edge. |
| ReadFileToString boundary | `0x9ba5c..0x9ba98` establishes `x0=reader_sp+0x38`, `x1=reader_sp+0x50`, `w2=0`; source bytes are copied through raw loads from reported `/proc/cmdline` address `0xe717`. | No C++ string-object interpretation, read success, split/tokenization, iteration semantics or callback reachability is proved. |
| Enforcement suffix | Exact load/CMP/CSET/branch words at `0x72750..0x72774` give `w0=(uint32(load32(sp+0x20))==1)`. `B.EQ 0x72788` skips the call when `(w20==1)==(w23==1)`. An independently supplied status zero and kernel state one reach argument zero. | The status loaded after reader `0x72724` and indirect destructor `0x7274c` is unknown. Supplying zero as an input is not deriving zero from cmdline. |

The original analyzer's `Reader or key/value callback region missing` outcome is
preserved as historical evidence. The raw reader, callback and setup regions
exist in that report, enabling these additional local relations. The projection
does not repair or reinterpret the old report's false proof flags.

## Proof engine and conservative barriers

`scripts/init-handoff-proof.mjs` decodes supported AArch64 words independently;
mnemonics, nearest labels, candidate matches and source-function names never
define instruction behavior. The supported subset covers the actual selected
register/stack/address, branch and compare paths. Unsupported instructions,
missing words, ambiguous/overlapping bounds, an edge outside the complete window,
or a repeated instruction stop the trace. Repeated instructions need a loop
invariant; the engine does not infer parser iteration semantics.

Every conditional edge requires an explicit outcome and records its predicate.
When operands are concrete, contradictory outcomes are rejected. Architectural
AL/NV conditions are always true regardless of NZCV, including when no flags are
defined; a false AL/NV outcome is rejected. Both branch
and fallthrough must remain inside the selected code window. Every instruction
in a successful trace retains its address and raw word. Each trace starts with
explicit symbolic inputs and keeps `actualElfEntryReachabilityProven=false`
and `unknownIndirectEntriesExcluded=false`. Reaching a RET instruction does
not prove its target or an actual return.

Calls erase `x0..x18`, `x30`, flags and all mutable-memory facts. Preservation of
`x19..x29` and SP is an explicit AAPCS64 assumption when a call returns. No source
function name gives a callee a no-clobber summary. Stores invalidate all possibly
aliased cells, including partial overlap through byte/halfword/word stores.
Different pointer-space labels do not by themselves prove non-aliasing. A memory
epoch prevents unknown loads before/after a store or call being equated. SP and
XZR/WZR, 32/64-bit values, integer zero and load-biased ELF address zero remain
distinct. A nearby MOV is never used without replaying intervening definitions.

This is a finite static relation analyzer, not target instruction execution,
an emulator, a solver for arbitrary C++ semantics, or a whole-program proof.
The AOSP sequence documented in [first-stage-source-path.md](first-stage-source-path.md)
supplies proof obligations only. It cannot identify the source of a Xiaomi ELF.

## Prepared hosted supplement, not dispatched

`.github/workflows/init-handoff-proof.yml` prepares one manual, repository-bound,
GitHub-hosted Ubuntu diagnostic. It reads the exact historical report before
restoring the two existing fixed ROM caches. Cache miss, report drift, MD5 or
SHA-256 mismatch fails; there is no alternative ROM/download fallback. The
historical read-only ELF helper must still hash to
`5a2ce00064858d9a9cb0ccf5b64210f6f48921a85ab6865e850a3c2bd66f5f3d`.
That helper is imported for byte/relocation/FDE parsing; its CLI is not invoked.

The collector binds its module project, `GITHUB_WORKSPACE` and CWD to exactly
`/home/runner/work/vayu-miui-a10/vayu-miui-a10`, and `RUNNER_TEMP` to exactly
`/home/runner/work/_temp`. Missing, relative, nonnormalized and different strings
are refused before filesystem access. Both fixed directories must also be real
directories with identical canonical real paths and no symlink. These fixed-root
metadata checks precede all report/cache/helper/child/output access. The exported
authentication and collection entry points enforce the same checks. Workflow
authentication uses the guarded `authenticate` command, without a redirected
temporary output, before either cache restore. Collection authenticates the
report before creating its output directory.

Every production output attempt, including blocked fallbacks and retries,
rechecks that binding and the exact canonical report directory. A programmatic
writer call cannot select another destination or bypass the guard through its
fallback. Normal and fallback opens also use `O_NOFOLLOW` for the final file.
Tests evaluate the actual ESM source using a synthetic filesystem,
process and child boundaries; no real collector is invoked locally.

Output finalization also captures the canonical report directory's device/inode
identity. Each commit writes an exclusive `0600` ordinary single-link temporary
file, verifies its exact bytes/digest and no-follow identity, and renames it only
over an absent destination or an ordinary single-link file created by this
transaction. It never truncates an existing destination or writes through a
substituted symlink/hardlink. Cleanup only removes this transaction's remaining
ordinary temporary identities under the captured directory.
An actual unlink failure after a temporary identity is positively proved ordinary,
single-link and transaction-owned is retained with its bounded basename and cause.
Descriptor close failures are also retained. Refusal to delete a substituted or
unowned alias remains separate and does not authorize deletion. Cleanup causes
have priority within the existing diagnostic limits and keep the result blocked.

After the later commit, the complete JSON/summary pair is read back again using
`O_NOFOLLOW`, with expected identity, ordinary/nlink=1 status, length, exact bytes
and digest checks. Cached per-writer success does not certify the pair. Any
failure remains sticky while bounded blocked retries exercise both writer
orders. Each retry validates the whole pair again after the later commit. If
recovery is exhausted, bounded artifact/return diagnostics name the unconfirmed
pair; substituted external alias bytes are left untouched. Tests silently remove,
corrupt or substitute the earlier output during the later commit with no injected
exception, including both retry orders and replacement of the directory identity.

Recovery attempts the optional `error.txt`, each main output, and final pair
readback independently. A denied or foreign diagnostic artifact cannot skip
either main output. Likewise, failure of the first main output in a retry order
does not skip its second output. Blocked payloads retain the diagnostic refusal
and owned cleanup failures where writable; successful recovery still returns a
failure. The foreign diagnostic file is never replaced or removed. After the
last diagnostic attempt, pair readback is attempted even if that diagnostic write
failed. Exhaustion remains explicit and bounded.

`scripts/init-handoff-proof-hosted.mjs` extracts stock init as data using host
`unzip` and read-only `debugfs -R`, with temporary files mode `0600`. It runs no
ROM init, library, kernel, service, mount, chroot, proot, QEMU or driver. It
rechecks all 237 projected words, marker bytes and all six selected raw PLT/GOT
relocation bindings. Additional bounded observations are:

| Input | Requested observations | Expected report distinction |
| --- | --- | --- |
| Vayu | Actual entry `0x25d000`; wrapper `0x3387c8`; syscall stub `0x350fe0`; post-array callees `0x33ba34`, `0x3386c4`, `0x339c54`; pointer slot `0x3a39f0` | Raw words, VA/file offsets, accepted FDE bounds or explicit absence, coverage truncation, raw pointer/relocation. Only exact `MOV X8,#221; SVC #0` can set `rawExecveNumberAndTrapProven`; path/argv/environment/reachability remains false. |
| Raphael | Actual entry `0x24000`; pre-enforcement helper `0x7358c`; 10 pointer slots `0xb5210..0xb5258`; code at relative relocation targets of slots `0xb5240`, `0xb5248`, `0xb5250` when executable | Raw pointer values remain distinct from relative relocation targets, load-time writability and GNU RELRO. Missing/different slots are observations, not fabricated callback or destructor targets. No function name is inferred. |

Each code window retains at most 256 instructions (64 for actual entry windows,
128 for vtable targets), at most 2,048 additional instructions per init. A cut
window reports `completeRequestedWindow=false` and
`completeAcceptedFunction=false`. No accepted FDE means the latter remains false.
Every JSON, summary and error artifact is capped independently at 1 MiB at the
actual write boundary, including all fallbacks/retries. At most eight diagnostic
messages are retained, at most 1,024 UTF-8 bytes each; longer lists record omitted
messages. Version/status previews retain at most 4,096 UTF-8 bytes. Oversized
non-diagnostic report data produces a small blocked fallback. Large error text
and write failures cannot increase any output cap. Errors force blocked status,
and all overall proof/readiness/phone-operation flags are overwritten with false
before any normal or fallback JSON write. A failed output attempt remains a
failure even when its bounded fallback can be written.

ROM images, reconstructed system and temporary init
files are removed on the runner. Original archive hashes are rechecked in final
cleanup. Collection, cleanup or output failure yields exit failure and a blocked
report where writable; a failed summary cannot leave a successful JSON status.

Successful collection has status
`static-evidence-collected-proof-obligations-still-blocked`,
`projectedWordsChecked=26` for first-stage and `211` for donor, plus six donor
`boundByRawPltAndRelocation=true` assertions. The collector never promotes the
four overall proof obligations. A different slot, truncated code or unknown entry
edge remains unresolved even if the job succeeds. No hosted results or run ID
exist for this supplement yet.

## Validation and retained gates

Focused tests cover exact report authentication/projection, decoder widths and
reserved encodings, signed branches, missing windows, impossible predicates,
no assumed fallthrough, call clobbers, memory aliases/overlap/epochs, nearby-MOV
counterexamples, changed argv, key/value arguments, callback mismatch targets,
vtable offsets, enforcement guard changes and local/unsafe hosted preflight.
Regression controls also exercise missing/wrong/relative/nonnormalized/symlinked
workspace/temp/CWD/module paths at the production boundary, programmatic and CLI
refusals, oversized ASCII/escaped/Unicode errors, excess error count, huge
previews, normal/fallback write failures, and binding loss between output
attempts. Twenty-one final-pair controls cover initial/each retry ordering with
missing, same-inode corrupt, foreign ordinary (including identical bytes), symlink, hardlink or changed-directory
identities; every control starts with otherwise clean passing report inputs.
Additional retained-byte controls combine transient JSON or summary failure with
persistently denied or foreign `error.txt`, require a consistent blocked pair,
and verify the foreign bytes remain unchanged. Persistent single-main-output
denials check that the other main output is still attempted in both retry orders.
Owned unlink-failure controls inspect the remaining temporary entries and require
their basename and cleanup cause in retained JSON, summary and returned error,
including when the diagnostic artifact is also denied. Separate temporary
symlink/hardlink controls require the substituted aliases to remain untouched.
AL/NV controls test both outcomes with concrete, symbolic and absent
flags. Neither AL nor NV occurs in the fixed 237-word projection; its complete
replay retains result SHA-256
`9b922be8c99b440006e6127f9ce6da2e0233ddfd06a358ac954fccc7e8d18595`
(the pretty-printed JSON plus final LF). The projection itself is unchanged.
The checked-in projection keeps these regressions independent of fixture paths;
`INIT_HANDOFF_PROOF_REPORT` additionally tests the real authenticated report.

```sh
INIT_HANDOFF_PROOF_REPORT=/path/to/init-permissive.json node --test tests/init-handoff-proof*.test.mjs
node scripts/init-handoff-proof.mjs review /path/to/init-permissive.json
node --test tests/*.test.mjs
```

The final frozen manifest includes lengths, SHA-256, Git blob identities, complete
and incremental patches, production-boundary reproduction output and test logs.
Intermediate `R6J8g3` retains its historical 702/668/two-fail/32-skip workspace
result; it does not validate later bytes. For INIT-R4/R5 the current parent
requests focused controls and one final workspace suite after source bytes
stabilize. The fresh manifest records that run, including any unrelated failures;
other owners' files are not changed to make the suite pass. Fresh independent
review, parent selected-snapshot testing and hosted byte checks remain outstanding.

Kernel `DEVELOP=y` is configuration evidence only. Actual kernel implementation,
policy load, permission to change enforcement and return success remain separate
false obligations. Historical **5,350 neverallow statements, 16 failed checks and
eight conflicting allows** remain visible. All ROM, package, install, flash,
boot, phone-partition and active-SELinux gates remain false in this work. No phone
operations or publication/dispatch/watchers are part of this assignment.
