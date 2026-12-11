# Scoped service file evidence

Status: collector prepared; no new ROM/image result or policy compilation.
Historical **5,350 neverallows / 16 failing checks / eight conflicting allows**
remain unresolved. All policy, implementation, package, flash and boot gates stay
false. Only focused JavaScript tests and existing small reports were read locally.

The missing premise is specific: run 48029499436's
`binaryCandidatesNotInspected` says “not found as a regular file”. That does not
distinguish an absent directory entry from a symlink, an unavailable ancestor or
a failed `debugfs` request. Run 48071517506 repeats the regular-file check; its
successful 19 strict compiler controls do not answer this filesystem question.

[The collector](../scripts/policy-domain-file-evidence.mjs) is called by
`inspectFixedRomSources` in the existing
[policy-domain runner](../scripts/policy-domain-adaptation.mjs). It reuses the
already extracted images, verified ZIP/vendor caches and current workflow's
evidence artifact. No new workflow, source ROM, download, dispatch or policy rule
is introduced. There is no executable local CLI for image inspection.

The scope is exactly `bin/vpsservice`, `bin/perfservice` and
`bin/install-recovery.sh` on the partitions the existing domain runner inspects:
donor system/vendor, and stock system/system_ext/product/vendor. This is not the
service audit's wider donor product/stock ODM coverage, an import/startup audit,
or a complete executable inventory.

For each selected path it walks from the image root with read-only `ls -p`,
requiring complete dot entries and matching directory inodes. It records a missing
final component separately from a missing ancestor or symlink ancestor. It never
follows image symlinks or maps them to host files. A present final inode must agree
with the parent entry's inode/type/mode/UID/GID and available size. For regular
files, positively listed `security.selinux`/`security.capability` xattrs are read
and bound to their reported lengths. Unlisted xattrs are explicitly unqueried;
their absence and capability semantics are not claimed. Labels are persisted
image labels, not a native file-context lookup result.

The executable comparison consumes this classification before any later read.
Only a positively verified regular file with directory ancestors permits a byte
dump. It reuses the collected inode hash and positive xattrs, issuing no second
executable `stat` or `ea_get`. Blocked ancestors and final symlinks/special files
retain their distinct statuses and cannot become final-entry absence claims.
Only a complete parent listing that examines the missing final name can match
the prior missing-file observation.

An unlisted attribute is reported as `observation: "unlisted-unknown"` with
`absenceProven: false`, without empty bytes/hex. The pinned audit records both
perf capability attributes as `observed: false, bytes: 0, hex: ""`; that convention
does not establish absent metadata. A matching binary can therefore report
`pinnedBinaryMatched: true` while `metadataComparisonComplete` and
`pinnedBinaryAndMetadataMatched` stay false, with the unresolved names in
`securityAttributesUnknown`. Positive attributes still must match their pinned
bytes. An I/O diagnostic or missing xattr output remains a collection error.

Exit-zero reader diagnostics, failed processes, malformed/empty listings,
duplicate entries, inode disagreements and failed xattr reads stop the collector;
they never become an absence result. Unrelated basenames such as toybox's `[` are
retained as listing data and never placed in a request. Actual tool access is
guarded before any input/output operation to the selected repository's numeric
run on a GitHub-hosted Linux x64 runner. Only read-only `debugfs -R` operations
are used; neither images nor their labels are written.

Every partition produces `service-file-ROLE-PARTITION.json.gz` in
`policy-domain-adaptation-evidence/`, including raw request/stdout/stderr/status,
partial observations and the error on failure. It records the exact source-audit
report identity and the verified ROM ZIP/vendor identities supplied by the
existing runner. The bounded main report includes observations and the compressed
evidence hash under `romSourceComparison.fileEntryEvidence`; existing cache
rehashing still runs on success/failure. No executable payload or partition image
enters this evidence. The
current collector does not read final symlink xattrs or resolve even
a fast-link target; its raw `stat` text remains evidence.

## Exact implementation obligations still open

These observations come from the existing 706,404-byte service report
[48029499436](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48029499436),
SHA-256 `6d6788e37bf5165245ee6b707f96e8492b0cdae9054651b0fa888ca7a9c6a938`,
and the 261,858-byte domain report
[48071517506](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48071517506),
SHA-256 `25513386fe49ba342be9132b86bf4c4515725cf9998e8f57229a8f073e10473d`.

| Subject | Exact evidence and remaining obligation |
| --- | --- |
| VPS | `vendor.vpsservice` is the fixed service name; stock permits registration by `vendor_vpsservice`. No regular executable or init stanza was identified by the old audit. The new collector can classify selected path entries only. Registration entry point, UID/groups, clients, protocol and startup remain unidentified; absence cannot justify an alias or deletion. |
| Perf | Donor `/system/bin/perfservice` and stock `/system_ext/bin/perfservice` are different ELF64 AArch64 files. The two line-7 `vendor.perfservice` declarations both specify class `main`, user `system`, group `system readproc`, with no explicit seclabel. Stock adds `libavservices_minijail.so`. Persisted labels and existing stock transitions do not prove effective init order, context-reader selection, reached `addService`, Binder/Parcel compatibility, transitive bindings or ashmem use. |
| UCE | Donor `uceShimService.apk` has package `com.qualcomm.qti.uceShimService`, SHA-256 `1363de44d1b0f6811f4762ccf99f1919dc4e4e9ec1cbc004964e31d520dfddbb`, a manifest `android.uid.phone` sharedUserId and raw application process `.dataservices` at line 29. DynamicDDSService and dpmserviceapp also have that raw process literal. These are manifest candidates, not proof of effective process naming/UID, signing/seinfo, seapp selection, reached `uce` registration or CNE/DPM peer compatibility. No app/domain reassignment is made. |
| Recovery | Donor script and stock vendor script have different interpreters, patch paths, partition sizes, slot behavior and status-output operations. The collector can classify script entries and their persisted labels only. Runtime target ownership, helper resolution, actual startup/capability inheritance and whether this maintenance operation belongs in the port remain open. |

The donor script `/system/bin/install-recovery.sh` is 938 bytes, SHA-256
`53972c6d8380ad9a6bacdb0be42860dc93ae8deafda05758912f07d1834ed5fe`.
Its interpreter is `/system/bin/sh`; the literal commands are `applypatch`, `log`
and shell `echo`. It checks a 67,108,864-byte recovery target, uses a 134,217,728-byte
boot source and `/system/recovery-from-boot.p`, and redirects status to
`/cache/recovery/last_install_recovery_status`. No donor startup declaration was
identified in the audited service configuration. Bare helper names require
effective PATH/helper evidence; the script text does not resolve them.

The stock `/vendor/bin/install-recovery.sh` is 721 bytes, SHA-256
`6b0bce1a2cd2169e2d2dbb6231e508c6497457731c9e96b61b9f9a1972ad323a`.
It uses `/vendor/bin/sh`, `/vendor/recovery-from-boot.p`, and boot/recovery targets
of 134,217,728 bytes whose paths append `$(getprop ro.boot.slot_suffix)`. Its
`vendor_flash_recovery` stanza at `/vendor/etc/init/vendor_flash_recovery.rc:1`
has class `main` and `oneshot`; runtime execution remains unproven. This differs
from the donor's fixed paths and cache status writes. Nothing here runs either
script, selects a partition transaction, assumes a slot suffix, substitutes
`vendor_install_recovery` for `install_recovery`, or removes either DAC bypass
capability permission.

The collector leaves neverallows, candidate allows, policy version declarations,
source pins, permissive/unencrypted preferences and all readiness gates unchanged.
Permissive runtime does not resolve compilation or implementation obligations.

## Focused verification

Run the two JavaScript test files with `TMPDIR` pointing to approved temporary
storage on the phone:

```sh
node --test tests/policy-domain-file-evidence.test.mjs tests/policy-domain-adaptation.test.mjs
```

Replaying the parser against four actual inode-text records from the pinned
service report confirmed that stock recovery lists `security.selinux (43)`
without printing the value. The parser accepts that metadata-only form and reads
the bytes separately; a focused regression preserves this case. The replay did
not include actual directory listings or any new image reads.

Fixtures cover missing final/ancestor entries, blocked symlinks, failed and
exit-zero error reads, malformed listings, inode/ownership disagreement, exact
label bytes and xattr failures. Integration regressions replay the actual
`readPartition`/legacy reader source with in-memory process/filesystem replies,
record every downstream attempt, and cover both independent-review reproductions
POLICY-R1/R2. They check that blocked paths issue no downstream requests, positive
metadata is reused, the actual pinned empty-capability convention cannot match an
empty legacy buffer, and listed-xattr I/O/missing-output failures stop comparison.
The guard test instruments mutation/tool entry
points and checks rejection before side effects. These are small text fixtures;
no native executable, ROM init, policy compiler/load, driver, phone data or phone
partition is opened or run by them. Actual reader output and collector results
still require a reviewed hosted run by the integrator.
