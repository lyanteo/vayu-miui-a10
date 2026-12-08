# Project continuity

The user is building a MIUI Android 10 port for POCO X3 Pro (`vayu`). Start with
`port-plan.json` and `docs/assembly-plan.md` for verified results and source runs.
`docs/port-assessment.md` contains earlier investigation; its historical counts
and statements are superseded by the assembly plan.

## User constraints

- Continue preparing and checking the port in the existing GitHub repository,
  `lyanteo/vayu-miui-a10`, using GitHub Actions for large ROM inputs.
- Latest user authorization: "kamu sudah  boleh menulis partisi", relayed from
  session `ses_da9d1d53dffePynGi4k9uhIJS5`. This supersedes the earlier blanket
  partition-write prohibition. No concrete partition/image transaction has been
  selected and no partition has been written. Readiness gates remain false;
  permission alone does not establish compatibility or authorize formatting,
  erasing/decrypting current data, rebooting, executing ROM init, opening phone
  drivers, or changing the running phone's SELinux state. Current worker tasks
  remain offline and have no device-write assignment.
- Keep large ROM archives, partition images, and full native inventories on
  GitHub runners. Download only small reports needed for review to the phone.
- Do not describe an inventory check, successful ELF build, or clean filesystem
  as proof of boot or functioning hardware. No device boot test has happened.
- Latest user preference: prepare the experimental ROM with unencrypted data
  and SELinux permissive. Apply this only to offline candidate files on GitHub
  runners. It does not authorize decrypting/formatting current phone data,
  changing the running phone's SELinux state, or testing boot. Keep historical
  neverallow failures visible; permissive runtime does not make them pass.

## Workflow

- Selected sources are fixed in `roms.json`: raphael Android 10
  `V12.0.6.0.QFKMIXM` and vayu Android 11 `V12.0.6.0.RJUMIXM`.
- Preserve checksum verification, existing ROM caches, file metadata, and the
  distinction between hypothetical runtime choices and files actually patched.
- Use corrected inventories (`symbolParser: 2`). Keep ELF ABIs and symbol
  versions separate; track transitive dependencies of any proposed provider.
- Run `node --test tests/*.test.mjs` after script changes. Large image and actual
  ELF checks run in the corresponding GitHub workflow.
- Record completed run IDs and conclusions in the assembly plan. An Actions job
  can succeed while reporting an incompatible scenario; read its report.
- Keep `readyToPackage` and device-test status false until supported by results.
  Do not bypass missing SELinux mapping, Binder, VINTF, or boot requirements by
  editing version declarations alone.
- Local orchestration state and credentials are outside this source directory.
  Never print, commit, upload, or place credentials in workflow files.
