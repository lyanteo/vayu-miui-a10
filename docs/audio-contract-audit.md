# Audio framework/vendor contract observations

Run `48338253327` is actual vendor-surface evidence, not audio compatibility.
Its 827573-byte report SHA-256 is
`7e48cd2e34a3d84babb9ec9b44773bd78928b2a05f3dd015c71415e03c85ec2a`.
The fixed sources remain raphael Q `V12.0.6.0.QFKMIXM` and vayu R
`V12.0.6.0.RJUMIXM`. All readiness and hardware gates remain false.

The accepted report contains vayu audio and effects implementations for 2.0,
4.0, 5.0 and 6.0 in both ELF ABIs. Each binary's own `DT_NEEDED` corroborates
its corresponding HIDL library dependency. The vayu audio service is ARM32.
This rules out treating the vendor surface as consisting solely of 6.0;
it does not establish the service's factory registrations. A remote ARM32
service can serve a differently sized framework client over Binder, so the
comparison matches implementation ABI to the service ABI and records the
framework ABI separately. Binder and HIDL behavior remain untested.

Two policy roots were collected: `/vendor/etc/audio_policy_configuration.xml`
and `/vendor/etc/audio/audio_policy_configuration.xml`. Their vayu hashes are
different. Both have clipped diagnostic lines and reference
`default_volume_tables.xml`, which the old filename filter did not collect.
The include reference is observed text; an absent report entry is not proof
that the file is absent from the ROM. Neither root has been selected as the
effective configuration.

The new `audio-contract-audit.yml` is prepared source; it has not run. It
requires the exact GitHub-hosted Linux x64 repository/workspace, the pinned
small report, unchanged donor ROM and vayu vendor caches, six byte-pinned
helpers/ROM selection files and the collector hash sealed in the workflow.
A cache miss blocks the run; it does not fetch a new ROM. Native evidence stays in the
runner artifact; only its separate bounded JSON report is intended for phone
review. No ROM, inventory or image needs to be downloaded to the phone.

On the runner it reconstructs a private donor system image with the pinned
full-OTA helper, verifies SHA-256
`dc042ad0f776723b6ff117e368545456a6c77978ba99faa7e761c3ffaec404f6`,
and reads audioserver, both libaudiohal families, available audio policy
libraries, init/linker/property text and policy text. It verifies the vayu
vendor image SHA-256
`92f2b01b76aece17a86f3f20a8c3ea3c5b27863f0e3074a4210110ee44b69dbd`
and rereads the actual audio service and audio/effects implementations in the
service ABI, binding every selected binary hash and `DT_NEEDED` to the old
report. Only host debugfs/readelf inspect the Android files.

The interface matrix uses actual donor `DT_NEEDED` and actual compiled vayu
implementation dependencies. A missing observed dependency or candidate
blocks complete collection. It never uses a manifest version as an
implementation, treats binary strings as proof of loader selection, or treats
an available implementation as a registered factory. Effective factory and
namespace selection remain open obligations.

Raw readelf output and complete structured dynamic symbol tables retain every
weak and strong import, symbol version/default version, binding, visibility,
ABI, ELF hash and direct dependency. Strong imports are cross-checked against
the accepted `symbolParser: 2` helper. Only summaries are capped. The next
provider audit must follow the full recorded direct dependencies transitively
inside the selected namespaces, include weak-symbol behavior, and bind every
provider's bytes and ABI. This collector does not select providers or prove
that closure; declarations and symbol-name overlap cannot substitute for it.

Both vendor policy roots and recursive literal XInclude targets are retained
with exact bytes/hash, including names missed by the old filter. This is a
bounded text-target collector, with local vendor paths only and no entities.
Comments, XML namespaces, actual include semantics, Q schema acceptance,
policy precedence and routing are unproved. Missing files, selected symlinks,
unrecognized debugfs diagnostics, malformed/truncated symbol tables, bounds,
pin drift or report readback failure block collection.

Focused tests run only JavaScript, small text/ELF-header fixtures, memory streams
and inert image/tool adapters. They exercise real collector paths, weak/version
retention, source/report pins, ABI separation, omitted include targets, failures
and output transactions. An optional `AUDIO_VENDOR_REPORT` enables the exact
small accepted-report test; the workflow supplies it. No Android ELF, ROM init,
audio service, driver, partition, current data or phone SELinux action occurs.
Historical neverallow `5350/16/8` remains unresolved. Collection success leaves
factory compatibility, provider closure, XML/schema, routing, service execution,
hardware, installation, packaging, flashing and boot gates false.
