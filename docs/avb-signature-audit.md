# Offline AVB signature audit

Status: **selected embedded-key signatures and corruption controls verified** in
[run 48011532177](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48011532177),
commit `4bc5ad63eaf1fee4c2a4ec2da837569bf5f0b9d3`. The small JSON and summary
have been reviewed. Candidate AVB and device trust remain unvalidated. The earlier layout audit
[47996562939](https://github.com/lyanteo/vayu-miui-a10/actions/runs/47996562939)
checked seven images, eight payload hash descriptors and one chain key
identifier; it did not verify signatures. Diagnostic boot run
[48000222985](https://github.com/lyanteo/vayu-miui-a10/actions/runs/48000222985)
changed the boot digest, and stock descriptors correctly rejected it.

The new [workflow](../.github/workflows/avb-signature-audit.yml) accepts
`layout_run` (default `47996562939`) and produces only
`vayu-a10-avb-signature-reports`, containing `avb-signatures.json` and
`summary.md`. ROM ZIPs, images, extracted keys and verifier scratch files are
excluded from the upload. Large checks run on hosted Ubuntu with restored ZIP
caches; the phone needs only the small reports for review.

## Source and verification boundaries

The fixed `roms.json` sources are raphael Android 10
`V12.0.6.0.QFKMIXM` and vayu Android 11 `V12.0.6.0.RJUMIXM`. The audit requires
the source report's run ID, selected ROM fields, ZIP MD5 **and SHA-256**, exact
seven-image inventory, and every extracted image's size and SHA-256 to match.
It checks each ZIP's SHA-256 again after processing. MD5 here is a selection/cache
identifier, not an independent authenticity or device trust anchor.

| Selected blobs | Verified result from run 48011532177 |
| --- | --- |
| raphael `vbmeta` | Metadata digest and RSA signature verified with its embedded key |
| vayu `vbmeta`, `vbmeta_system` | Both digest/signatures verified; parent chain key matches the child's entire encoded public key |
| Both devices' boot/DTBO footer metadata | Four blobs reported `unsigned-NONE`, with signature verification false |
| raphael `vbmeta -> system` | Record `child-outside-selected-images`; no donor system key binding or signature is established |

All fifteen signature corruption controls and both chain-key corruption controls
were rejected for the expected reasons. Both original ZIP caches remained
unchanged. The observed three signed/four unsigned classification agrees with
the earlier text metadata. The selected subset does not verify
recovery, every chained partition, complete logical-partition hashtrees, FEC,
or the complete stock boot chain.

[`avb-signature-audit.mjs`](../scripts/avb-signature-audit.mjs) checks AVB header
and footer extents, integer bounds, block/field sizes, overlapping fields,
algorithm/key dimensions, descriptor framing and variable chain lengths before
passing bounded blobs to
[`avb-signature-probe.py`](../scripts/avb-signature-probe.py). The adapter also
checks bounds and imports the **unmodified** AOSP
`verify_vbmeta_signature` from revision
`386fb90492db3bd6bc484a579bcde5b43a2a0292`, source SHA-256
`1f1fddd2764eba76dc659415406062251edcf2eb6b4e83b0f01d0224cd631281`.
This is the existing boot-path audit's pinned source, which already includes
the reference verification function. AOSP delegates RSA PKCS#1 v1.5 checking to
OpenSSL and uses exponent 65537. There is no new RSA verifier implementation.

AOSP's function also returns true for `NONE`; the adapter explicitly returns
`unsigned-NONE` with `embeddedKeySignatureVerified: false` without invoking
that function. Public-key fingerprints in reports are display identifiers;
chain binding uses all key bytes. Both parent and child signatures must pass
before a selected binding is called authenticated. AOSP's RSA operation uses
the key modulus/exponent; this audit does not separately validate Montgomery
precomputation values against a device's libavb implementation.

## Negative controls and local validation

Every signed source blob gets five in-memory controls: changed signed metadata,
changed stored digest, changed signature, changed key modulus with the unkeyed
digest recomputed, and an out-of-range signature offset. The digest controls
must produce `digest-mismatch`, the RSA controls `signature-mismatch`, and
the offset control `invalid-metadata`. Validating the changed key after digest
recomputation exercises RSA rather than only the digest over the key bytes.
Each available child binding also rejects independently corrupted descriptor
and child key bytes. None of these changes are saved to source images.

[`tests/avb-signature-audit.test.mjs`](../tests/avb-signature-audit.test.mjs)
covers malformed ranges, footer bounds, overlap, chain parsing, exact key
binding, source identity, unsigned handling and a presigned synthetic RSA
fixture made with an existing public AOSP test key. Tests and the production
audit contain no private key or signing operation. The reference integration
test uses `AVB_SIGNATURE_TOOL_PATH` and requires Python/OpenSSL. The signature
workflow sets `AVB_SIGNATURE_REQUIRE_PROBE=true`, so it cannot silently skip
that integration check. Other workflows without the pinned tool can skip only
that test, with an explicit reason. Run `node --test tests/*.test.mjs` after
changes; local synthetic success is not a selected ROM signature result.

Preparation validation completed locally with **143/143 tests passing, zero
skips**, including the ten AVB tests and the required AOSP/OpenSSL integration
check. The integration used the checksum-pinned source plus Python 3.14.10 and
OpenSSL 3.6.5 unpacked into an isolated temporary tool directory. It accepted the
1,152-byte presigned synthetic fixture, rejected all five corruptions, and did
not call the reference verifier for `NONE` or malformed offsets. The CLI's local
runner rejection was checked before any ROM input/output directories existed.
No selected ROM image was downloaded or checked locally. Concurrent namespace
test work initially caused one full-suite failure; the final full-suite run
passed after that owner's changes, without edits to those files by this task.

## Trust and remaining gates

A matching signature proves that the supplied blob verifies with its own
embedded public key. An independent expected device trust anchor is absent;
this does not establish Xiaomi/OEM origin, that the locked phone accepts the
key, or possession of any corresponding private signing key. Previously
reported `verifiedbootstate=green` and `flash.locked=1` describe an observed
running device state and do not identify the selected blob's trusted key.

`avbReady`, all packaging/flash/boot gates, trusted device key/boot-chain/OEM
origin gates and rollback gates remain false even if every selected signature
and corruption check passes. No candidate is signed, new signing keys generated,
AVB flags edited, hashtrees regenerated, or phone partitions written. No init,
kernel, reboot, bootloader or SELinux operation is performed. Candidate AVB,
device trust, rollback state, complete image integrity and safe boot remain
unresolved. Shared plan, assembly and handoff files are left to the parent.
