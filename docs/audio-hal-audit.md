# Audio HAL evidence lane

Audio has no verified fix or runtime result. This collector is a first bounded
step for the selected raphael Q and vayu R vendors. It preserves both images and
reads their actual audio/effects/service names, selected policy/mixer/init/VINTF
texts, symlink metadata, native ABI and direct DT_NEEDED/version-table evidence.
Native files and raw evidence remain on GitHub; the small report is separate.
The collector requires observed audio service/module, policy and VINTF text
surfaces. Empty or unrecognized listings are rejected; selected symlinks stay
unresolved and make collection incomplete. Optional directories are recorded.
Every debugfs adapter response is bounded and must be recognized; unknown
debugfs errors are rejected rather than treated as absent. Input hashes are
placed in the ledger before expected-pin assertions, so a failed pin remains
subject to final rehash. Output metadata is bounded and reports remain blocked
when required surfaces or input integrity are incomplete.

The existing AOSP Q reference selects factory versions 5.0, 4.0 and 2.0. The R
reference adds 6.0 and uses a preferred implementation loader. These references
do not establish the behavior of the MIUI binaries. Their recovered checksums
and source URLs are retained separately as source research.

This lane does not inspect donor system audioserver/libaudiohal, recursively
resolve every config include or native dependency, parse XML, validate a schema,
select the effective namespace/config, patch a declaration, start a service or
open an audio driver. It explicitly records those limits and all compatibility,
routing, hardware, package and boot gates remain false. A successful collection
means the selected vendor observations and input rehash completed only.

After reading its actual report, the next correction must bind the real donor
client interface, factory implementation/registration, policy include graph,
provider closure, HIDL/Binder and SELinux obligations. Renaming an audio version
or copying unrelated donor hardware blobs cannot establish compatibility.

The manually dispatched workflow only accepts the exact GitHub-hosted Linux
x64 repository/workspace and existing checksum-pinned caches. It has no ROM
download/extraction, image write, mount, init or device operation. Local tests
use small text fixtures and inert read/retain/ELF adapters; no local
ELF/native execution occurs. The workflow runs only the focused audio test file
and saves its test-count log.
Historical SELinux 5350/16/8 remains unresolved.
