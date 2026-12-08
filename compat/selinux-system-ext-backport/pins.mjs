const core = 'https://android.googlesource.com/platform/system/core';
const se = 'https://android.googlesource.com/platform/external/selinux';
const q = '1dea9a052b7f214c10a77d5ed6ffd3602722a817';
const qs = 'c4d3d93c335fbcd34b589b008ee27e5a2a590a43';
const r = '348efca472d810d3152568913da41a081893a4e3';
const rs = '0731e73364dec7a4859acbe03c6c1fa3a06bf10d';
export const SOURCES = [
  ['q-init', core, q, 'init/selinux.cpp', 'd43ef97f27a60d3249da52d302163f069a4c6d09b24ecbaba4e4689ce48d15f0', 'system/core/init/selinux.cpp'],
  ['q-property-service', core, q, 'init/property_service.cpp', '76faf8a43782208858638eca7cfaa82f53af452ea5206484c0ae4300c6e0672d', 'system/core/init/property_service.cpp'],
  ['q-platform', se, qs, 'libselinux/src/android/android_platform.c', 'bda1186c9ae85c00b062ac995eeda5c9addbe11d04d6f4a099da43d6eee6288f', 'external/selinux/libselinux/src/android/android_platform.c'],
  ['q-services', se, qs, 'libselinux/src/android/android.c', '223e4d4f5b0b485f349451d8a9f7230fced3ee7550dc60716e4b00e7617b4943', 'external/selinux/libselinux/src/android/android.c'],
  ['r-init', core, r, 'init/selinux.cpp', 'cd3a29557e746aec1bd6cdcb48bb28fb1899d1cae412b6ee7915dd0590096b60'],
  ['r-property-service', core, r, 'init/property_service.cpp', '738066315f4c788f5d70c75638693f3ec18bb042369f12de704e117d68fe0eb2'],
  ['r-platform', se, rs, 'libselinux/src/android/android_platform.c', '35fd02a6a479200fac796aabfbb7a03ffb0ab5173574b27023b3981cd8c6821d'],
  ['r-services', se, rs, 'libselinux/src/android/android.c', 'f3f3cab2edb6a8dc9811737a0695d9f7d4df37580b08293072186d9243b5fe4c'],
  ['q-init-header', core, q, 'init/selinux.h', '78a82511ebe635c22cac10d555f48b1fddde03201989b6bbc9878bee99becaf9', 'system/core/init/selinux.h'],
  ['q-debug-header', core, q, 'init/debug_ramdisk.h', '00a62342a08c2db420bacfaadf0f48c16bce83f227ecf76c4c2e002eb2c9a9de', 'system/core/init/debug_ramdisk.h'],
  ['q-reboot-header', core, q, 'init/reboot_utils.h', '70279c20fee8ffbbd473445447c5f6690368be5c5213365c8612b0c068555ae1', 'system/core/init/reboot_utils.h'],
  ['q-util-header', core, q, 'init/util.h', 'bb10a98230f8ec1c6de05be11cec71a1c0e0abff9b4dc24904638cf0a53bc744', 'system/core/init/util.h'],
  ['q-common-header', se, qs, 'libselinux/src/android/android_common.h', '2650cacc953898db5c918056fd10e277758d04cd0dd2aa1a388ac96499c05288', 'external/selinux/libselinux/src/android/android_common.h'],
  ...[
    ['selinux', '48f018f6aaca4ba8450d16f5614328bc841e1597a49ca9ec676bac99ffe51b07'],
    ['context', '7581e30eedcb5c111e4e9c16246f7ddb95e8cb383667c0e10689c12020429ae4'],
    ['android', 'dcc3091e0208b1ee4bf1103f3986c355bf1fe32fd749231bfd72b1ce2fe84d78'],
    ['label', '61cfbef951d199db38fff68bf0b1b533405acde9fa9b83ae1d90968013751c4a'],
    ['avc', '481d600e9a1d070919663b84c11fff8b894b91543cc37fb17afbc43d9141a7cf'],
  ].map(([name, sha256]) => [`q-public-${name}`, se, qs, `libselinux/include/selinux/${name}.h`, sha256, `external/selinux/libselinux/include/selinux/${name}.h`]),
].map(([id, repository, revision, member, sha256, target]) => ({ id, repository, revision, member, sha256, ...(target && { target }) }));

// Computed once from the reviewed exact-context edits; enforced on every run.
export const PATCHED_SHA256 = {
  'q-init': '41f1e65e53618296b0c3a2b731d2e671cc82a31d5f225b27a2f70d7bcea93743',
  'q-property-service': 'ce4624b70cb8a6670772735dbfbb0e73002c96b2c5349fb475caf0d41d114e04',
  'q-platform': 'cfc967171209ef3519f2ed006a17b3b26aa7e6e1a0983fd9531c87c34db45308',
  'q-services': 'f3f3cab2edb6a8dc9811737a0695d9f7d4df37580b08293072186d9243b5fe4c',
};
