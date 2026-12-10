import { createHash } from 'node:crypto';

// A bounded experiment with source-backed Q flags, using the existing compiler,
// sysroot and donor libraries. This is not a reconstruction of MIUI's toolchain.
export const REFERENCE_PROFILE = Object.freeze({
  id: 'q-soong-emission-flags-on-established-ndk',
  repository: 'platform/build/soong',
  revision: '8fa121dc8905d109dc9461c7810c8d70449132f8',
  referenceClang: 'clang-r353983c / 9.0.3',
  compileFlags: Object.freeze(['-ffunction-sections', '-fdata-sections', '-fvisibility-inlines-hidden']),
  standard: '-std=gnu++17',
  linkFlags: Object.freeze(['-Wl,--gc-sections', '-Wl,--exclude-libs,libgcc.a', '-Wl,--exclude-libs,libgcc_stripped.a']),
  sources: Object.freeze([
    Object.freeze({ member: 'cc/config/global.go', bytes: 7926,
      sha256: 'c035c3dc82cb0a6a61e29bea926e96525ecff75bf972c8fa36208c42c0cf4fdf',
      anchors: Object.freeze(['"-ffunction-sections"', '"-fdata-sections"', '"-fvisibility-inlines-hidden"',
        '"-Wl,--exclude-libs,libgcc.a"', '"-Wl,--exclude-libs,libgcc_stripped.a"',
        'CppStdVersion             = "gnu++17"', 'ClangDefaultVersion      = "clang-r353983c"',
        'ClangDefaultShortVersion = "9.0.3"']) }),
    Object.freeze({ member: 'cc/compiler.go', bytes: 20312,
      sha256: 'cd7cdfe034e5a731add0c5ef0b9fa109c3540166be9063a1a77442e73bf93dc9',
      anchors: Object.freeze(['if ctx.Os().Class == android.Device {',
        'flags.CppFlags = append([]string{fmt.Sprintf("${config.%sGlobalCppflags}", hod)}, flags.CppFlags...)']) }),
    Object.freeze({ member: 'cc/library.go', bytes: 42718,
      sha256: '89140421b1215cd9340df08a0f9a27f1b6675900e2b2d631dce73229bea04e6f',
      anchors: Object.freeze(['if library.shared() {', 'if ctx.toolchain().Bionic() {', '"-Wl,--gc-sections"']) }),
  ]),
});

export function verifyReferenceSource(pin, bytes) {
  const trusted = REFERENCE_PROFILE.sources.find(source => source.member === pin?.member);
  if (trusted !== pin || !Buffer.isBuffer(bytes) || bytes.length !== trusted.bytes
      || createHash('sha256').update(bytes).digest('hex') !== trusted.sha256
      || trusted.anchors.some(anchor => !bytes.toString('utf8').includes(anchor))) {
    throw new Error(`Pinned Q Soong emission reference differs: ${pin?.member ?? 'unknown'}`);
  }
  return { member: trusted.member, bytes: bytes.length, sha256: trusted.sha256, verified: true };
}

// Fetch only small exact-revision source text. A response cap applies while
// streaming, before decoding; redirects and unexpected encodings fail closed.
export async function fetchReferenceSource(pin, fetchSource = fetch) {
  if (!REFERENCE_PROFILE.sources.includes(pin)) throw new Error('Unknown Q Soong source pin');
  const url = `https://android.googlesource.com/${REFERENCE_PROFILE.repository}/+/${REFERENCE_PROFILE.revision}/${pin.member}?format=TEXT`;
  const response = await fetchSource(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
  if (!response.ok || !response.body) throw new Error(`Q Soong source fetch failed: ${pin.member} ${response.status}`);
  const reader = response.body.getReader(), chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 128 * 1024) throw new Error(`Q Soong source exceeds response cap: ${pin.member}`);
      chunks.push(Buffer.from(value));
    }
  } finally { await reader.cancel(); }
  const encoded = Buffer.concat(chunks).toString('utf8').trim();
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded) || encoded.length % 4) throw new Error('Invalid Gitiles base64 source');
  const bytes = Buffer.from(encoded, 'base64');
  return { ...verifyReferenceSource(pin, bytes), url, content: bytes };
}

// Compare the same complete donor row sequence, not deduplicated symbol names.
// Fewer extras never excuses a donor export regression or changes the Q0 gate.
export function referenceExportEffects(baseline, reference) {
  if (baseline.abi !== reference.abi || baseline.rows.length !== reference.rows.length
      || baseline.rows.some((row, index) => JSON.stringify(row.original) !== JSON.stringify(reference.rows[index].original))) {
    throw new Error('Reference emission experiment requires the identical complete donor export rows');
  }
  const effects = baseline.rows.map((row, index) => ({ donorExportIndex: row.donorExportIndex,
    name: row.original.name, before: row.reason, after: reference.rows[index].reason,
    retainedBefore: row.passed, retainedAfter: reference.rows[index].passed }));
  return { abi: baseline.abi, completeDonorExportRows: effects.length,
    baselineMissingNames: baseline.missingDonorExportNames, referenceMissingNames: reference.missingDonorExportNames,
    additionalRowsBefore: baseline.additionalExportRows, additionalRowsAfter: reference.additionalExportRows,
    restoredDonorRows: effects.filter(row => !row.retainedBefore && row.retainedAfter),
    regressedDonorRows: effects.filter(row => row.retainedBefore && !row.retainedAfter),
    stillUnretainedDonorRows: effects.filter(row => !row.retainedAfter).length,
    exactReferenceSurface: reference.exactExportSurface, donorCompilerEquivalenceProven: false,
    namesClassifiedAsSafeToRemove: false, replacesOriginalBaseline: false };
}
