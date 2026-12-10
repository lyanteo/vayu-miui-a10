import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { writeReports, blockedReport, closedGates, summary } from '../scripts/hal-power-adapter-runner.mjs';
import { reportNames, confirmationName, confirmedPair } from '../scripts/hal-power-adapter-output.mjs';

const clean = () => ({ ...blockedReport(), status: 'both-abi-diagnostic-checks-passed-no-runtime-proof', bothAbiDiagnosticChecksPassed: true });
const temporary = () => fs.mkdtempSync(path.join(tmpdir(), 'hal-power-adapter-output-'));
const writeFd = (_filename, text, options) => fs.writeFileSync(options.fd, text);
const orders = [reportNames, [...reportNames].reverse()];
const retained = directory => reportNames.filter(member => fs.existsSync(path.join(directory, member))).map(member => ({ member, text: fs.readFileSync(path.join(directory, member), 'utf8') }));
const replaceAfterLstat = (filename, targetCall = 2) => {
  const original = fs.lstatSync;
  let calls = 0, replacement, prior, armed = true;
  fs.lstatSync = function (candidate, ...args) {
    const stat = Reflect.apply(original, this, [candidate, ...args]);
    if (armed && candidate === filename && ++calls === targetCall) {
      prior = { dev: stat.dev, ino: stat.ino };
      const bytes = fs.readFileSync(filename);
      fs.unlinkSync(filename);
      fs.writeFileSync(filename, bytes);
      const changed = Reflect.apply(original, this, [filename]);
      replacement = { dev: changed.dev, ino: changed.ino };
      armed = false;
    }
    return stat;
  };
  return {
    restore: () => { fs.lstatSync = original; },
    get replaced() { return !armed; },
    get prior() { return prior; },
    get replacement() { return replacement; },
  };
};
const assertNoTrustedSuccess = (directory, result) => {
  assert.equal(result.passed, false);
  if (result.complete) {
    assert.equal(confirmedPair(directory).passed, true);
    const json = JSON.parse(fs.readFileSync(path.join(directory, reportNames[0])));
    assert.equal(json.status, 'blocked-diagnostic-checks'); assert.equal(json.bothAbiDiagnosticChecksPassed, false);
  } else {
    assert.equal(confirmedPair(directory).passed, false);
    for (const item of retained(directory)) {
      if (item.member === reportNames[0]) {
        let parsed;
        try { parsed = JSON.parse(item.text); } catch {
          assert.ok(result.removalFailures.some(row => row.member === item.member)); continue;
        }
        if (parsed.bothAbiDiagnosticChecksPassed) assert.ok(result.removalFailures.some(row => row.member === item.member));
      }
    }
  }
};

test('clean passing input confirms exact complete pair after both write orders with exclusive no-follow descriptors', () => {
  for (const order of orders) {
    const directory = temporary();
    try {
      const report = clean(); const observed = [];
      const result = writeReports(report, directory, { order, write: (filename, text, options) => {
        const stat = fs.fstatSync(options.fd), named = fs.lstatSync(filename);
        assert.equal(stat.ino, named.ino); assert.equal(stat.nlink, 1); assert.equal(stat.mode & 0o777, 0o600);
        assert.ok(options.flag & fs.constants.O_EXCL); assert.ok(options.flag & fs.constants.O_NOFOLLOW);
        observed.push(filename); writeFd(filename, text, options);
      } });
      assert.equal(result.passed, true); assert.equal(result.complete, true); assert.equal(confirmedPair(directory).passed, true);
      assert.equal(observed.length, 3); assert.equal(JSON.parse(fs.readFileSync(path.join(directory, reportNames[0]))).bothAbiDiagnosticChecksPassed, true);
      assert.ok(observed[0].endsWith(order[0])); assert.deepEqual(result.confirmed, Object.fromEntries(reportNames.map(name => [name, true])));
      assert.ok(!fs.readdirSync(directory).some(name => name.includes('-partial-')));
      for (const key of Object.keys(closedGates)) assert.equal(JSON.parse(fs.readFileSync(path.join(directory, reportNames[0])))[key], false);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('P1 clean success JSON followed by summary write-then-throw and persistent blocked JSON failures removes stale success', () => {
  const directory = temporary();
  try {
    let json = 0, summaries = 0;
    const report = clean();
    const result = writeReports(report, directory, { write: (filename, text, options) => {
      if (filename.endsWith(reportNames[0]) && ++json > 1) throw new Error('blocked JSON replacement exhausted');
      writeFd(filename, text, options);
      if (filename.endsWith(reportNames[1]) && ++summaries === 1) throw new Error('summary wrote then threw');
    } });
    assertNoTrustedSuccess(directory, result); assert.equal(report.status, 'blocked-diagnostic-checks');
    assert.equal(fs.existsSync(path.join(directory, reportNames[0])), false);
    assert.equal(fs.existsSync(path.join(directory, confirmationName)), false);
    assert.equal(result.diagnosticSaved, true); assert.ok(result.attempts[reportNames[0]] <= 3);
    assert.equal(JSON.parse(fs.readFileSync(path.join(directory, 'output-failure.json'))).staleOutputsTrusted, false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('both file orders and persistent before-write/write-then-throw failures exhaust bounded attempts without stale success', () => {
  for (const order of orders) for (const member of reportNames) for (const after of [false, true]) {
    const directory = temporary();
    try {
      const result = writeReports(clean(), directory, { order, write: (filename, text, options) => {
        if (filename.endsWith(member) && !after) throw new Error('before write');
        writeFd(filename, text, options); if (filename.endsWith(member) && after) throw new Error('after write');
      } });
      assertNoTrustedSuccess(directory, result); assert.equal(result.complete, false);
      assert.equal(result.attempts[member], 3); assert.equal(fs.existsSync(path.join(directory, member)), false);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('exhausted removal explicitly identifies retained stale bytes, with bounded diagnostics even when diagnostic writing also fails', () => {
  for (const failDiagnostic of [false, true]) {
    const directory = temporary();
    try {
      let json = 0, summary = 0;
      const result = writeReports(clean(), directory, { write: (filename, text, options) => {
        if (filename.endsWith(reportNames[0]) && ++json > 1) throw new Error('cannot replace JSON');
        if (filename.endsWith('output-failure.json') && failDiagnostic) throw new Error('diagnostic storage unavailable');
        writeFd(filename, text, options);
        if (filename.endsWith(reportNames[1]) && ++summary === 1) throw new Error('summary wrote then threw');
      }, remove: filename => {
        if (filename === path.join(directory, reportNames[0])) throw new Error('cannot remove stale JSON');
        fs.unlinkSync(filename);
      } });
      assertNoTrustedSuccess(directory, result);
      assert.ok(result.removalFailures.some(row => row.member === reportNames[0] && row.attempt === 2));
      assert.equal(result.diagnosticSaved, !failDiagnostic); assert.ok(JSON.stringify(result).length < 32768);
      if (!failDiagnostic) assert.ok(JSON.parse(fs.readFileSync(path.join(directory, 'output-failure.json'))).removalFailures.some(row => row.member === reportNames[0]));
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('complete pair is revalidated after later initial AND retry writers without relying on exceptions or cached booleans', () => {
  for (const order of orders) for (const retry of [false, true]) for (const alteration of ['missing', 'corrupt', 'new-ordinary', 'identical-new-inode']) {
    const directory = temporary();
    try {
      const earlier = path.join(directory, order[0]); let laterWrites = 0, altered = false, priorIdentity, replacementIdentity;
      const result = writeReports(clean(), directory, { order, write: (filename, text, options) => {
        writeFd(filename, text, options);
        if (!filename.endsWith(order[1])) return;
        ++laterWrites;
        if (retry && laterWrites === 1) throw new Error('force blocked retry');
        if (!altered && fs.existsSync(earlier)) {
          altered = true; const prior = fs.readFileSync(earlier), stat = fs.lstatSync(earlier);
          priorIdentity = { dev: stat.dev, ino: stat.ino };
          if (alteration !== 'corrupt') fs.unlinkSync(earlier);
          if (alteration === 'corrupt' || alteration === 'new-ordinary') fs.writeFileSync(earlier, 'corrupt bytes');
          if (alteration === 'identical-new-inode') {
            fs.writeFileSync(earlier, prior); const replacement = fs.lstatSync(earlier);
            replacementIdentity = { dev: replacement.dev, ino: replacement.ino };
          }
        }
      } });
      assert.equal(altered, true);
      if (alteration === 'identical-new-inode') assert.notDeepEqual(replacementIdentity, priorIdentity, 'the pinned old inode must not be reused for identical replacement bytes');
      assertNoTrustedSuccess(directory, result);
      assert.ok(result.failures.length > 0); assert.equal(result.blocked, true);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('confirmed prior output descriptors stay pinned across initial-pair adoption', () => {
  for (const member of reportNames) {
    const directory = temporary(), filename = path.join(directory, member);
    try {
      assert.equal(writeReports(clean(), directory).passed, true);
      const race = replaceAfterLstat(filename);
      let result;
      try { result = writeReports(clean(), directory, { order: [member, reportNames.find(name => name !== member)] }); }
      finally { race.restore(); }
      assert.equal(race.replaced, true);
      assert.notDeepEqual(race.replacement, race.prior, 'the descriptor validated by the confirmed-pair read must stay open through adoption');
      assert.equal(result.passed, false);
      assert.equal(confirmedPair(directory).passed, false);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('staging descriptor remains pinned through rename, final path validation and output ownership', () => {
  for (const member of reportNames) {
    const directory = temporary(), filename = path.join(directory, member);
    try {
      const race = replaceAfterLstat(filename);
      let result;
      try { result = writeReports(clean(), directory, { order: [member, reportNames.find(name => name !== member)] }); }
      finally { race.restore(); }
      assert.equal(race.replaced, true);
      assert.notDeepEqual(race.replacement, race.prior, 'the descriptor opened for staging must remain open through final ownership');
      assert.equal(result.passed, false);
      assert.equal(confirmedPair(directory).passed, false);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});

test('later writer alias substitutions preserve all external bytes and cannot be confirmed or removed as owned', () => {
  for (const order of orders) for (const hard of [false, true]) {
    const directory = temporary(), externalRoot = temporary(), external = path.join(externalRoot, 'external.txt');
    fs.writeFileSync(external, 'external fixture must not change');
    try {
      const earlier = path.join(directory, order[0]); let changed = false;
      const result = writeReports(clean(), directory, { order, write: (filename, text, options) => {
        writeFd(filename, text, options);
        if (!changed && filename.endsWith(order[1]) && fs.existsSync(earlier)) {
          changed = true; fs.unlinkSync(earlier); hard ? fs.linkSync(external, earlier) : fs.symlinkSync(external, earlier);
        }
      } });
      assert.equal(result.passed, false); assert.equal(result.complete, false); assert.equal(confirmedPair(directory).passed, false);
      assert.equal(fs.readFileSync(external, 'utf8'), 'external fixture must not change');
      assert.equal(hard ? fs.lstatSync(earlier).nlink > 1 : fs.lstatSync(earlier).isSymbolicLink(), true);
      assert.ok(result.removalFailures.some(row => row.member === order[0]));
    } finally { fs.rmSync(directory, { recursive: true, force: true }); fs.rmSync(externalRoot, { recursive: true, force: true }); }
  }
});

test('receipt writer cannot remove an already validated payload and return an apparently clean result', () => {
  const directory = temporary();
  try {
    let changed = false;
    const result = writeReports(clean(), directory, { write: (filename, text, options) => {
      writeFd(filename, text, options);
      if (!changed && filename.endsWith(confirmationName)) { changed = true; fs.unlinkSync(path.join(directory, reportNames[0])); }
    } });
    assert.equal(changed, true); assertNoTrustedSuccess(directory, result);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('a staging symlink or hardlink substituted after exclusive descriptor open never writes or removes the external target', () => {
  for (const hard of [false, true]) {
    const directory = temporary(), externalRoot = temporary(), external = path.join(externalRoot, 'external.txt');
    fs.writeFileSync(external, 'outside bytes');
    try {
      let changed = false;
      const result = writeReports(clean(), directory, { write: (filename, text, options) => {
        if (!changed && filename.endsWith(reportNames[0])) {
          changed = true; fs.unlinkSync(filename); hard ? fs.linkSync(external, filename) : fs.symlinkSync(external, filename);
        }
        writeFd(filename, text, options);
      } });
      assert.equal(changed, true); assert.equal(result.passed, false); assert.equal(fs.readFileSync(external, 'utf8'), 'outside bytes');
    } finally { fs.rmSync(directory, { recursive: true, force: true }); fs.rmSync(externalRoot, { recursive: true, force: true }); }
  }
});

test('ordinary files alone, tampered confirmation identities and altered retained bytes are never accepted by ensure confirmation', () => {
  const directory = temporary();
  try {
    fs.writeFileSync(path.join(directory, reportNames[0]), JSON.stringify(clean())); fs.writeFileSync(path.join(directory, reportNames[1]), 'old summary');
    assert.equal(confirmedPair(directory).passed, false);
    assert.equal(writeReports(clean(), directory).passed, false); // Unknown identities are not adopted as owned.
    for (const member of fs.readdirSync(directory)) fs.unlinkSync(path.join(directory, member));
    assert.equal(writeReports(clean(), directory).passed, true); assert.equal(confirmedPair(directory).passed, true);
    fs.writeFileSync(path.join(directory, reportNames[1]), 'corrupt'); assert.equal(confirmedPair(directory).passed, false);
    for (const member of fs.readdirSync(directory)) fs.unlinkSync(path.join(directory, member));
    assert.equal(writeReports(clean(), directory).passed, true);
    const receiptFile = path.join(directory, confirmationName), receipt = JSON.parse(fs.readFileSync(receiptFile));
    ++receipt.outputs[reportNames[0]].ino; fs.writeFileSync(receiptFile, JSON.stringify(receipt));
    assert.equal(confirmedPair(directory).passed, false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('directory replacement during the later writer cannot validate or mutate files under a substituted root', () => {
  const parent = temporary(), directory = path.join(parent, 'reports'), displaced = path.join(parent, 'displaced');
  fs.mkdirSync(directory);
  try {
    let changed = false;
    const result = writeReports(clean(), directory, { write: (filename, text, options) => {
      writeFd(filename, text, options);
      if (!changed && filename.endsWith(reportNames[1])) {
        changed = true; fs.renameSync(directory, displaced); fs.mkdirSync(directory);
        fs.writeFileSync(path.join(directory, 'external.txt'), 'replacement directory bytes');
      }
    } });
    assert.equal(changed, true); assert.equal(result.passed, false); assert.equal(result.complete, false);
    assert.equal(fs.readFileSync(path.join(directory, 'external.txt'), 'utf8'), 'replacement directory bytes');
    assert.equal(confirmedPair(directory).passed, false); assert.ok(result.removalFailures.length > 0);
  } finally { fs.rmSync(parent, { recursive: true, force: true }); }
});

test('retry byte caps run before staging creation and exhausted oversized payloads invalidate initial success', () => {
  const directory = temporary();
  try {
    const report = clean(); let writes = 0, changed = false;
    const result = writeReports(report, directory, { write: (filename, text, options) => {
      ++writes; writeFd(filename, text, options);
      if (!changed && filename.endsWith(reportNames[1])) {
        changed = true; report.unboundedFixture = 'x'.repeat(4 * 1024 * 1024); throw new Error('grow retry payload');
      }
    } });
    assert.equal(result.passed, false); assert.equal(result.complete, false); assert.equal(confirmedPair(directory).passed, false);
    assert.equal(result.attempts[reportNames[0]], 1); assert.equal(result.attempts[reportNames[1]], 1);
    assert.equal(fs.existsSync(path.join(directory, reportNames[0])), false); assert.ok(writes <= 4);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('overflow partial facts survive write-then-throw retries in either order and summary never treats absent stages as failures', () => {
  for (const order of orders) {
    const directory = temporary();
    try {
      let failed = false;
      const report = { ...clean(), androidCrossBuild: { checksPassed: false, error: 'nested diagnostics too large',
        results: [{ arch: 'arm', error: 'stopped before final link', providerClosure: { passed: false, symbolGaps: [{ name: 'weak', weak: true }] } }],
        fixtureText: 'x'.repeat(4 * 1024 * 1024) } };
      const result = writeReports(report, directory, { order, write: (filename, text, options) => {
        writeFd(filename, text, options);
        if (!failed && filename.endsWith(order[1])) { failed = true; throw new Error('partial pair write then throw'); }
      } });
      assert.equal(failed, true); assert.equal(result.passed, false); assert.equal(result.complete, true);
      assert.ok(result.attempts[order[0]] <= 3); assert.ok(result.attempts[order[1]] <= 3);
      const saved = JSON.parse(fs.readFileSync(path.join(directory, reportNames[0])));
      assert.equal(saved.androidCrossBuild.results[0].providerClosure.symbolGaps.count, 1);
      assert.equal(saved.androidCrossBuild.results[0].error, 'stopped before final link');
      assert.equal(saved.bothAbiDiagnosticChecksPassed, false);
      assert.equal(confirmedPair(directory, { validate: (value, text) => text === summary(value) }).passed, true);
      assert.match(summary(saved), /units=unrecorded/); assert.match(summary(saved), /finalClosure=unrecorded/);
      assert.match(summary(saved), /Cross-build error: nested diagnostics too large/);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  }
});
