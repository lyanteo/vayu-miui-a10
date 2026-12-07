import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { donorPolicyCandidate, parseCil } from './policy-backport.mjs';

const project = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const input = path.join(project, 'policy-input');
const reports = path.join(project, 'policy-candidate-reports');
fs.mkdirSync(reports, { recursive: true });
try {
  const report = JSON.parse(fs.readFileSync(path.join(input, 'platform-policy.json')));
  const roms = JSON.parse(fs.readFileSync(path.join(project, 'roms.json')));
  for (const rom of roms) if (!report.source.some(source => source.role === rom.role && source.md5 === rom.md5)) {
    throw new Error('Policy source ROM pair differs from roms.json');
  }
  if (!report.stockVayuCompiled) throw new Error('Stock vayu policy control must pass');
  const archive = path.join(input, 'policy-text-inputs.tar.gz');
  const source = path.join(reports, 'inputs');
  fs.mkdirSync(source);
  const allowed = [...report.selectedStockInputs, 'donor/platform/plat_sepolicy.cil'];
  for (const name of allowed) {
    if (path.isAbsolute(name) || name.split('/').includes('..')) throw new Error('Unexpected policy source path');
    const target = path.join(source, name);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, execFileSync('tar', ['-xOzf', archive, '--', name], { maxBuffer: 16 * 1024 * 1024 }));
  }
  const stockTexts = report.selectedStockInputs.map(name => fs.readFileSync(path.join(source, name), 'utf8'));
  const candidate = donorPolicyCandidate(fs.readFileSync(path.join(source, 'donor/platform/plat_sepolicy.cil'), 'utf8'), stockTexts);
  const filename = path.join(reports, 'donor-compat.cil');
  fs.writeFileSync(filename, candidate.cil);
  const stockTypes = new Set(stockTexts.flatMap(parseCil).filter(form => ['type', 'typealias'].includes(form[0])).map(form => form[1]));
  const uncoveredContextTypes = report.missingDonorContextTypes.filter(item => !stockTypes.has(item.type) && !candidate.addedTypes.includes(item.type));
  const compile = spawnSync('secilc', ['-m', '-M', 'true', '-G', '-N', '-c', '30',
    '-o', path.join(reports, 'candidate-policy'), '-f', '/dev/null',
    ...report.selectedStockInputs.map(name => path.join(source, name)), filename],
  { encoding: 'utf8', timeout: 120000, maxBuffer: 4 * 1024 * 1024 });
  if (compile.error) throw compile.error;
  const compiled = compile.status === 0;
  fs.writeFileSync(path.join(reports, 'compile.txt'), `${compile.stdout ?? ''}${compile.stderr ?? ''}`.split(project).join('<project>'));
  const neverallowChecks = [];
  const neverallowConflicts = [];
  for (const [name, inputs] of [
    ['stock', report.selectedStockInputs.map(name => path.join(source, name))],
    ['candidate', [...report.selectedStockInputs.map(name => path.join(source, name)), filename]],
  ]) {
    const strict = spawnSync('secilc', ['-m', '-M', 'true', '-G', '-c', '30',
      '-o', path.join(reports, `${name}-neverallow-policy`), '-f', '/dev/null', ...inputs],
    { encoding: 'utf8', timeout: 120000, maxBuffer: 4 * 1024 * 1024 });
    if (strict.error) throw strict.error;
    const strictLog = `${strict.stdout ?? ''}${strict.stderr ?? ''}`.split(project).join('<project>');
    fs.writeFileSync(path.join(reports, `${name}-neverallow-compile.txt`), strictLog);
    neverallowChecks.push({ name, compiled: strict.status === 0, exit: strict.status, signal: strict.signal });
    if (name === 'candidate') for (const block of strictLog.split(/(?=neverallow check failed at )/).filter(text => text.startsWith('neverallow check failed at '))) {
      const location = block.match(/^neverallow check failed at (.+)/)?.[1];
      const neverallow = block.split('\n').find(line => /^\s*\(neverallow\s/.test(line))?.trim();
      const line = Number(block.match(/allow at .*\/donor-compat\.cil:(\d+)/)?.[1]);
      const allow = candidate.cil.split('\n')[line - 1];
      if (!neverallow || !Number.isSafeInteger(line) || !allow?.startsWith('(allow ')) throw new Error('Unrecognized candidate neverallow diagnostic');
      neverallowConflicts.push({ location, neverallow, candidateLine: line, allow });
    }
    const binary = path.join(reports, `${name}-neverallow-policy`);
    if (fs.existsSync(binary)) fs.unlinkSync(binary);
  }
  const countNeverallows = forms => forms.reduce((count, form) => count + (Array.isArray(form)
    ? (form[0] === 'neverallow' ? 1 : 0) + countNeverallows(form.filter(Array.isArray)) : 0), 0);
  const neverallowStatementsInStock = countNeverallows(stockTexts.flatMap(parseCil));
  const neverallowStatementsAdded = countNeverallows(parseCil(candidate.cil));
  const stockForms = stockTexts.flatMap(parseCil);
  const donorForms = parseCil(fs.readFileSync(path.join(source, 'donor/platform/plat_sepolicy.cil'), 'utf8'));
  const candidateForms = parseCil(candidate.cil);
  const printCil = form => Array.isArray(form) ? `(${form.map(printCil).join(' ')})` : form;
  const reverseRenames = new Map(candidate.renamedAttributes.map(item => [item.target, item.source]));
  const conflictProvenance = [...new Set(neverallowConflicts.map(item => item.allow))].map(allow => {
    const form = parseCil(allow)[0];
    const entities = [...new Set(form.slice(1, 3).filter(name => name !== 'self'))];
    const restrictions = neverallowConflicts.filter(item => item.allow === allow).map(item => {
      const form = parseCil(item.neverallow)[0];
      return { neverallow: item.neverallow, definitions: [...new Set(form.slice(1, 3).filter(name => name !== 'self'))].flatMap(name =>
        stockForms.filter(form => ['type', 'typeattribute', 'typeattributeset'].includes(form[0]) && form[1] === name).map(printCil)) };
    });
    return { allow, restrictions, entities: entities.map(name => ({ name,
      donorName: reverseRenames.get(name) ?? name,
      stockDefinitions: stockForms.filter(form => ['type', 'typeattribute', 'typeattributeset'].includes(form[0]) && form[1] === name).map(printCil),
      donorDefinitions: donorForms.filter(form => ['type', 'typeattribute', 'typeattributeset'].includes(form[0]) && form[1] === (reverseRenames.get(name) ?? name)).map(printCil),
      donorDirectMemberships: donorForms.filter(form => form[0] === 'typeattributeset' && Array.isArray(form[2]) && form[2].includes(reverseRenames.get(name) ?? name)).map(printCil),
      candidateDirectMemberships: candidateForms.filter(form => form[0] === 'typeattributeset' && Array.isArray(form[2]) && form[2].includes(name)).map(printCil),
    })) };
  });
  const result = { schema: 1, source: report.source, stockPolicyRun: process.env.POLICY_RUN_ID,
    addedTypes: candidate.addedTypes, renamedAttributes: candidate.renamedAttributes,
    selectedForms: candidate.selectedForms, uncoveredContextTypes, compiled,
    neverallowChecks, neverallowStatementsInStock, neverallowStatementsAdded, neverallowConflicts,
    neverallowConflictChecks: neverallowConflicts.length,
    conflictingCandidateAllows: new Set(neverallowConflicts.map(item => item.allow)).size,
    conflictProvenance, assemblyEligible: false,
    devicePolicyLoaded: false, runtimeValidated: false, installedInRom: false, readyToPackage: false };
  fs.writeFileSync(path.join(reports, 'policy-candidate.json'), JSON.stringify(result, null, 2));
  const summary = '# Donor-only policy candidate\n\n'
    + `Added donor-only types: ${candidate.addedTypes.length}; selected source statements: ${candidate.selectedForms}. Compile: ${compiled ? 'passed' : 'failed'}. Uncovered donor context types: ${uncoveredContextTypes.length}.\n\n`
    + `Compilation without -N: ${neverallowChecks.map(item => `${item.name} ${item.compiled ? 'passed' : 'failed'}`).join('; ')}. Conflict checks: ${neverallowConflicts.length}; distinct candidate allows: ${result.conflictingCandidateAllows}. Neverallow statements present: ${neverallowStatementsInStock} stock, ${neverallowStatementsAdded} added. These observations do not establish coverage of source neverallows omitted from release CIL.\n\n`
    + 'Only rules directly involving added donor types are copied. Generated attributes are renamed to prevent collisions; common vayu domains keep their stock rules. This is an unvalidated policy candidate, not a finished policy backport. No phone policy was loaded.\n';
  fs.writeFileSync(path.join(reports, 'summary.md'), summary);
  console.log(summary);
  fs.rmSync(source, { recursive: true, force: true });
  if (!compiled || uncoveredContextTypes.length) process.exitCode = 1;
} catch (error) {
  fs.writeFileSync(path.join(reports, 'error.txt'), error.stack ?? error.message);
  console.error(error.stack);
  process.exitCode = 1;
}
