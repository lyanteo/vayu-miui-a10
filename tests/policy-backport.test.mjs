import assert from 'node:assert/strict';
import test from 'node:test';
import { donorPolicyCandidate, parseCil } from '../scripts/policy-backport.mjs';

test('donor type candidate copies direct permissions and renames generated attributes without replacing common domains', () => {
  const donor = '(type old_service) (type shared) (typeattribute domain) (typeattributeset domain (old_service shared)) '
    + '(typeattribute base_typeattr_1) (typeattributeset base_typeattr_1 (shared)) '
    + '(allow old_service base_typeattr_1 (file (read))) (allow shared shared (file (write))) '
    + '(roletype r old_service)';
  const stock = '(type shared) (typeattribute domain) (typeattribute base_typeattr_1) (typeattributeset base_typeattr_1 (unrelated))';
  const result = donorPolicyCandidate(donor, [stock]);
  assert.deepEqual(result.addedTypes, ['old_service']);
  assert.match(result.cil, /allow old_service vayu_a10_donor_base_typeattr_1/);
  assert.match(result.cil, /typeattributeset domain \(old_service\)/);
  assert.doesNotMatch(result.cil, /allow shared shared/);
  assert.doesNotMatch(result.cil, /\(type shared\)/);
  assert.equal(parseCil(result.cil).length, result.selectedForms);
});

test('CIL parser retains quoted strings and rejects unbalanced source', () => {
  assert.deepEqual(parseCil('; comment\n (typetransition a b file "quoted value" c)'),
    [['typetransition', 'a', 'b', 'file', '"quoted value"', 'c']]);
  assert.throws(() => parseCil('(type a'), /Unterminated/);
  assert.throws(() => parseCil(')'), /Unbalanced/);
});

test('donor attribute expressions respect exclusions when adding new types to shared attributes', () => {
  const result = donorPolicyCandidate('(type old_a) (type old_b) (typeattribute clients) '
    + '(typeattributeset clients (and (old_a old_b) (not (old_b))))', ['(typeattribute clients)']);
  assert.match(result.cil, /typeattributeset clients \(old_a\)/);
  assert.doesNotMatch(result.cil, /typeattributeset clients \([^)]*old_b/);
});
