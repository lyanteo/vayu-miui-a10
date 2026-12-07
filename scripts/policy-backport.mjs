// Generate an inspectable candidate for donor-only types and their direct
// policy rules. Common vayu types retain their original Android 11 policy.
export function parseCil(text) {
  const tokens = text.match(/;[^\n]*|"(?:\\.|[^"\\])*"|[()]|[^\s();]+/g) ?? [];
  const forms = [];
  const stack = [];
  for (const token of tokens) {
    if (token.startsWith(';')) continue;
    if (token === '(') { const form = []; if (stack.length) stack.at(-1).push(form); else forms.push(form); stack.push(form); }
    else if (token === ')') { if (!stack.length) throw new Error('Unbalanced CIL close'); stack.pop(); }
    else { if (!stack.length) throw new Error('CIL atom outside form'); stack.at(-1).push(token); }
  }
  if (stack.length) throw new Error('Unterminated CIL form');
  return forms;
}

const print = value => Array.isArray(value) ? `(${value.map(print).join(' ')})` : value;
const atoms = value => Array.isArray(value) ? value.flatMap(atoms) : [value];

export function donorPolicyCandidate(donorText, stockTexts) {
  const donor = parseCil(donorText);
  const stock = stockTexts.flatMap(parseCil);
  const declared = new Set(stock.filter(form => ['type', 'typealias', 'typeattribute'].includes(form[0])).map(form => form[1]));
  const addedTypes = donor.filter(form => form[0] === 'type' && !declared.has(form[1])).map(form => form[1]);
  if (!addedTypes.length) throw new Error('No donor-only policy types found');
  const added = new Set(addedTypes);
  const selected = [];
  const renames = new Map();
  const attributes = new Map(donor.filter(form => form[0] === 'typeattribute').map(form => [form[1], form]));
  const memberships = new Map();
  for (const form of donor.filter(form => form[0] === 'typeattributeset')) {
    if (!memberships.has(form[1])) memberships.set(form[1], []);
    memberships.get(form[1]).push(form);
  }
  const requestedAttributes = new Set();
  const membershipMemo = new Map();
  function member(expression, type, active = new Set()) {
    if (Array.isArray(expression)) {
      const [operator, ...rest] = expression;
      if (operator === 'not') {
        if (rest.length !== 1) throw new Error('Invalid CIL not expression');
        return !member(rest[0], type, active);
      }
      if (operator === 'and') return rest.every(value => member(value, type, active));
      if (operator === 'or') return rest.some(value => member(value, type, active));
      if (operator === 'xor') return rest.filter(value => member(value, type, active)).length % 2 === 1;
      if (operator === 'all') return true;
      return expression.some(value => member(value, type, active));
    }
    if (expression === type) return true;
    if (!memberships.has(expression)) return false;
    const id = `${expression}:${type}`;
    if (membershipMemo.has(id)) return membershipMemo.get(id);
    if (active.has(id)) throw new Error(`Cyclic donor attribute definition: ${expression}`);
    const nested = new Set(active).add(id);
    const result = memberships.get(expression).some(form => member(form[2], type, nested));
    membershipMemo.set(id, result);
    return result;
  }
  function attribute(name) {
    if (!attributes.has(name)) return;
    if (declared.has(name) && !/^base_typeattr_/.test(name)) return;
    if (requestedAttributes.has(name)) return;
    requestedAttributes.add(name);
    renames.set(name, `vayu_a10_donor_${name}`);
    for (const form of memberships.get(name) ?? []) for (const atom of atoms(form[2])) attribute(atom);
  }
  for (const form of donor) {
    if (form[0] === 'type' && added.has(form[1])) selected.push(form);
    else if (form[0] === 'roletype' && added.has(form[2])) selected.push(form);
    else if (['allow', 'auditallow', 'dontaudit', 'allowx', 'typetransition', 'typechange', 'typemember', 'rangetransition'].includes(form[0])
      && atoms(form.slice(1)).some(atom => added.has(atom))) {
      selected.push(form);
      for (const atom of atoms(form.slice(1))) attribute(atom);
    }
  }
  // For named common attributes add only new donor members, never replace or
  // merge an unrelated generated attribute with the same numeric name.
  for (const [name, forms] of memberships) {
    if (!declared.has(name) || /^base_typeattr_/.test(name)) continue;
    const relevant = new Set(addedTypes.filter(type => forms.some(form => member(form[2], type))));
    if (!relevant.size) continue;
    selected.push(['typeattributeset', name, [...relevant]]);
  }
  for (const name of requestedAttributes) {
    selected.push(attributes.get(name));
    selected.push(...(memberships.get(name) ?? []));
  }
  const rename = value => Array.isArray(value) ? value.map(rename) : renames.get(value) ?? value;
  const lines = [...new Set(selected.map(form => print(rename(form))))];
  return { cil: '; Donor-only type/rule backport candidate; runtime behavior untested.\n' + lines.join('\n') + '\n',
    addedTypes, renamedAttributes: [...renames].map(([source, target]) => ({ source, target })),
    selectedForms: lines.length, runtimeValidated: false };
}
