import * as fs from 'node:fs';

const BLOCK = 4096;

export function planFullOta(text) {
  const lines = text.trim().split(/\r?\n/);
  const version = Number(lines[0]);
  if (![1, 2, 3, 4].includes(version)) throw new Error('Unsupported transfer-list version');
  const operations = [];
  let blocks = 0;
  let dataBytes = 0;
  for (const line of lines.slice(version === 1 ? 2 : 4)) {
    if (!line.trim()) continue;
    const [kind, encoded, extra] = line.trim().split(/\s+/);
    if (!['new', 'zero', 'erase'].includes(kind) || !encoded || extra) {
      throw new Error('Only full OTA new/zero/erase commands are supported');
    }
    const numbers = encoded.split(',').map(Number);
    if (numbers.shift() !== numbers.length || numbers.length < 2 || numbers.length % 2) {
      throw new Error('Invalid block range count');
    }
    for (let i = 0; i < numbers.length; i += 2) {
      const [start, end] = numbers.slice(i, i + 2);
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)
          || start < 0 || end <= start || end > 3 * 1024 * 1024) {
        throw new Error('Invalid block range or image larger than 12 GiB');
      }
      operations.push({ kind, start: start * BLOCK, end: end * BLOCK });
      blocks = Math.max(blocks, end);
      if (kind === 'new') dataBytes += (end - start) * BLOCK;
    }
  }
  if (!dataBytes) throw new Error('Transfer list has no new data');
  return { operations, imageBytes: blocks * BLOCK, dataBytes };
}

export async function reconstructStream(plan, source, destination) {
  const output = fs.openSync(destination, 'w');
  const zeros = Buffer.alloc(1024 * 1024);
  let operation = 0;
  let offset = 0;
  let consumed = 0;
  function write(buffer, begin, length, position) {
    let done = 0;
    while (done < length) {
      const written = fs.writeSync(output, buffer, begin + done, length - done, position + done);
      if (!written) throw new Error('Image write failed');
      done += written;
    }
  }
  function advanceZeros() {
    while (operation < plan.operations.length && plan.operations[operation].kind !== 'new') {
      const range = plan.operations[operation];
      for (let position = range.start; position < range.end; position += zeros.length) {
        write(zeros, 0, Math.min(zeros.length, range.end - position), position);
      }
      operation++;
      offset = 0;
    }
  }
  try {
    fs.ftruncateSync(output, plan.imageBytes);
    for await (const input of source) {
      const chunk = Buffer.isBuffer(input) ? input : Buffer.from(input);
      let cursor = 0;
      while (cursor < chunk.length) {
        advanceZeros();
        const range = plan.operations[operation];
        if (!range) throw new Error('OTA data has excess bytes');
        const length = Math.min(chunk.length - cursor, range.end - range.start - offset);
        write(chunk, cursor, length, range.start + offset);
        consumed += length;
        cursor += length;
        offset += length;
        if (range.start + offset === range.end) {
          operation++;
          offset = 0;
        }
      }
    }
    advanceZeros();
    if (operation !== plan.operations.length || consumed !== plan.dataBytes) {
      throw new Error('OTA data is truncated');
    }
  } finally {
    fs.closeSync(output);
  }
}
