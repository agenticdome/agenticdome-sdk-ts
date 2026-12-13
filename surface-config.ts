import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';

const maxConfigBytes = 65_536;
const surfacesTable = /^\[\s*(?:surfaces|'surfaces'|"surfaces")\s*\]$/;
const surfaceSetting = /^(input|model_call|tool_call|tool_result|handoff|retrieval|output|'input'|'model_call'|'tool_call'|'tool_result'|'handoff'|'retrieval'|'output'|"input"|"model_call"|"tool_call"|"tool_result"|"handoff"|"retrieval"|"output")\s*=\s*(.*)$/;
const knownSurfaces = ['input', 'model_call', 'tool_call', 'tool_result', 'handoff', 'retrieval', 'output'] as const;

export type Surface = typeof knownSurfaces[number];

// Recognize the documented [surfaces] table only at TOML statement
// boundaries. Table-looking text inside strings, arrays and comments is data.
function statements(source: string): string[] | undefined {
  const lines: string[] = [];
  const brackets: string[] = [];
  let line = '';
  let quote = '';
  let comment = false;

  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    if (quote) {
      if (char === '\n' && quote.length === 1) return undefined;
      if (char === '\\' && quote[0] === '"') {
        if (index + 1 === source.length || (quote.length === 1 && source[index + 1] === '\n')) return undefined;
        line += char + source[++index];
      } else if (source.startsWith(quote, index)) {
        line += quote;
        index += quote.length - 1;
        // TOML allows up to two quote characters immediately before a
        // multiline delimiter. They remain part of the quoted value.
        if (quote.length === 3) {
          for (let extra = 0; extra < 2 && source[index + 1] === quote[0]; extra++) line += source[++index];
        }
        quote = '';
      } else {
        line += char;
      }
      continue;
    }
    if (char === '\n') {
      comment = false;
      if (brackets.length) line += char;
      else {
        if (line.trim()) lines.push(line.trim());
        line = '';
      }
      continue;
    }
    if (comment || char === '#') {
      comment = true;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = source.startsWith(char.repeat(3), index) ? char.repeat(3) : char;
      line += quote;
      index += quote.length - 1;
      continue;
    }
    if (char === '[' || char === '{') brackets.push(char === '[' ? ']' : '}');
    if ((char === ']' || char === '}') && brackets.pop() !== char) return undefined;
    line += char;
  }
  if (quote || brackets.length) return undefined;
  if (line.trim()) lines.push(line.trim());
  return lines;
}

function configuredTomlSurfaces(source: string): Set<Surface> | undefined {
  const config = statements(source);
  if (!config) return undefined;

  let inSurfaces = false;
  let foundSurfaces = false;
  const values = new Map<Surface, boolean>();
  for (const line of config) {
    if (line.startsWith('[')) {
      inSurfaces = surfacesTable.test(line);
      if (inSurfaces && foundSurfaces) return undefined;
      foundSurfaces ||= inSurfaces;
    } else if (inSurfaces) {
      const entry = surfaceSetting.exec(line);
      if (!entry) continue;
      const surface = entry[1].replace(/^['"]|['"]$/g, '') as Surface;
      if (values.has(surface) || !['true', 'false'].includes(entry[2])) return undefined;
      values.set(surface, entry[2] === 'true');
    }
  }
  const selected = new Set<Surface>(knownSurfaces);
  for (const [surface, enabled] of values) {
    if (!enabled) selected.delete(surface);
  }
  return selected;
}

export function toolCallEnabled(root = process.cwd()): boolean {
  return enabledSurfaces(root).has('tool_call');
}

export function enabledSurfaces(root = process.cwd()): Set<Surface> {
  const configured = process.env.AGENTICDOME_SURFACES;
  if (configured !== undefined) {
    const selected = new Set<Surface>();
    for (const name of configured.split(',')) {
      const surface = name.trim().toLowerCase();
      if ((knownSurfaces as readonly string[]).includes(surface)) selected.add(surface as Surface);
    }
    return selected;
  }
  try {
    const file = openSync(join(root, 'agenticdome.toml'), constants.O_RDONLY | constants.O_NONBLOCK);
    try {
      const selected = new Set<Surface>(knownSurfaces);
      if (!fstatSync(file).isFile()) return selected;
      const buffer = Buffer.alloc(maxConfigBytes + 1);
      let offset = 0;
      while (offset < buffer.length) {
        const bytes = readSync(file, buffer, offset, buffer.length - offset, null);
        if (!bytes) break;
        offset += bytes;
      }
      if (offset > maxConfigBytes) return selected;
      return configuredTomlSurfaces(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, offset))) ?? selected;
    } finally {
      closeSync(file);
    }
  } catch {
    return new Set<Surface>(knownSurfaces);
  }
}
