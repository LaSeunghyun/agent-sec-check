export function lineNumberAt(text: string, index: number): number {
  let line = 1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function findLine(text: string, needle: string, fromIndex = 0): number {
  const idx = text.indexOf(needle, fromIndex);
  return idx === -1 ? 1 : lineNumberAt(text, idx);
}

export function lineStartIndex(text: string, line: number): number {
  if (line <= 1) return 0;
  let current = 1;
  let idx = 0;
  while (current < line) {
    const nl = text.indexOf('\n', idx);
    if (nl === -1) return text.length;
    idx = nl + 1;
    current += 1;
  }
  return idx;
}

export function findLineAfter(text: string, needle: string, afterLine: number): number {
  const from = lineStartIndex(text, afterLine);
  const idx = text.indexOf(needle, from);
  return idx === -1 ? afterLine : lineNumberAt(text, idx);
}

export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function toPosix(p: string): string {
  return p.split('\\').join('/');
}

export function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
