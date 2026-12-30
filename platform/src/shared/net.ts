// IPv4/CIDR range arithmetic and output quoting. Every indicator and every string that comes from a
// signal or from telemetry goes through here before it reaches a safety decision or a rendered file.

export type Range = { lo: number; hi: number; bits: number };

// Strict: 0-255 octets, no leading zeros (inet_aton reads "010" as octal), prefix 0-32.
export function parseRange(value: string): Range | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(value.trim());
  if (!m) return null;
  let n = 0;
  for (const o of m.slice(1, 5)) {
    if ((o.length > 1 && o[0] === "0") || Number(o) > 255) return null;
    n = n * 256 + Number(o);
  }
  const bits = m[5] === undefined ? 32 : Number(m[5]);
  if (bits > 32) return null;
  const size = 2 ** (32 - bits);
  const lo = Math.floor(n / size) * size;
  return { lo, hi: lo + size - 1, bits };
}

export const overlaps = (a: Range, b: Range): boolean => a.lo <= b.hi && b.lo <= a.hi;
export const contains = (outer: Range, inner: Range): boolean => outer.lo <= inner.lo && outer.hi >= inner.hi;

function rangeText(r: Range): string {
  const ip = [24, 16, 8, 0].map((s) => Math.floor(r.lo / 2 ** s) % 256).join(".");
  return r.bits === 32 ? ip : `${ip}/${r.bits}`;
}

// Sorted, de-duplicated, and without entries that a wider entry already covers: an nftables
// interval set without auto-merge refuses overlapping elements.
export function mergeRanges(entries: string[]): string[] {
  const ranges = entries.map(parseRange).filter((r): r is Range => r !== null)
    .sort((a, b) => a.lo - b.lo || a.bits - b.bits);
  const out: Range[] = [];
  for (const r of ranges) if (!out.length || !contains(out[out.length - 1], r)) out.push(r);
  return out.map(rangeText);
}

export const isJa4 = (v: string): boolean => /^[tqd][0-9a-z]{2,12}_[0-9A-Za-z_,.-]{1,200}$/.test(v);
// G3: containment keys beyond IP. JA3 is a 32-hex MD5; ASN is "AS" + digits. Both are
// fingerprint-only keys that cannot be L3-blocked, so they drive an L7-scoped rule.
export const isJa3 = (v: string): boolean => /^[0-9a-f]{32}$/i.test(v);
export const isAsn = (v: string): boolean => /^AS\d{1,10}$/i.test(v);

// One line of plain text for comments and descriptions.
export function plain(v: unknown, max = 120): string {
  return String(v ?? "").replace(/[^A-Za-z0-9 ._:/@,+()-]/g, "_").slice(0, max);
}

const printable = (v: string, max: number): string => v.replace(/[^\x20-\x7e]/g, "").slice(0, max);

// A quoted HCL string: no interpolation, no template directive.
export function hcl(v: string, max = 300): string {
  const s = printable(v, max).replaceAll("\\", "\\\\").replaceAll('"', '\\"');
  return '"' + s.replace(/[$%](?=\{)/g, (c) => c + c) + '"';
}

// A double-quoted HAProxy argument: backslash, quote and dollar are special.
export function haproxyArg(v: string, max = 300): string {
  return '"' + printable(v, max).replace(/[\\"$]/g, (c) => "\\" + c) + '"';
}
