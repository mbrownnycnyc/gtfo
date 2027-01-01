// The part of YAML that Sigma rules use, and nothing else: block maps and lists, quoted and plain
// scalars, block scalars, one-line flow lists and maps, several documents. Anything else (anchors, tags,
// multi-line plain scalars, tabs, duplicate keys) is refused, never guessed: a rule that is read wrongly
// is a detection that silently does not work.

export type Yaml = string | number | boolean | null | Yaml[] | { [k: string]: Yaml };
type Line = { n: number; indent: number; text: string };

const KEY = /^((?:"(?:[^"\\]|\\.)*")|(?:'(?:[^']|'')*')|[^\s'"#&*!|>%@`{}\[\],:-][^:#]*?|[^\s'"#&*!|>%@`{}\[\],:][^:#\s]*):(?:\s+(.*))?$/;

export class YamlError extends Error {}

export function parseYamlDocs(text: string): Yaml[] {
  if (text.length > 512 * 1024) throw new YamlError("file is larger than 512 KiB");
  const docs: Yaml[] = [];
  let cur: string[] = [];
  let start = 1;
  const flush = (next: number) => {
    const doc = new Parser(cur, start).document();
    if (doc !== undefined) docs.push(doc);
    cur = [];
    start = next;
  };
  text.replace(/^\uFEFF/, "").split(/\r?\n/).forEach((l, i) => {
    if (/^---\s*(#.*)?$/.test(l)) flush(i + 2);
    else cur.push(l);
  });
  flush(0);
  return docs;
}

class Parser {
  private readonly raw: string[];
  private readonly first: number;
  private i = 0;
  constructor(raw: string[], first: number) { this.raw = raw; this.first = first; }

  private fail(why: string, n = this.first + this.i): never { throw new YamlError(`line ${n}: ${why}`); }

  /** The next line that is not blank or a comment. Does not consume it. */
  private peek(): Line | null {
    for (; this.i < this.raw.length; this.i++) {
      const l = this.raw[this.i];
      if (/^\s*(#.*)?$/.test(l)) continue;
      const indent = /^ */.exec(l)![0].length;
      if (l[indent] === "\t") this.fail("tab used for indentation");
      return { n: this.first + this.i, indent, text: stripComment(l.slice(indent)) };
    }
    return null;
  }

  document(): Yaml | undefined {
    const l = this.peek();
    if (!l) return undefined;
    const v = this.block(l.indent);
    const rest = this.peek();
    if (rest) this.fail("unexpected indentation", rest.n);
    return v;
  }

  private block(indent: number): Yaml {
    const l = this.peek()!;
    if (/^-(\s|$)/.test(l.text)) return this.list(indent);
    if (KEY.test(l.text)) return this.map(indent);
    this.i++;
    return scalar(l.text, (w) => this.fail(w, l.n));
  }

  private list(indent: number): Yaml[] {
    const out: Yaml[] = [];
    for (let l = this.peek(); l && l.indent === indent && /^-(\s|$)/.test(l.text); l = this.peek()) {
      const rest = l.text.slice(1);
      const body = rest.trimStart();
      if (!body) {
        this.i++;
        const next = this.peek();
        out.push(next && next.indent > indent ? this.block(next.indent) : null);
      } else if (!/^["'\[{]/.test(body) && KEY.test(body)) {
        // "- key: value": a map whose first line starts after the dash.
        const at = indent + 1 + (rest.length - body.length);
        this.raw[this.i] = " ".repeat(at) + body;
        out.push(this.map(at));
      } else {
        this.i++;
        out.push(this.value(body, indent, l.n));
      }
    }
    return out;
  }

  private map(indent: number): { [k: string]: Yaml } {
    const out: { [k: string]: Yaml } = Object.create(null);
    for (let l = this.peek(); l && l.indent === indent; l = this.peek()) {
      const m = KEY.exec(l.text);
      if (!m || /^-\s/.test(l.text)) break;
      const key = String(scalar(m[1], (w) => this.fail(w, l!.n), true));
      if (key in out) this.fail(`duplicate key ${key}`, l.n);
      this.i++;
      const inline = (m[2] ?? "").trim();
      if (inline) { out[key] = this.value(inline, indent, l.n); continue; }
      const next = this.peek();
      if (next && (next.indent > indent || (next.indent === indent && /^-(\s|$)/.test(next.text)))) out[key] = this.block(next.indent);
      else out[key] = null;
    }
    const after = this.peek();
    if (after && after.indent > indent) this.fail("unexpected indentation (multi-line plain text is not supported)", after.n);
    return out;
  }

  private value(text: string, indent: number, n: number): Yaml {
    const m = /^([|>])([+-]?)$/.exec(text);
    return m ? this.blockScalar(m[1], m[2], indent) : scalar(text, (w) => this.fail(w, n));
  }

  private blockScalar(style: string, chomp: string, parent: number): string {
    const lines: string[] = [];
    let indent = -1;
    for (; this.i < this.raw.length; this.i++) {
      const l = this.raw[this.i];
      if (!l.trim()) { lines.push(""); continue; }
      const at = /^ */.exec(l)![0].length;
      if (indent < 0) indent = at;
      if (at <= parent || at < indent) break;
      lines.push(l.slice(indent));
    }
    while (lines.length && !lines[lines.length - 1]) lines.pop();
    const text = style === "|" ? lines.join("\n") : lines.join("\n").replace(/([^\n])\n(?=[^\n ])/g, "$1 ");
    return chomp === "-" || !text ? text : `${text}\n`;
  }
}

// " #" starts a comment outside quotes.
function stripComment(s: string): string {
  let q = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (q === '"' && c === "\\") i++;
      else if (c === q) q = "";
    } else if ((c === '"' || c === "'") && (i === 0 || /[\s\[{,:]/.test(s[i - 1]))) q = c;
    else if (c === "#" && i > 0 && /\s/.test(s[i - 1])) return s.slice(0, i).trimEnd();
  }
  return s.trimEnd();
}

function scalar(t: string, fail: (why: string) => never, key = false): Yaml {
  if (t[0] === "'") {
    if (!/^'(?:[^']|'')*'$/.test(t)) fail("unfinished quoted text");
    return t.slice(1, -1).replaceAll("''", "'");
  }
  if (t[0] === '"') {
    if (!/^"(?:[^"\\]|\\.)*"$/.test(t)) fail("unfinished quoted text");
    try { return JSON.parse(t) as string; } catch { fail("unsupported escape in quoted text"); }
  }
  if (key) return t;
  if (t[0] === "[" || t[0] === "{") return flow(t, fail);
  if (/^[&*!%@`|>]/.test(t)) fail(`unsupported YAML: ${t.slice(0, 20)}`);
  if (/:(\s|$)/.test(t)) fail("plain text with a colon: put it in quotes");
  if (/^(null|~)$/i.test(t)) return null;
  if (/^(true|false)$/i.test(t)) return t.toLowerCase() === "true";
  if (/^-?(0|[1-9]\d*)(\.\d+)?$/.test(t) && Number.isSafeInteger(Math.trunc(Number(t)))) return Number(t);
  return t;
}

// One line, one level: [a, 'b'] or { a: b }.
function flow(t: string, fail: (why: string) => never): Yaml {
  const close = t[0] === "[" ? "]" : "}";
  if (!t.endsWith(close)) fail("a flow list or map must be on one line");
  const parts: string[] = [];
  let q = "", cur = "";
  for (let i = 1; i < t.length - 1; i++) {
    const c = t[i];
    if (q) {
      if (q === '"' && c === "\\") { cur += c + t[++i]; continue; }
      if (c === q) q = "";
    } else if (c === '"' || c === "'") q = c;
    else if (/[\[\]{}]/.test(c)) fail("nested flow lists are not supported");
    else if (c === ",") { parts.push(cur.trim()); cur = ""; continue; }
    cur += c;
  }
  if (q) fail("unfinished quoted text");
  if (cur.trim() || parts.length) parts.push(cur.trim());
  if (parts.some((p) => !p)) fail("empty item in a flow list");
  if (close === "]") return parts.map((p) => scalar(p, fail));
  const out: { [k: string]: Yaml } = Object.create(null);
  for (const p of parts) {
    const m = KEY.exec(p);
    if (!m) fail("a flow map needs key: value");
    out[String(scalar(m![1], fail, true))] = m![2] ? scalar(m![2].trim(), fail) : null;
  }
  return out;
}
