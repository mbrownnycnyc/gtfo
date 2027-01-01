// Sigma: parse a rule, test it on its samples, and render it for a detection engine. Rules and correlations
// compile to one small tree that the evaluator and the renderers all read, so they cannot drift apart.
// GTFO does not watch logs itself: the evaluator proves the logic before a rule is pushed to an engine.
// Everything that is not supported is refused when the rule is loaded.
import { parseRange, contains } from "../shared/net.ts";
import { parseYamlDocs, type Yaml } from "./yaml.ts";

export type Event = Record<string, unknown>;
export type Logsource = { category?: string; product?: string; service?: string };
export type Test =
  | { kind: "re"; source: string; flags: string; whole: boolean; glob?: string; n?: number }
  | { kind: "num"; cmp: "lt" | "lte" | "gt" | "gte"; n: number }
  | { kind: "cidr"; cidr: string }
  | { kind: "exists"; want: boolean }
  | { kind: "empty" };
export type Node =
  | { op: "and"; args: Node[] }
  | { op: "or"; args: Node[] }
  | { op: "not"; arg: Node }
  | { op: "field"; field: string; test: Test; rx?: RegExp };

export type BaseRule = { name: string; id: string; title: string; logsource: Logsource; tree: Node; raw: { [k: string]: Yaml } };
export type Correlation = {
  type: "event_count" | "value_count" | "temporal" | "temporal_ordered";
  rules: string[]; groupBy: string[]; spanMs: number; span: string; cmp: "gt" | "gte"; count: number; field?: string;
  raw: { [k: string]: Yaml };
};
export type SigmaDetection = {
  id: string; title: string; level: string; description: string; tags: string[]; falsepositives: string[]; references: string[];
  logsource: Logsource; base: BaseRule[]; correlation?: Correlation; fields: string[];
};

export class SigmaError extends Error {}
const bad = (why: string): never => { throw new SigmaError(why); };
const LEVELS = ["informational", "low", "medium", "high", "critical"];
/** Longer values are cut before a pattern sees them: log content is chosen by the client. */
export const MAX_VALUE = 2048;

const isMap = (v: unknown): v is { [k: string]: Yaml } => !!v && typeof v === "object" && !Array.isArray(v);
const asList = (v: Yaml | undefined): Yaml[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
const strs = (v: Yaml | undefined): string[] => asList(v).map(String);
const esc = (s: string): string => s.replace(/[\\^$.*+?()[\]{}|\/]/g, "\\$&");

// Sigma wildcards: * and ?. A backslash is literal unless it stands before *, ? or another backslash.
function wildcard(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && /[*?\\]/.test(s[i + 1] ?? "")) out += esc(s[++i]);
    else out += c === "*" ? "[\\s\\S]*" : c === "?" ? "[\\s\\S]" : esc(c);
  }
  return out;
}

// The same pattern for Elasticsearch's wildcard query, where a literal * ? \\ needs a backslash.
function toGlob(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && /[*?\\]/.test(s[i + 1] ?? "")) out += `\\${s[++i]}`;
    else out += c === "\\" ? "\\\\" : c;
  }
  return out;
}

export function fieldTest(field: string, mods: string[], v: Yaml): Node {
  const leaf = (test: Test): Node => ({
    op: "field", field, test, ...(test.kind === "re" ? { rx: new RegExp(test.whole ? `^(?:${test.source})$` : test.source, test.flags) } : {}),
  });
  const known = ["contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cased", "cidr", "exists", "lt", "lte", "gt", "gte"];
  const unknown = mods.find((m) => !known.includes(m));
  if (unknown) bad(`${field}: modifier '${unknown}' is not supported`);
  if (mods.includes("exists")) return leaf({ kind: "exists", want: v === true });
  if (v === null) return leaf({ kind: "empty" });
  if (isMap(v) || Array.isArray(v)) return bad(`${field}: expected a value`);
  const cmp = (["lt", "lte", "gt", "gte"] as const).find((c) => mods.includes(c));
  if (cmp) return typeof v === "number" ? leaf({ kind: "num", cmp, n: v }) : bad(`${field}: ${cmp} needs a number`);
  if (mods.includes("cidr")) return parseRange(String(v)) ? leaf({ kind: "cidr", cidr: String(v) }) : bad(`${field}: '${v}' is not an IPv4 range`);
  if (mods.includes("re")) {
    let source = String(v);
    let flags = ["i", "m", "s"].filter((f) => mods.includes(f)).join("");
    const inline = /^\(\?([ims]+)\)/.exec(source);
    if (inline) { source = source.slice(inline[0].length); flags = [...new Set(flags + inline[1])].join(""); }
    try { return leaf({ kind: "re", source, flags, whole: false }); } catch (e) { return bad(`${field}: ${(e as Error).message}`); }
  }
  const text = String(v);
  if (text === "" && !mods.some((m) => m !== "all" && m !== "cased")) return leaf({ kind: "empty" });
  const body = wildcard(text);
  const any = "[\\s\\S]*";
  const source = mods.includes("contains") ? any + body + any : mods.includes("startswith") ? body + any : mods.includes("endswith") ? any + body : body;
  const g = toGlob(text);
  const glob = mods.includes("contains") ? `*${g}*` : mods.includes("startswith") ? `${g}*` : mods.includes("endswith") ? `*${g}` : g;
  return leaf({ kind: "re", source, flags: mods.includes("cased") ? "" : "i", whole: true, glob, ...(typeof v === "number" && glob === text ? { n: v } : {}) });
}

function selection(name: string, v: Yaml): Node {
  if (Array.isArray(v)) {
    if (!v.length || !v.every(isMap)) return bad(`${name}: keyword search is not supported, name the fields`);
    return { op: "or", args: v.map((x) => selection(name, x)) };
  }
  if (!isMap(v) || !Object.keys(v).length) return bad(`${name}: empty or not a map`);
  return {
    op: "and",
    args: Object.entries(v).map(([k, val]) => {
      const [field, ...mods] = k.split("|");
      if (!field) bad(`${name}: a field name is missing`);
      const values = Array.isArray(val) ? val : [val];
      if (!values.length) bad(`${name}: ${field} has no values`);
      const args = values.map((x) => fieldTest(field, mods, x));
      return args.length === 1 ? args[0] : { op: mods.includes("all") ? "and" : "or", args } as Node;
    }),
  };
}

function condition(text: string, sel: Map<string, Node>): Node {
  const tok = text.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const used = new Set<string>();
  const many = (pattern: string): Node[] => {
    const rx = pattern === "them" ? /^(?!_)/ : new RegExp(`^${esc(pattern).replaceAll("\\*", ".*")}$`);
    const names = [...sel.keys()].filter((n) => rx.test(n));
    if (!names.length) bad(`condition: nothing matches '${pattern}'`);
    names.forEach((n) => used.add(n));
    return names.map((n) => sel.get(n)!);
  };
  const atom = (): Node => {
    const t = tok[i++];
    if (t === undefined) return bad("condition: ends too early");
    if (t === "(") {
      const e = or();
      if (tok[i++] !== ")") bad("condition: missing )");
      return e;
    }
    if (t.toLowerCase() === "not") return { op: "not", arg: atom() };
    if ((t === "1" || t.toLowerCase() === "any" || t.toLowerCase() === "all") && tok[i]?.toLowerCase() === "of") {
      i++;
      return { op: t.toLowerCase() === "all" ? "and" : "or", args: many(tok[i++] ?? "") };
    }
    const s = sel.get(t);
    if (!s) return bad(`condition: unknown selection '${t}'`);
    used.add(t);
    return s;
  };
  const chain = (word: "and" | "or", next: () => Node) => (): Node => {
    const args = [next()];
    while (tok[i]?.toLowerCase() === word) { i++; args.push(next()); }
    return args.length === 1 ? args[0] : { op: word, args };
  };
  const and = chain("and", atom);
  const or: () => Node = chain("or", and);
  const tree = or();
  if (i < tok.length) bad(`condition: unexpected '${tok[i]}'`);
  const idle = [...sel.keys()].find((n) => !used.has(n));
  if (idle) bad(`selection '${idle}' is never used by the condition`);
  return tree;
}

function fieldsOf(n: Node, out = new Set<string>()): Set<string> {
  if (n.op === "field") out.add(n.field);
  else if (n.op === "not") fieldsOf(n.arg, out);
  else n.args.forEach((a) => fieldsOf(a, out));
  return out;
}

const SPAN: Record<string, number> = { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 };

/** One file is one detection: a rule, or a correlation together with its base rules. */
export function parseSigma(text: string): SigmaDetection {
  const docs = parseYamlDocs(text);
  if (!docs.length || !docs.every(isMap)) bad("not a Sigma rule");
  const maps = docs as { [k: string]: Yaml }[];
  const corr = maps.filter((d) => d.correlation !== undefined);
  const plain = maps.filter((d) => d.correlation === undefined);
  if (corr.length > 1 || (!corr.length && plain.length !== 1)) bad("one detection per file: a rule, or one correlation with its base rules");

  const base = plain.map((d): BaseRule => {
    if (!isMap(d.detection)) return bad("detection is missing");
    const { condition: cond, ...sels } = d.detection;
    if (typeof cond !== "string") bad("one condition is required");
    const sel = new Map(Object.entries(sels).map(([k, v]) => [k, selection(k, v)]));
    const ls = isMap(d.logsource) ? d.logsource : bad("logsource is missing");
    const logsource: Logsource = {};
    for (const k of ["category", "product", "service"] as const) if (ls[k]) logsource[k] = String(ls[k]).toLowerCase();
    if (!Object.keys(logsource).length) bad("logsource needs a category, product or service");
    return { name: String(d.name ?? d.id ?? ""), id: String(d.id ?? ""), title: String(d.title ?? ""), logsource, tree: condition(String(cond), sel), raw: d };
  });

  const main = corr[0] ?? plain[0];
  const id = String(main.id ?? "");
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) bad("id must be a UUID");
  const title = String(main.title ?? "");
  if (!title || title.length > 200) bad("title is missing or too long");
  const level = String(main.level ?? "");
  if (!LEVELS.includes(level)) bad(`level must be one of ${LEVELS.join(", ")}`);

  let correlation: Correlation | undefined;
  const fields = new Set<string>();
  base.forEach((b) => fieldsOf(b.tree, fields));
  if (corr[0]) {
    const c = isMap(corr[0].correlation) ? corr[0].correlation : bad("correlation must be a map");
    const type = String(c.type) as Correlation["type"];
    if (!["event_count", "value_count", "temporal", "temporal_ordered"].includes(type)) bad(`correlation type '${type}' is not supported`);
    const rules = strs(c.rules);
    for (const r of rules) if (!base.some((b) => b.name === r || b.id === r)) bad(`correlation: no base rule '${r}' in this file`);
    if (!rules.length || rules.length !== base.length) bad("correlation: every base rule in the file must be used, and no other");
    const groupBy = strs(c["group-by"]);
    if (!groupBy.length) bad("correlation: group-by is required");
    const m = /^(\d+)([smhd])$/.exec(String(c.timespan));
    if (!m) return bad("correlation: timespan must look like 5m");
    const spanMs = Number(m[1]) * SPAN[m[2]];
    if (spanMs <= 0 || spanMs > 86_400_000) bad("correlation: timespan must be at most 1d");
    let cmp: "gt" | "gte" = "gte", count = base.length, field: string | undefined;
    if (type === "event_count" || type === "value_count") {
      const cond = isMap(c.condition) ? c.condition : bad("correlation: condition is required");
      const extra = Object.keys(cond).find((k) => !["gt", "gte", "field"].includes(k));
      if (extra) bad(`correlation: condition '${extra}' is not supported`);
      cmp = cond.gt !== undefined ? "gt" : "gte";
      count = Number(cond[cmp]);
      if (!Number.isInteger(count) || count < 1 || count > 10_000) bad("correlation: the count must be 1 to 10000");
      if (type === "value_count") {
        field = typeof cond.field === "string" ? cond.field : bad("correlation: value_count needs a field");
        fields.add(field!);
      }
    }
    groupBy.forEach((g) => fields.add(g));
    correlation = { type, rules, groupBy, spanMs, span: String(c.timespan), cmp, count, field, raw: corr[0] };
  }
  const src = JSON.stringify(base[0].logsource);
  if (base.some((b) => JSON.stringify(b.logsource) !== src)) bad("all rules in one file must use the same logsource");
  return {
    id, title, level, description: String(main.description ?? "").trim(), tags: strs(main.tags), falsepositives: strs(main.falsepositives),
    references: strs(main.references), logsource: base[0].logsource, base, correlation, fields: [...fields],
  };
}

// --- evaluation ---

export type FieldMap = Record<string, string>;

export function valueOf(e: Event, field: string, map?: FieldMap): unknown {
  const name = map && Object.hasOwn(map, field) ? map[field] : field;
  if (Object.hasOwn(e, name)) return e[name];
  let cur: unknown = e;
  for (const part of name.split(".")) {
    if (!cur || typeof cur !== "object" || !Object.hasOwn(cur, part)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

const textOf = (v: unknown): string => (typeof v === "string" ? v : typeof v === "object" ? JSON.stringify(v) : String(v)).slice(0, MAX_VALUE);

export function matches(n: Node, e: Event, map?: FieldMap): boolean {
  if (n.op === "and") return n.args.every((a) => matches(a, e, map));
  if (n.op === "or") return n.args.some((a) => matches(a, e, map));
  if (n.op === "not") return !matches(n.arg, e, map);
  const v = valueOf(e, n.field, map);
  const t = n.test;
  const missing = v === undefined || v === null;
  if (t.kind === "exists") return !missing === t.want;
  // An absent field is not the same as an empty one: a log without user agents must not match "no user agent".
  if (t.kind === "empty") return v === null || v === "";
  if (missing) return false;
  return (Array.isArray(v) ? v : [v]).some((x) => {
    if (t.kind === "re") return n.rx!.test(textOf(x));
    if (t.kind === "cidr") { const r = parseRange(String(x)); return !!r && contains(parseRange(t.cidr)!, r); }
    const num = typeof x === "number" ? x : Number(String(x).trim() || NaN);
    return t.cmp === "lt" ? num < t.n : t.cmp === "lte" ? num <= t.n : t.cmp === "gt" ? num > t.n : num >= t.n;
  });
}

export function timeOf(e: Event, fallback = Date.now()): number {
  for (const k of ["ts", "@timestamp", "timestamp", "time"]) {
    const v = e[k];
    const t = typeof v === "number" ? (v < 1e11 ? v * 1000 : v) : typeof v === "string" ? Date.parse(v) : NaN;
    if (Number.isFinite(t)) return t;
  }
  return fallback;
}

type Seen = { t: number; rule: string; value: string };
/** Runs a rule over sample events, in time order. True when it would have raised an alert. */
export function fires(d: SigmaDetection, events: Event[], map?: FieldMap): boolean {
  const c = d.correlation;
  if (!c) return events.some((e) => matches(d.base[0].tree, e, map));
  const groups = new Map<string, Seen[]>();
  for (const e of events) {
    const parts = c.groupBy.map((g) => valueOf(e, g, map));
    const value = c.field ? valueOf(e, c.field, map) : "";
    // Without the grouping field every client would be counted as one.
    if ([...parts, ...(c.field ? [value] : [])].some((p) => p === undefined || p === null || p === "")) continue;
    const key = JSON.stringify(parts.map(textOf));
    for (const b of d.base) {
      if (!matches(b.tree, e, map)) continue;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key)!.push({ t: timeOf(e, 0), rule: b.name, value: textOf(value) });
    }
  }
  const names = c.rules.map((r) => d.base.find((b) => b.name === r || b.id === r)!.name);
  for (const seen of groups.values()) {
    seen.sort((a, b) => a.t - b.t);
    for (let i = 0; i < seen.length; i++) {
      const win = seen.slice(i).filter((s) => s.t - seen[i].t <= c.spanMs);
      if (c.type === "temporal") { if (names.every((n) => win.some((s) => s.rule === n))) return true; continue; }
      if (c.type === "temporal_ordered") { let k = 0; for (const s of win) if (s.rule === names[k]) k++; if (k === names.length) return true; continue; }
      const n = c.type === "event_count" ? win.length : new Set(win.map((s) => s.value)).size;
      if (c.cmp === "gt" ? n > c.count : n >= c.count) return true;
    }
  }
  return false;
}

// --- Loki ---

const label = (f: string): string => f.replace(/[^A-Za-z0-9_]/g, "_").replace(/^(\d)/, "_$1");

const SEQUENCE = "this engine cannot express a sequence of different rules: run it as a hunt, or split it";
/** A correlation that one filter and one count per group can express. */
export const isCount = (d: SigmaDetection): boolean => !d.correlation || (d.base.length === 1 && /_count$/.test(d.correlation.type));
export const assertCount = (d: SigmaDetection): void => { if (!isCount(d)) bad(SEQUENCE); };

function logqlNode(n: Node, map: FieldMap | undefined, neg = false): string {
  if (n.op === "not") return logqlNode(n.arg, map, !neg);
  if (n.op !== "field") {
    const word = (n.op === "and") !== neg ? " and " : " or ";
    return `(${n.args.map((a) => logqlNode(a, map, neg)).join(word)})`;
  }
  const l = label(map && Object.hasOwn(map, n.field) ? map[n.field] : n.field);
  const t = n.test;
  if (t.kind === "empty") return bad(`${n.field}: Loki cannot tell an empty field from an absent one`);
  if (t.kind === "exists") return `${l}${t.want !== neg ? "!=" : "="}""`;
  if (t.kind === "cidr") return `${l}${neg ? "!=" : "="}ip("${t.cidr}")`;
  if (t.kind === "num") {
    const ops = { lt: ["<", ">="], lte: ["<=", ">"], gt: [">", "<="], gte: [">=", "<"] } as const;
    return `${l}${ops[t.cmp][neg ? 1 : 0]}${t.n}`;
  }
  if (/\(\?[=!<]|\\[1-9]/.test(t.source)) bad(`${n.field}: this pattern uses look-around or back-references, which Loki does not have`);
  // Label filters match the whole value.
  const body = t.whole ? t.source : `[\\s\\S]*(?:${t.source})[\\s\\S]*`;
  return `${l}${neg ? "!~" : "=~"}${JSON.stringify(`${t.flags ? `(?${t.flags})` : ""}${body.replaceAll("\\/", "/")}`)}`;
}

/** An alerting expression for the Loki ruler. Throws SigmaError when Loki cannot express the rule. */
export function toLogql(d: SigmaDetection, selector: string, group: string | undefined, map?: FieldMap, exclude: Node[] = []): string {
  const pipe = (b: BaseRule) => {
    const tree: Node = exclude.length ? { op: "and", args: [b.tree, ...exclude.map((x): Node => ({ op: "not", arg: x }))] } : b.tree;
    return `${selector} | json | ${logqlNode(tree, map)}`;
  };
  const name = (f: string) => label(map && Object.hasOwn(map, f) ? map[f] : f);
  const end = ` | __error__=""`;
  const c = d.correlation;
  if (!c) return `sum by (${group ? name(group) : ""}) (count_over_time(${pipe(d.base[0])}${end} [5m])) > 0`;
  assertCount(d);
  const by = c.groupBy.map(name);
  const present = [...by, ...(c.field ? [name(c.field)] : [])].map((l) => ` | ${l}!=""`).join("");
  const q = `count_over_time(${pipe(d.base[0])}${present}${end} [${c.span}])`;
  const op = c.cmp === "gt" ? ">" : ">=";
  return c.type === "event_count"
    ? `sum by (${by.join(", ")}) (${q}) ${op} ${c.count}`
    : `count by (${by.join(", ")}) (sum by (${[...new Set([...by, name(c.field!)])].join(", ")}) (${q})) ${op} ${c.count}`;
}

/** The rule as published, with GTFO's exclusions built in. JSON is valid YAML. */
export function toSigmaText(d: SigmaDetection, original: string, exclude: { field: string; cidr: boolean; value: string }[]): string {
  if (!exclude.length) return original.trim() + "\n";
  const docs = d.base.map((b) => {
    const det = { ...(b.raw.detection as { [k: string]: Yaml }) };
    exclude.forEach((x, i) => { det[`gtfo_exclusion_${i}`] = { [x.cidr ? `${x.field}|cidr` : x.field]: x.value }; });
    det.condition = `(${det.condition}) and not 1 of gtfo_exclusion_*`;
    return { ...b.raw, detection: det };
  });
  return [...docs, ...(d.correlation ? [d.correlation.raw] : [])].map((x) => JSON.stringify(x, null, 2)).join("\n---\n") + "\n";
}

// --- Elasticsearch ---

const CLASS: Record<string, string> = { d: "0-9", w: "A-Za-z0-9_", s: " \\t\\r\\n" };

// Lucene regular expressions match the whole value and have no anchors, \\b, \\d or groups with options.
function lucene(source: string, field: string): string {
  if (/\(\?(?!:)|\\[bBAZ1-9DWSpPkuxc]/.test(source)) bad(`${field}: this pattern uses something that Elasticsearch's regular expressions do not have`);
  let s = "";
  let inSet = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") {
      const n = source[++i];
      if (CLASS[n]) s += inSet ? CLASS[n].replaceAll("\\t", "\t").replaceAll("\\r", "\r").replaceAll("\\n", "\n") : `[${CLASS[n].replaceAll("\\t", "\t").replaceAll("\\r", "\r").replaceAll("\\n", "\n")}]`;
      else if (n === "r" || n === "n" || n === "t") s += { r: "\r", n: "\n", t: "\t" }[n];
      else s += `\\${n}`;
      continue;
    }
    if (c === "[") inSet = true;
    if (c === "]") inSet = false;
    if (c === "(" && source.startsWith("(?:", i)) { s += "("; i += 2; continue; }
    // Operators in Lucene that are plain characters in a normal pattern.
    s += !inSet && /[#@&<>~"]/.test(c) ? `\\${c}` : c;
  }
  let pre = ".*", post = ".*", m: RegExpExecArray | null;
  if (s.startsWith("^")) { s = s.slice(1); pre = ""; }
  else if ((m = /^\(\^\|(\[[^\]]*\]|[^()|]+)\)/.exec(s))) { s = s.slice(m[0].length); pre = `(.*${m[1]})?`; }
  if (/(^|[^\\])\$$/.test(s)) { s = s.slice(0, -1); post = ""; }
  else if ((m = /\(\$\|([^()]*)\)$/.exec(s))) { s = s.slice(0, -m[0].length); post = `((${m[1]}).*)?`; }
  if (/(^|[^\\[])\^|(^|[^\\])\$/.test(s.replace(/\[[^\]]*\]/g, "[]"))) bad(`${field}: Elasticsearch has no anchors inside a pattern`);
  return `${pre}(${s})${post}`;
}

export type Dsl = Record<string, unknown>;

export function toDsl(n: Node, map?: FieldMap): Dsl {
  if (n.op === "not") return { bool: { must_not: [toDsl(n.arg, map)] } };
  if (n.op === "and") return { bool: { filter: n.args.map((a) => toDsl(a, map)) } };
  if (n.op === "or") return { bool: { should: n.args.map((a) => toDsl(a, map)), minimum_should_match: 1 } };
  const f = fieldName(n.field, map);
  const t = n.test;
  if (t.kind === "exists") return t.want ? { exists: { field: f } } : { bool: { must_not: [{ exists: { field: f } }] } };
  if (t.kind === "empty") return { term: { [f]: "" } };
  if (t.kind === "num") return { range: { [f]: { [t.cmp]: t.n } } };
  if (t.kind === "cidr") return { term: { [f]: t.cidr } };
  const ci = t.flags.includes("i");
  if (t.n !== undefined) return { term: { [f]: t.n } }; // also right when the field is mapped as a number
  if (t.glob !== undefined) return { wildcard: { [f]: { value: t.glob, case_insensitive: ci } } };
  return { regexp: { [f]: { value: lucene(t.source, n.field), case_insensitive: ci, flags: "NONE" } } };
}

export const fieldName = (f: string, map?: FieldMap): string => (map && Object.hasOwn(map, f) ? map[f] : f);
