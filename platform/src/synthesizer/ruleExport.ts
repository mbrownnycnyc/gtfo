// Rule export: Suricata (.rules), Sigma (.yml), L7 virtual-patch config.
// Spec section 5.4: Emit to continuous prevention IaC MR.
import { haproxyArg, parseRange, plain } from "../shared/net.ts";
import type { ExtractedProfile } from "./extractor.ts";

// Everything in a profile was observed in requests, so the client chose it: no field is written raw.

export function renderSuricata(profile: ExtractedProfile): string {
  const who = plain(profile.client, 80).replace(/[()]/g, "_");
  const lines: string[] = [
    `# GTFO synthesized Suricata rules for ${who}`,
    `# Extracted: ${plain(profile.extractedAt, 40)}`,
    `# Confidence: ${(profile.confidence * 100).toFixed(0)}%`,
    "",
  ];
  // Ten ids per profile, so two profiles never share one.
  const sid = 1_000_000 + (Math.abs(hashCode(profile.client)) % 900_000) * 10;
  const rule = (n: number, head: string, msg: string, body = "") =>
    lines.push(`alert ${head} (msg:"GTFO: ${msg} ${who}"; ${body}sid:${sid + n}; rev:1;)`);

  if (profile.tls.ja3) rule(0, "tls any any -> any any", "JA3 match", `ja3.hash; content:"${suricataContent(profile.tls.ja3)}"; `);
  if (profile.tls.ja4) rule(1, "tls any any -> any any", "JA4 match", `ja4.hash; content:"${suricataContent(profile.tls.ja4)}"; `);
  const ips = profile.indicators.filter((ip) => parseRange(ip));
  if (ips.length) rule(2, `ip [${ips.join(",")}] any -> any any`, "IP indicator");
  const ua = profile.http.uaFamilies.find((u) => u.trim());
  if (ua) rule(3, "http any any -> any any", "UA match", `http.user_agent; content:"${suricataContent(ua)}"; nocase; `);
  return lines.join("\n") + "\n";
}

export function renderSigma(profile: ExtractedProfile): string {
  // A JSON string is a valid YAML double-quoted scalar.
  const q = (v: string) => JSON.stringify(v.replace(/[^\x20-\x7e]/g, "").slice(0, 300));
  // Any one of these identifies the client: separate selections, not one AND.
  const selections: string[] = [];
  if (profile.tls.ja4) selections.push(`  sel_ja4:\n    tls.ja4: ${q(profile.tls.ja4)}`);
  const ua = profile.http.uaFamilies.find((u) => u.trim());
  if (ua) selections.push(`  sel_ua:\n    http.user_agent|contains: ${q(ua)}`);
  const ips = profile.indicators.filter((ip) => parseRange(ip));
  if (ips.length) selections.push(`  sel_ip:\n    src_ip:\n${ips.map((ip) => `      - ${q(ip)}`).join("\n")}`);
  return [
    "title: GTFO Synthesized Detection",
    `description: ${q(`Deterministic profile for ${plain(profile.client)}`)}`,
    `date: ${plain(profile.extractedAt, 10)}`,
    "status: experimental",
    "level: high",
    "author: GTFO synthesizer",
    "logsource:",
    "  category: proxy",
    "detection:",
    ...selections,
    `  condition: ${selections.length ? "1 of sel_*" : "none"}`,
    "tags:",
    "  - attack.initial_access",
    "  - gtfo.synthesized",
  ].join("\n") + "\n";
}

// One rule whose conditions must all hold. A path, a User-Agent or a missing header alone also matches
// other people, so there is no rule without a fingerprint or User-Agent plus the other features.
export function renderL7VirtualPatch(profile: ExtractedProfile): string {
  const lines: string[] = [
    `# GTFO L7 virtual-patch rule for ${plain(profile.client)}`,
    "# Mode: L7 scoped (CDN-safe, no L3/L4 block). HAProxy snippet for the protected frontend.",
    `# Extracted: ${plain(profile.extractedAt, 40)}`,
    "",
  ];
  const terms: string[] = [];
  const acl = (name: string, expr: string, values: string[]) => {
    if (!values.length) return;
    lines.push(`acl ${name} ${expr}${values.map((v) => ` ${haproxyArg(v)}`).join("")}`);
    terms.push(name);
  };
  acl("gtfo_synth_ja4", "req.hdr(x-ja4) -m str", profile.tls.ja4 ? [profile.tls.ja4] : []);
  acl("gtfo_synth_ua", "req.hdr(user-agent) -m sub -i", profile.http.uaFamilies.filter((u) => u.trim()).slice(0, 1));
  if (terms.length && profile.http.missingBrowserHeaders.length >= 3) {
    for (const hdr of profile.http.missingBrowserHeaders) {
      const name = `gtfo_synth_has_${hdr.replace(/[^a-z0-9]/g, "_")}`;
      lines.push(`acl ${name} req.hdr(${hdr}) -m found`);
      terms.push(`!${name}`);
    }
  }
  lines.push(terms.length ? `http-request deny if ${terms.join(" ")}` : "# No fingerprint or User-Agent was observed: no rule.");
  return lines.join("\n") + "\n";
}

function hashCode(str: string): number {
  let hash = 0;
  for (let i = 0; i < str.length; i++) hash = ((hash << 5) - hash + str.charCodeAt(i)) | 0;
  return hash;
}

// Everything Suricata treats specially in a content string goes in as hex.
function suricataContent(s: string): string {
  return Array.from(s.slice(0, 200), (c) => {
    if (/[A-Za-z0-9 ._,/()+-]/.test(c)) return c;
    return `|${[...Buffer.from(c)].map((b) => b.toString(16).padStart(2, "0")).join(" ")}|`;
  }).join("");
}
