// FencePlanner: evaluates whether a fence is safe to create. Hard safety rails refuse
// automatic fencing when targets overlap protected infrastructure or shared CDN/cloud
// ASNs (spec 4.4). Refused fences escalate to manual approver review; a `hard` refusal
// cannot be approved there, only by changing the safety configuration.
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { contains, isAsn, isJa3, isJa4, overlaps, parseRange, type Range } from "../shared/net.ts";

const rangeSize = (r: Range): number => r.hi - r.lo + 1;

// Shared infrastructure that is never one attacker: carrier-grade NAT (RFC 6598) and
// link-local (RFC 3927). Fencing any of these takes out a crowd, so they join the
// management set and need an explicit fenceable marking before they can be blocked.
export const SHARED_INFRA_CIDRS = ["100.64.0.0/10", "169.254.0.0/16"];

export type SafetyConfig = {
  allowlistCidrs: string[];
  managementCidrs: string[];
  infraIps: string[];
  cdnQuarantineAsns: string[];
  /** Ranges inside managementCidrs that may be fenced (spec 4.4 "explicitly marked fenceable"). */
  fenceableCidrs?: string[];
  /** Prefixes of the quarantined ASNs. Without them every fence is downgraded: no address can be ruled out. */
  cdnCidrs?: string[];
  maxFencesPerHour: number;
  maxMrsPerHour: number;
  /** Cumulative blast-radius governor (spec 4.4): most active fences at once without an approver. */
  maxActiveFences?: number;
  /** Most IPv4 addresses that may be fenced at once without an approver (sum of active ranges). */
  maxFencedAddresses?: number;
};

// Blast-radius defaults, applied when a SafetyConfig omits them.
export const DEFAULT_MAX_ACTIVE_FENCES = 200;
export const DEFAULT_MAX_FENCED_ADDRESSES = 65536;

export type FenceEvaluation = {
  safe: boolean;
  mode: "l3_block" | "l7_scoped" | "rejected";
  reasons: string[];
  downgraded: boolean;
  /** The refusal cannot be overridden by an approver. */
  hard?: boolean;
};

// A wider indicator is not one attacker. The CI template applies the same limit.
export const MIN_PREFIX = 24;
const EVERYTHING = "0.0.0.0/0";

export function loadSafetyConfig(dataDir: string): SafetyConfig {
  const cfgPath = join(dataDir, "safety.json");
  const defaults: SafetyConfig = {
    allowlistCidrs: [],
    managementCidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", ...SHARED_INFRA_CIDRS],
    infraIps: [],
    cdnQuarantineAsns: [],
    fenceableCidrs: [],
    cdnCidrs: [],
    maxFencesPerHour: 20,
    maxMrsPerHour: 10,
    maxActiveFences: 200,
    maxFencedAddresses: 65536,
  };
  if (!existsSync(cfgPath)) return defaults;
  // A file that cannot be understood must not drop a protection: then every fence needs an approver.
  const closed = { managementCidrs: [EVERYTHING], fenceableCidrs: [] };
  try {
    const raw = JSON.parse(readFileSync(cfgPath, "utf8"));
    const list = (v: unknown, d: string[]): string[] => (Array.isArray(v) ? v.map(String) : d);
    const cfg = {
      allowlistCidrs: list(raw.allowlist_cidrs, defaults.allowlistCidrs),
      // Shared-infra ranges (CGNAT, link-local) are always protected, even if the operator
      // supplies their own management set -- fencing them is always a crowd-level outage.
      managementCidrs: Array.from(new Set([...list(raw.management_cidrs, defaults.managementCidrs), ...SHARED_INFRA_CIDRS])),
      infraIps: list(raw.infra_ips, defaults.infraIps),
      cdnQuarantineAsns: list(raw.cdn_quarantine_asns, defaults.cdnQuarantineAsns),
      fenceableCidrs: list(raw.fenceable_cidrs, []),
      cdnCidrs: list(raw.cdn_cidrs, []),
      maxFencesPerHour: Number(raw.max_fences_per_hour) || defaults.maxFencesPerHour,
      maxMrsPerHour: Number(raw.max_mrs_per_hour) || defaults.maxMrsPerHour,
      maxActiveFences: Number(raw.max_active_fences) || defaults.maxActiveFences,
      maxFencedAddresses: Number(raw.max_fenced_addresses) || defaults.maxFencedAddresses,
    };
    const all = [...cfg.allowlistCidrs, ...cfg.managementCidrs, ...cfg.infraIps, ...cfg.fenceableCidrs, ...cfg.cdnCidrs];
    return all.every((c) => parseRange(c) !== null) ? cfg : { ...cfg, ...closed };
  } catch { return { ...defaults, ...closed }; }
}

export class FencePlanner {
  readonly config: SafetyConfig;
  constructor(config: SafetyConfig) { this.config = config; }

  // Why a range may not be fenced, or null.
  private protectedBy(range: Range, ind: string): { reason: string; hard: boolean } | null {
    const hit = (list: string[]) => list.find((c) => { const r = parseRange(c); return r !== null && overlaps(range, r); });
    if (range.bits < MIN_PREFIX) return { reason: `${ind} is wider than /${MIN_PREFIX}`, hard: true };
    const allow = hit(this.config.allowlistCidrs);
    if (allow) return { reason: `${ind} overlaps allowlist CIDR ${allow}`, hard: true };
    const infra = hit(this.config.infraIps);
    if (infra) return { reason: `${ind} is protected infrastructure (${infra})`, hard: true };
    const mgmt = hit(this.config.managementCidrs);
    const fenceable = (this.config.fenceableCidrs ?? []).some((c) => { const r = parseRange(c); return r !== null && contains(r, range); });
    if (mgmt && !fenceable) return { reason: `${ind} overlaps management CIDR ${mgmt} -- requires explicit fenceable marking`, hard: false };
    return null;
  }

  // `approved`: an approver accepted the soft refusals (management overlap, breaker).
  evaluate(indicators: string[], fencesThisHour: number, mrsThisHour: number, approved = false, active?: { fences: number; addresses: number }): FenceEvaluation {
    const refuse = (reasons: string[], hard: boolean): FenceEvaluation => ({ safe: false, mode: "rejected", reasons, downgraded: false, hard });

    const hits: { reason: string; hard: boolean }[] = [];
    const ranges: Range[] = [];
    for (const ind of indicators) {
      const range = parseRange(ind);
      if (range) {
        ranges.push(range);
        const p = this.protectedBy(range, ind);
        if (p && (p.hard || !approved)) hits.push(p);
      } else if (!isJa4(ind) && !isJa3(ind) && !isAsn(ind)) {
        hits.push({ reason: `${JSON.stringify(ind.slice(0, 64))} is not an IPv4 address, CIDR, JA3/JA4 fingerprint or ASN`, hard: true });
      }
    }
    if (!indicators.length) hits.push({ reason: "no indicators", hard: true });
    if (hits.length) return refuse(hits.map((h) => h.reason), hits.some((h) => h.hard));

    if (!approved && fencesThisHour >= this.config.maxFencesPerHour) {
      return refuse([`circuit breaker: ${fencesThisHour} fences this hour (max ${this.config.maxFencesPerHour})`], false);
    }
    if (!approved && mrsThisHour >= this.config.maxMrsPerHour) {
      return refuse([`MR rate limit: ${mrsThisHour} MRs this hour (max ${this.config.maxMrsPerHour})`], false);
    }

    // Blast-radius governor (spec 4.4): a single verdict must not fence the whole estate. Caps the
    // concurrent fence count and the cumulative address space; both are approver-overridable.
    if (!approved && active) {
      const maxActive = this.config.maxActiveFences ?? DEFAULT_MAX_ACTIVE_FENCES;
      const maxAddresses = this.config.maxFencedAddresses ?? DEFAULT_MAX_FENCED_ADDRESSES;
      if (active.fences + 1 > maxActive) {
        return refuse([`blast radius: ${active.fences} active fences (max ${maxActive})`], false);
      }
      const newAddresses = ranges.reduce((n, r) => n + rangeSize(r), 0);
      if (active.addresses + newAddresses > maxAddresses) {
        return refuse([`blast radius: would fence ${active.addresses + newAddresses} addresses at once (max ${maxAddresses})`], false);
      }
    }

    const l7 = (reason: string): FenceEvaluation => ({ safe: true, mode: "l7_scoped", reasons: [reason], downgraded: true });
    if (!ranges.length) return l7("fingerprint only: no address to block");
    const cdn = this.config.cdnCidrs ?? [];
    if (cdn.length) {
      const shared = cdn.find((c) => { const r = parseRange(c); return r !== null && ranges.some((x) => overlaps(x, r)); });
      if (shared) return l7(`shared CDN/cloud range ${shared}: L7 scoped rule only`);
    } else if (this.config.cdnQuarantineAsns.length) {
      return l7("cdn_quarantine_asns is set without cdn_cidrs: a shared ASN cannot be ruled out, L7 scoped rule only");
    }
    return { safe: true, mode: "l3_block", reasons: [], downgraded: false };
  }

  evaluateForFeed(indicators: string[], approved = false): { allowed: string[]; blocked: string[]; reasons: string[] } {
    const allowed: string[] = [];
    const blocked: string[] = [];
    const reasons: string[] = [];
    for (const ind of indicators) {
      const range = parseRange(ind);
      const p = range ? this.protectedBy(range, ind) : { reason: `${ind}: not a valid IP/CIDR`, hard: true };
      if (p && (p.hard || !approved)) { blocked.push(ind); reasons.push(p.reason); }
      else allowed.push(ind);
    }
    return { allowed, blocked, reasons };
  }
}
