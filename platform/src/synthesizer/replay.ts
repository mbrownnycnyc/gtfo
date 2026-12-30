// 0-Benign-FP shadow replay (spec section 5.3).
// Replays candidate profile against trailing N days of normal traffic.
// Any candidate matching >= 1 benign request is auto-tightened or rejected.
import type { TelemetryStore, TelemetryRecord } from "../telemetry/store.ts";
import type { ExtractedProfile } from "./extractor.ts";

export type ReplayResult = {
  candidateClient: string;
  benignWindowDays: number;
  totalBenignRecords: number;
  falsePositives: number;
  fpRecords: TelemetryRecord[];
  passed: boolean;
  tightenedFields?: string[];
  /** Why the replay did not pass. */
  reason?: string;
};

export async function shadowReplay(
  store: TelemetryStore,
  profile: ExtractedProfile,
  benignWindowDays: number = 14,
  minBenignRecords: number = 1,
): Promise<ReplayResult> {
  const now = Date.now();
  const since = new Date(now - benignWindowDays * 86_400_000).toISOString();
  const until = new Date(now).toISOString();

  const { records: benignRecords, truncated } = await store.query({ since, until, stage: "normal", limit: 50_000 });

  const fpRecords: TelemetryRecord[] = [];

  for (const rec of benignRecords) {
    if (matchesProfile(rec, profile)) {
      fpRecords.push(rec);
    }
  }

  const tightenedFields: string[] = [];
  if (fpRecords.length > 0) {
    if (profile.http.missingBrowserHeaders.length > 0) tightenedFields.push("missingBrowserHeaders");
    if (profile.tls.ja4) tightenedFields.push("ja4");
    if (profile.http.orderedHeaderNames.length > 0) tightenedFields.push("orderedHeaderNames");
  }

  // No false positive among no traffic proves nothing: the gate needs a benign history to replay against.
  const reason = fpRecords.length > 0
    ? `${fpRecords.length} benign request(s) match the candidate`
    : benignRecords.length < minBenignRecords
      ? `only ${benignRecords.length} benign record(s) in the last ${benignWindowDays} day(s), at least ${minBenignRecords} needed: ` +
        "send sampled normal traffic to POST /api/ingest/leadup with antex_state \"normal\""
      : truncated ? "the benign history is larger than one replay can read: shorten the window" : undefined;

  return {
    candidateClient: profile.client,
    benignWindowDays,
    totalBenignRecords: benignRecords.length,
    falsePositives: fpRecords.length,
    fpRecords: fpRecords.slice(0, 10),
    passed: !reason,
    reason,
    tightenedFields: tightenedFields.length > 0 ? tightenedFields : undefined,
  };
}

// True when any rule built from the profile (ruleExport.ts) would fire on this benign record.
function matchesProfile(record: TelemetryRecord, profile: ExtractedProfile): boolean {
  const d = record.data;

  if (profile.indicators.includes(record.client)) return true;
  if (profile.tls.ja4 && d.ja4 === profile.tls.ja4) return true;
  if (profile.tls.ja3 && d.ja3 === profile.tls.ja3) return true;

  if (profile.http.missingBrowserHeaders.length >= 3 && Array.isArray(d.headerNames)) {
    const headerNamesLc = (d.headerNames as unknown[]).map((h) => String(h).toLowerCase());
    if (profile.http.missingBrowserHeaders.every((h) => !headerNamesLc.includes(h))) return true;
  }

  // The exported rules match a User-Agent as a case-insensitive substring.
  if (typeof d.ua === "string") {
    const ua = d.ua.toLowerCase();
    if (profile.http.uaFamilies.some((f) => f.trim() !== "" && ua.includes(f.toLowerCase()))) return true;
  }
  return false;
}
