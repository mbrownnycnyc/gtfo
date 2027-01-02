// Deterministic L3-L7 invariant extractor (spec section 5.1 / Q6).
// Pulls lead-up + post-suspect history and extracts stable features.
import { parseRange } from "../shared/net.ts";
import type { TelemetryStore, TelemetryRecord } from "../telemetry/store.ts";

export type TlsFeatures = {
  ja3?: string;
  ja4?: string;
  jarm?: string;
};

export type HttpFeatures = {
  orderedHeaderNames: string[];
  missingBrowserHeaders: string[];
  uaFamilies: string[];
  cookiePatterns: string[];
  uriTemplates: string[];
};

export type BehaviorFeatures = {
  avgIntervalMs: number;
  intervalVariance: number;
  burstHashCount: number;
  errorRatio404: number;
  errorRatio401: number;
};

export type ExtractedProfile = {
  client: string;
  tls: TlsFeatures;
  http: HttpFeatures;
  behavior: BehaviorFeatures;
  indicators: string[];
  extractedAt: string;
  confidence: number;
};

const BROWSER_HEADERS = ["accept-language", "sec-ch-ua", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-dest"];

export type ProfileSelector = { client?: string; ja4?: string; tool?: string; campaign?: string };

// `who` selects the history by client, JA4, tool or campaign (all given fields must match).
export async function extractProfile(
  store: TelemetryStore,
  who: string | ProfileSelector,
  windowDays: number = 7,
): Promise<ExtractedProfile> {
  const now = Date.now();
  const since = new Date(now - windowDays * 86_400_000).toISOString();
  const until = new Date(now).toISOString();

  const sel: ProfileSelector = typeof who === "string" ? { client: who } : who;
  const client = sel.client ?? sel.ja4 ?? sel.tool ?? sel.campaign;
  if (!client) throw new Error("client, ja4, tool or campaign is required");
  // Benign samples are the replay corpus, not evidence.
  const { records: all } = await store.query({ since, until, ...sel, notComponent: "antex", limit: 10_000 });
  const records = all.filter((r) => r.stage !== "normal" && r.labels.antex_state !== "normal");

  const tls = extractTls(records);
  const http = extractHttp(records);
  const behavior = extractBehavior(records);
  const indicators = extractIndicators(records);

  const featureCount = (tls.ja3 ? 1 : 0) + (tls.ja4 ? 1 : 0) + http.orderedHeaderNames.length + indicators.length;
  const confidence = Math.min(1, featureCount / 10);

  return {
    client,
    tls,
    http,
    behavior,
    indicators,
    extractedAt: new Date().toISOString(),
    confidence,
  };
}

function extractTls(records: TelemetryRecord[]): TlsFeatures {
  const result: TlsFeatures = {};
  for (const rec of records) {
    const d = rec.data;
    if (d.ja3 && typeof d.ja3 === "string" && !result.ja3) result.ja3 = d.ja3;
    if (d.ja4 && typeof d.ja4 === "string" && !result.ja4) result.ja4 = d.ja4;
    if (d.jarm && typeof d.jarm === "string" && !result.jarm) result.jarm = d.jarm;
  }
  return result;
}

function extractHttp(records: TelemetryRecord[]): HttpFeatures {
  const headerSets = new Map<string, number>();
  const uaSet = new Set<string>();
  const uriSet = new Set<string>();
  const cookieSet = new Set<string>();
  const presentHeaders = new Set<string>();

  for (const rec of records) {
    const d = rec.data;
    if (Array.isArray(d.headerNames)) {
      for (const h of d.headerNames) {
        const hn = String(h).toLowerCase();
        headerSets.set(hn, (headerSets.get(hn) ?? 0) + 1);
        presentHeaders.add(hn);
      }
    }
    if (d.ua && typeof d.ua === "string") uaSet.add(d.ua);
    if (d.path && typeof d.path === "string") uriSet.add(d.path);
    if (d.cookieKeys && typeof d.cookieKeys === "string") cookieSet.add(d.cookieKeys);
  }

  const orderedHeaderNames = [...headerSets.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([name]) => name);

  const missingBrowserHeaders = BROWSER_HEADERS.filter((h) => !presentHeaders.has(h));

  return {
    orderedHeaderNames,
    missingBrowserHeaders,
    uaFamilies: [...uaSet],
    cookiePatterns: [...cookieSet],
    uriTemplates: [...uriSet],
  };
}

function extractBehavior(records: TelemetryRecord[]): BehaviorFeatures {
  if (records.length < 2) return { avgIntervalMs: 0, intervalVariance: 0, burstHashCount: 0, errorRatio404: 0, errorRatio401: 0 };

  const timestamps = records
    .map((r) => Date.parse(r.ts))
    .filter((t) => t > 0)
    .sort((a, b) => a - b);

  const intervals: number[] = [];
  for (let idx = 1; idx < timestamps.length; idx++) {
    intervals.push(timestamps[idx] - timestamps[idx - 1]);
  }

  const avgIntervalMs = intervals.length > 0 ? intervals.reduce((s, v) => s + v, 0) / intervals.length : 0;
  const variance = intervals.length > 1
    ? intervals.reduce((s, v) => s + (v - avgIntervalMs) ** 2, 0) / (intervals.length - 1)
    : 0;

  const hashes = new Set<string>();
  let count404 = 0;
  let count401 = 0;
  for (const rec of records) {
    const d = rec.data;
    if (d.payloadHash && typeof d.payloadHash === "string") hashes.add(d.payloadHash);
    if (d.status === 404) count404++;
    if (d.status === 401) count401++;
  }

  return {
    avgIntervalMs,
    intervalVariance: variance,
    burstHashCount: hashes.size,
    errorRatio404: records.length > 0 ? count404 / records.length : 0,
    errorRatio401: records.length > 0 ? count401 / records.length : 0,
  };
}

function extractIndicators(records: TelemetryRecord[]): string[] {
  const ips = new Set<string>();
  for (const rec of records) {
    for (const ip of [rec.client, rec.data.sourceIp]) if (typeof ip === "string" && parseRange(ip)) ips.add(ip);
  }
  return [...ips];
}
