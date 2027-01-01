// GTFO console API client, MOCK fixtures, and polling hook.
import { useCallback, useEffect, useRef, useState } from "react";

type FetchOpts = { method?: string; body?: unknown };

async function request<T>(path: string, opts?: FetchOpts): Promise<T> {
  const resp = await fetch(path, {
    method: opts?.method ?? "GET",
    headers: opts?.body ? { "Content-Type": "application/json" } : undefined,
    body: opts?.body ? JSON.stringify(opts.body) : undefined,
  });
  if (!resp.ok) {
    const body = await resp.text();
    throw new Error(`${resp.status}: ${body}`);
  }
  return resp.json() as Promise<T>;
}

export type Role = "viewer" | "operator" | "approver" | "admin";
export type AuthStatusDto = {
  mode: string;
  setupNeeded: boolean;
  wizard?: boolean;
  tokenFile?: string | null;
  loopback: boolean;
  features: { mock: boolean };
  me: { username: string; role: Role } | null;
};
export type UserDto = { username: string; role: Role; created_at: string; created_by?: string };

export type OverviewDto = {
  watches: { total: number; watching: number; containing: number };
  fences: { active: number; expired: number; released: number };
  safety?: {
    allowlist_cidrs: number;
    management_cidrs: number;
    infra_ips: number;
    max_fences_per_hour: number;
    max_mrs_per_hour: number;
    fences_this_hour: number;
  };
  key_fingerprint: string;
};

export type WatchDto = {
  id: string; client: string; stage: string; antex_state: string;
  created_at: string; updated_at: string; leadup_count: number;
  fence_id: string | null;
};

export type FenceDto = {
  id: string; client: string; indicators: string[]; mode: string; enforcement?: string; stage: string;
  created_at: string; expires_at: string; released_at: string | null; released_by?: string | null;
  mr_iid: number | null; mr_branch: string | null; mr_url?: string | null;
  expiry_mr_iid?: number | null; expiry_mr_branch?: string | null;
  mr_error?: string;
  auto_merge?: string;
  approved_by?: string;
};

export type EventDto = {
  ts: string; event: string; component: string; client: string;
  stage?: string; fence_id?: string; mr_iid?: number; detail?: string;
};

export type SafetyConfigDto = {
  allowlistCidrs: string[];
  managementCidrs: string[];
  infraIps: string[];
  cdnQuarantineAsns: string[];
  maxFencesPerHour: number;
  maxMrsPerHour: number;
};

export type ReviewDto = {
  id: string;
  client: string;
  indicators: string[];
  antex_state: string;
  reasons: string[];
  hard: boolean;
  status: "pending" | "approved" | "rejected";
  signals: number;
  created_at: string;
  updated_at: string;
  decided_by: string | null;
};

export type SynthesizeBy = "client" | "ja4" | "tool" | "campaign";

export type CandidateDto = {
  candidateId: string;
  signedPayload: string;
  approved: boolean;
  createdBy?: string;
  approvedBy?: string;
  pushedToAntex?: boolean;
  antexCandidateId?: string;
  exportMrIid?: number;
  exportMrUrl?: string;
  llmAnnotation?: string;
  profile: {
    client: string;
    confidence: number;
    tls: { ja3?: string; ja4?: string; jarm?: string };
    http: { orderedHeaderNames: string[]; missingBrowserHeaders: string[]; uaFamilies: string[] };
    indicators: string[];
    extractedAt: string;
  };
  replay: {
    passed: boolean;
    falsePositives: number;
    totalBenignRecords: number;
    benignWindowDays: number;
    tightenedFields?: string[];
    reason?: string;
  };
  rules: { suricata: string; sigma: string; l7Patch: string };
};

export type ArchitectureReportDto = {
  name?: string;
  scope?: string;
  strongestSuggestion?: string;
  applicable?: { component: string; owner?: string; role?: string }[];
  excluded?: { component: string; reason: string }[];
  sensorGaps?: { id: string; severity: string; target?: string; recommendation: string }[];
  gtfoWiring?: { mode?: string; telemetryBackend?: string; signalSource?: string };
};

export type DetectionDto = {
  id: string; kind: "sigma" | "suricata"; pack: string; path: string; title: string; level: string;
  status: string; blockers: string[]; logsource: string; engine_note?: string; version: number;
  deployed?: { v: number; at: string; by: string; where: string; error?: string };
  running?: { state: string; detail?: string }; silent?: boolean;
  exclusions: { id: string; field: string; value: string; reason: string; by: string; expires_at: string }[];
  frameworks?: Record<string, string[]>;
  mr?: { iid: number; url: string }; imported_by: string; approved_by?: string;
  samples: { total: number; passed: number };
  backtest?: { scanned: number; days: number; by: string; hits: { group: string; count: number; last?: string; verdict?: { verdict: string; note: string; by: string } }[] };
};
export type DetectionDetailDto = { description?: string; falsepositives?: string[]; native?: string; native_note?: string; versions: { v: number; text: string; approval?: { by: string } }[] };
export type EngineConfigDto = { engine: string; url?: string; rules_dir?: string; sources: Record<string, unknown>[] };
export type CoverageDto = { logsource: string; rules: string[]; connected: boolean; events_24h: number | null; missing_fields: string[]; note?: string };
export type FrameworkDto = { id: string; name: string; edition: string; url: string; items: { id: string; title: string; rules: number; running: number }[] };
export type AlertDto = { rule_id: string; title: string; level: string; group: string; since: string };

export type TelemetryHealth = { ok: boolean; backend: string; detail?: string };

export const api = {
  authStatus: () => request<AuthStatusDto>("/api/auth/status"),
  authSetup: (username: string, password: string) =>
    request<{ ok: boolean }>("/api/auth/setup", { method: "POST", body: { username, password } }),
  authLogin: (username: string, password: string) =>
    request<{ username: string; role: Role }>("/api/auth/login", { method: "POST", body: { username, password } }),
  authLogout: () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  users: () => request<UserDto[]>("/api/users"),
  createUser: (username: string, password: string, role: Role) =>
    request<{ ok: boolean }>("/api/users", { method: "POST", body: { username, password, role } }),
  setUserRole: (username: string, role: Role) =>
    request<{ ok: boolean }>(`/api/users/${encodeURIComponent(username)}/role`, { method: "PUT", body: { role } }),
  deleteUser: (username: string) =>
    request<{ ok: boolean }>(`/api/users/${encodeURIComponent(username)}`, { method: "DELETE" }),

  overview: () => request<OverviewDto>("/api/overview"),
  watches: () => request<{ watches: WatchDto[] }>("/api/watches"),
  fences: () => request<{ fences: FenceDto[] }>("/api/fences"),
  events: () => request<{ events: EventDto[] }>("/api/events"),
  safety: () => request<{ config: SafetyConfigDto }>("/api/safety"),
  telemetryHealth: () => request<TelemetryHealth>("/api/telemetry/health"),
  releaseFence: (id: string) =>
    request<FenceDto>(`/api/fences/${encodeURIComponent(id)}/release`, { method: "POST", body: {} }),
  reviews: () => request<{ reviews: ReviewDto[] }>("/api/reviews"),
  decideReview: (id: string, decision: "approve" | "reject") =>
    request<{ review: ReviewDto }>(`/api/reviews/${encodeURIComponent(id)}/${decision}`, { method: "POST", body: {} }),

  profiles: () => request<{ candidates: CandidateDto[] }>("/api/profiles"),
  synthesize: (req: Partial<Record<SynthesizeBy, string>> & { windowDays: number; benignWindowDays: number; llmAnnotate: boolean }) =>
    request<{ candidate_id: string }>("/api/profiles/synthesize", { method: "POST", body: req }),
  pushAntex: (id: string) =>
    request<{ pushed: boolean; antexCandidateId?: string; reason?: string }>(`/api/profiles/${encodeURIComponent(id)}/push-antex`, { method: "POST", body: {} }),
  exportProfileMr: (id: string) =>
    request<{ exported: boolean; mr?: { iid: number; url: string }; reason?: string }>(`/api/profiles/${encodeURIComponent(id)}/export-mr`, { method: "POST", body: {} }),

  detections: () => request<{ engine: string; sources: unknown[]; rules: DetectionDto[] }>("/api/detections"),
  detection: (id: string) => request<DetectionDetailDto>(`/api/detections/${encodeURIComponent(id)}`),
  detectionCoverage: () => request<{ sources: CoverageDto[] }>("/api/detections/coverage"),
  detectionFrameworks: () => request<{ frameworks: FrameworkDto[] }>("/api/detections/frameworks"),
  detectionAlerts: () => request<{ alerts: AlertDto[] }>("/api/detections/alerts"),
  detectionAct: (id: string, act: string, body: unknown) => request<unknown>(`/api/detections/${encodeURIComponent(id)}/${act}`, { method: "POST", body }),
  endExclusion: (id: string, ex: string) => request<unknown>(`/api/detections/${encodeURIComponent(id)}/exclusions/${encodeURIComponent(ex)}`, { method: "DELETE" }),
  importPack: (pack: string, files: { path: string; content: string }[]) =>
    request<{ rules: { path: string; result: string; detail?: string }[] }>("/api/detections/import", { method: "POST", body: { pack, files, origin: "console" } }),
  setEngine: (cfg: unknown) => request<unknown>("/api/detections/engine", { method: "PUT", body: cfg }),

  architecture: () => request<{ report: ArchitectureReportDto | null }>("/api/architecture"),
};

// Mock data for MOCK mode.
const MOCK_OVERVIEW: OverviewDto = {
  watches: { total: 3, watching: 1, containing: 2 },
  fences: { active: 2, expired: 1, released: 0 },
  safety: { allowlist_cidrs: 1, management_cidrs: 3, infra_ips: 2, max_fences_per_hour: 20, max_mrs_per_hour: 10, fences_this_hour: 2 },
  key_fingerprint: "a1b2c3d4e5f6a7b8",
};

const MOCK_WATCHES: WatchDto[] = [
  { id: "w-001", client: "198.51.100.50", stage: "watch", antex_state: "suspect", created_at: "2026-12-13T10:00:00Z", updated_at: "2026-12-13T10:05:00Z", leadup_count: 23, fence_id: null },
  { id: "w-002", client: "198.51.100.51", stage: "contain", antex_state: "confirmed", created_at: "2026-12-13T09:30:00Z", updated_at: "2026-12-13T10:02:00Z", leadup_count: 47, fence_id: "f-001" },
  { id: "w-003", client: "203.0.113.14", stage: "contain", antex_state: "confirmed", created_at: "2026-12-13T08:15:00Z", updated_at: "2026-12-13T09:45:00Z", leadup_count: 12, fence_id: "f-002" },
];

let MOCK_FENCES: FenceDto[] = [
  { id: "f-001", client: "198.51.100.51", indicators: ["198.51.100.51"], mode: "two_speed", enforcement: "l3_block", stage: "active", created_at: "2026-12-13T10:02:00Z", expires_at: "2026-12-20T10:02:00Z", released_at: null, mr_iid: 42, mr_branch: "gtfo/fence-a1b2c3d4" },
  { id: "f-002", client: "203.0.113.14", indicators: ["203.0.113.14", "203.0.113.0/24"], mode: "two_speed", enforcement: "l3_block", stage: "active", created_at: "2026-12-13T09:45:00Z", expires_at: "2026-12-14T09:45:00Z", released_at: null, mr_iid: 43, mr_branch: "gtfo/fence-e5f6a7b8" },
  { id: "f-003", client: "203.0.113.5", indicators: ["203.0.113.5"], mode: "pure_mr", enforcement: "l3_block", stage: "expired", created_at: "2026-12-12T14:00:00Z", expires_at: "2026-12-13T14:00:00Z", released_at: null, mr_iid: 40, mr_branch: "gtfo/fence-c9d0e1f2", expiry_mr_iid: 41, expiry_mr_branch: "gtfo/expire-c9d0e1f2" },
];

const MOCK_EVENTS: EventDto[] = [
  { ts: "2026-12-13T10:05:00Z", event: "leadup_ingested", component: "ingest", client: "198.51.100.50", detail: "23 entries" },
  { ts: "2026-12-13T10:02:10Z", event: "fence_mr_opened", component: "fence", client: "198.51.100.51", fence_id: "f-001", mr_iid: 42, detail: "gtfo/fence-a1b2c3d4" },
  { ts: "2026-12-13T10:02:00Z", event: "fence_created", component: "fence", client: "198.51.100.51", fence_id: "f-001", stage: "contain", detail: "two_speed (l3_block)" },
  { ts: "2026-12-13T10:00:00Z", event: "watch_opened", component: "control", client: "198.51.100.50", stage: "watch", detail: "w-001" },
];

const MOCK_SAFETY: SafetyConfigDto = {
  allowlistCidrs: ["198.51.100.0/28"],
  managementCidrs: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
  infraIps: ["10.0.0.1", "10.0.0.53"],
  cdnQuarantineAsns: ["AS13335"],
  maxFencesPerHour: 20,
  maxMrsPerHour: 10,
};

let MOCK_PROFILES: CandidateDto[] = [
  {
    candidateId: "synth-demo-1",
    signedPayload: "demo-ed25519-sig",
    approved: false,
    createdBy: "demo-operator",
    llmAnnotation: "[LiteLLM advisory] Go TLS client lacking browser Sec-Fetch headers with high 404 probe density.",
    profile: {
      client: "198.51.100.51",
      confidence: 0.8,
      tls: { ja4: "t13d191200_002f,0035_0601", ja3: "cd08e31494f9531f560d64c695473da9" },
      http: { orderedHeaderNames: ["user-agent", "accept", "host"], missingBrowserHeaders: ["accept-language", "sec-ch-ua", "sec-fetch-mode"], uaFamilies: ["Go-http-client/2.0"] },
      indicators: ["198.51.100.51"],
      extractedAt: "2026-12-13T10:04:00Z",
    },
    replay: { passed: true, falsePositives: 0, totalBenignRecords: 1420, benignWindowDays: 14 },
    rules: {
      suricata: "alert tls any any -> any any (msg:\"GTFO: JA4 match 198.51.100.51\"; ja4.hash; content:\"t13d191200_002f,0035_0601\"; sid:1042002; rev:1;)\n",
      sigma: "title: GTFO Synthesized Detection\nlevel: high\nlogsource:\n  category: proxy\ndetection:\n  selection:\n    tls.ja4: \"t13d191200_002f,0035_0601\"\n  condition: selection\n",
      l7Patch: "acl gtfo_synth_ua hdr_sub(User-Agent) -i Go-http-client/2.0\nhttp-request deny if gtfo_synth_ua\n",
    },
  },
];

const MOCK_ARCH: ArchitectureReportDto = {
  name: "internal-element-lab",
  scope: "internal",
  strongestSuggestion: "Run Option B two-speed containment gated exclusively on ANTEX signals, bound to external Loki, with Cloudflare excluded on internal scope.",
  applicable: [
    { component: "antex_l7_inspection", owner: "ANTEX", role: "Primary HTTP L7 inspection and pre-suspect lead-up buffer" },
    { component: "pfsense", owner: "GTFO", role: "Signed URL-table alias + Terraform MR with auto-expiry" },
    { component: "loki", owner: "ANTEX + GTFO", role: "Shared ECS-aligned telemetry store" },
  ],
  excluded: [
    { component: "cloudflare", reason: "Internal scope: traffic does not traverse Cloudflare WAF or Tunnel." },
    { component: "artrekha_dns_corroboration", reason: "Internal RFC1918 domains do not resolve publicly." },
  ],
  sensorGaps: [
    { id: "gap-haproxy-ja3", severity: "high", target: "ANTEX + GTFO", recommendation: "Enable JA3/JA4 header injection in HAProxy (deploy/edge/haproxy-ja3.cfg)." },
    { id: "gap-suricata-feed", severity: "medium", target: "GTFO ingest", recommendation: "Deploy Suricata eve.json forwarder posting to GTFO /api/ingest/signals." },
  ],
  gtfoWiring: { mode: "two_speed", telemetryBackend: "loki", signalSource: "antex" },
};

const MOCK_DETECTIONS: DetectionDto[] = [
  { id: "mock-1", kind: "sigma", pack: "web-edge", path: "sigma/ua.yml", title: "Tool named in the user agent", level: "high", status: "deployed", blockers: [], logsource: "webserver", version: 2, deployed: { v: 2, at: "2026-12-13T10:00:00Z", by: "lee", where: "engine" }, running: { state: "ok" }, exclusions: [], imported_by: "dana", approved_by: "lee", samples: { total: 6, passed: 6 } },
  { id: "mock-2", kind: "sigma", pack: "web-edge", path: "sigma/fanout.yml", title: "One client, many errors", level: "medium", status: "draft", blockers: ["1 hit(s) without a verdict"], logsource: "webserver", version: 1, exclusions: [], imported_by: "dana", samples: { total: 4, passed: 4 }, backtest: { scanned: 48210, days: 14, by: "dana", hits: [{ group: "203.0.113.9", count: 3, last: "2026-12-13T09:12:00Z" }] } },
];

const MOCK_USERS: UserDto[] = [
  { username: "admin", role: "admin", created_at: "2026-12-13T08:00:00Z", created_by: "setup" },
  { username: "operator", role: "operator", created_at: "2026-12-13T08:05:00Z", created_by: "admin" },
  { username: "approver", role: "approver", created_at: "2026-12-13T08:06:00Z", created_by: "admin" },
];

let MOCK_REVIEWS: ReviewDto[] = [{
  id: "review-mock-1", client: "172.16.62.40", indicators: ["172.16.62.40"], antex_state: "confirmed",
  reasons: ["indicator 172.16.62.40 overlaps management CIDR 172.16.0.0/12"], hard: false, status: "pending", signals: 2,
  created_at: new Date().toISOString(), updated_at: new Date().toISOString(), decided_by: null,
}];

export function mockDecideReview(id: string, approve: boolean): void {
  MOCK_REVIEWS = MOCK_REVIEWS.map((v) => v.id === id ? { ...v, status: approve ? "approved" : "rejected", decided_by: "mock-approver" } : v);
}

let mockMode = false;
export function setMockMode(m: boolean): void { mockMode = m; }
export function isMockMode(): boolean { return mockMode; }

export function mockReleaseFence(id: string): void {
  MOCK_FENCES = MOCK_FENCES.map((f) => f.id === id ? { ...f, stage: "released", released_at: new Date().toISOString(), released_by: "mock-approver" } : f);
}

export function mockSynthesize(client: string, llmAnnotate: boolean): void {
  MOCK_PROFILES = [{
    candidateId: `synth-mock-${MOCK_PROFILES.length + 1}`,
    signedPayload: "mock-ed25519-sig",
    approved: false,
    createdBy: "mock-operator",
    llmAnnotation: llmAnnotate ? `[LiteLLM advisory] Mock summary for ${client}.` : undefined,
    profile: {
      client,
      confidence: 0.7,
      tls: { ja4: "t13d_mock_profile" },
      http: { orderedHeaderNames: ["host", "user-agent"], missingBrowserHeaders: ["accept-language", "sec-ch-ua", "sec-fetch-mode"], uaFamilies: ["custom-agent/1.0"] },
      indicators: [client],
      extractedAt: new Date().toISOString(),
    },
    replay: { passed: true, falsePositives: 0, totalBenignRecords: 500, benignWindowDays: 14 },
    rules: {
      suricata: `alert ip ${client} any -> any any (msg:"GTFO mock rule"; sid:1000999; rev:1;)\n`,
      sigma: `title: GTFO Mock Detection (${client})\nlevel: high\n`,
      l7Patch: `acl gtfo_mock src ${client}\nhttp-request deny if gtfo_mock\n`,
    },
  }, ...MOCK_PROFILES];
}

export function mockPushProfile(id: string): void {
  MOCK_PROFILES = MOCK_PROFILES.map((p) => p.candidateId === id ? { ...p, approved: true, approvedBy: "mock-approver", pushedToAntex: true, antexCandidateId: "V-mock-1" } : p);
}

export function usePoll<T>(fn: () => Promise<T>, interval: number, mockEnabled = mockMode): { data: T | null; error: string | null; refresh: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;

  const tick = useCallback(() => {
    if (mockEnabled || mockMode) {
      const mockFn = fnRef.current;
      if (mockFn === api.overview) setData(MOCK_OVERVIEW as unknown as T);
      else if (mockFn === api.watches) setData({ watches: MOCK_WATCHES } as unknown as T);
      else if (mockFn === api.fences) setData({ fences: MOCK_FENCES } as unknown as T);
      else if (mockFn === api.reviews) setData({ reviews: MOCK_REVIEWS } as unknown as T);
      else if (mockFn === api.events) setData({ events: MOCK_EVENTS } as unknown as T);
      else if (mockFn === api.safety) setData({ config: MOCK_SAFETY } as unknown as T);
      else if (mockFn === api.profiles) setData({ candidates: MOCK_PROFILES } as unknown as T);
      else if (mockFn === api.architecture) setData({ report: MOCK_ARCH } as unknown as T);
      else if (mockFn === api.detections) setData({ engine: "loki", sources: [], rules: MOCK_DETECTIONS } as unknown as T);
      else if (mockFn === api.detectionCoverage) setData({ sources: [{ logsource: "webserver", rules: ["mock-1", "mock-2"], connected: true, events_24h: 3444, missing_fields: [] }, { logsource: "process_creation / linux", rules: ["mock-3"], connected: false, events_24h: null, missing_fields: [], note: "these logs are not connected" }] } as unknown as T);
      else if (mockFn === api.detectionFrameworks) setData({ frameworks: [{ id: "cis", name: "CIS Critical Security Controls", edition: "v8.1", url: "https://www.cisecurity.org/controls", items: [{ id: "13.1", title: "Centralize Security Event Alerting", rules: 2, running: 1 }] }] } as unknown as T);
      else if (mockFn === api.detectionAlerts) setData({ alerts: [{ rule_id: "mock-1", title: "Tool named in the user agent", level: "high", group: "203.0.113.9", since: "2026-12-13T10:02:00Z" }] } as unknown as T);
      else if (mockFn === api.users) setData(MOCK_USERS as unknown as T);
      else if (mockFn === api.telemetryHealth) setData({ ok: true, backend: "memory", detail: "mock" } as unknown as T);
      setError(null);
      return;
    }
    fnRef.current()
      .then((d) => { setData(d); setError(null); })
      .catch((e) => setError((e as Error).message));
  }, [mockEnabled]);

  useEffect(() => {
    let alive = true;
    const run = () => { if (alive) tick(); };
    run();
    const id = setInterval(run, interval);
    return () => { alive = false; clearInterval(id); };
  }, [interval, tick]);

  return { data, error, refresh: tick };
}
