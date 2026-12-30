// First-run setup wizard client (/api/setup/*). Separate from api.ts: runs before any session exists.
export type TelemetryChoice = "bundled_loki" | "external_loki" | "external_elastic" | "memory";

export type SetupState = {
  complete: boolean;
  loopback: boolean;
  admin: string | null;
  approver: string | null;
  roe: string[];
  defaults: {
    bundled_loki_url: string;
    antex_url: string;
    fence_mode: "two_speed" | "pure_mr";
  };
};

export type GtfoAnswers = {
  engagement: string;
  roe_ack: boolean;
  telemetry_mode: TelemetryChoice;
  telemetry_url: string;
  antex_url: string;
  antex_ingest_token: string;
  fence_mode: "two_speed" | "pure_mr";
  iac_backends: string[];
  allowlist_cidrs: string;
  management_cidrs: string;
  infra_ips: string;
  cdn_quarantine_asns: string;
  cdn_cidrs: string;
  fenceable_cidrs: string;
  max_fences_per_hour: number;
  max_mrs_per_hour: number;
  gitlab_url: string;
  gitlab_project_id: string;
  gitlab_target_branch: string;
  llm_annotate: boolean;
  litellm_url: string;
  litellm_model: string;
};

export type SetupPreview = {
  config_json: string;
  errors: string[];
  hash: string;
  telemetry_mode: TelemetryChoice;
  fence_mode: string;
};

export type SetupDone = {
  ok: boolean;
  hash: string;
  drafter: string;
  approver: string;
  telemetry_mode: string;
  fence_mode: string;
  next: string;
};

let token = "";
export const setSetupToken = (t: string) => { token = t.trim(); };

async function call<T>(path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = token ? { "x-setup-token": token } : {};
  if (body !== undefined) headers["content-type"] = "application/json";
  const r = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    credentials: "same-origin",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = (await r.json().catch(() => ({}))) as { error?: string };
  if (!r.ok) throw Object.assign(new Error(j.error ?? `HTTP ${r.status}`), { status: r.status });
  return j as T;
}

const payload = (a: GtfoAnswers) => ({
  engagement: a.engagement,
  roe_ack: a.roe_ack,
  telemetry_mode: a.telemetry_mode,
  telemetry_url: a.telemetry_url,
  antex_url: a.antex_url,
  antex_ingest_token: a.antex_ingest_token || undefined,
  fence_mode: a.fence_mode,
  iac_backends: a.iac_backends,
  allowlist_cidrs: a.allowlist_cidrs.split(/[\s,]+/).filter(Boolean),
  management_cidrs: a.management_cidrs.split(/[\s,]+/).filter(Boolean),
  infra_ips: a.infra_ips.split(/[\s,]+/).filter(Boolean),
  cdn_quarantine_asns: a.cdn_quarantine_asns.split(/[\s,]+/).filter(Boolean),
  cdn_cidrs: a.cdn_cidrs.split(/[\s,]+/).filter(Boolean),
  fenceable_cidrs: a.fenceable_cidrs.split(/[\s,]+/).filter(Boolean),
  max_fences_per_hour: Number(a.max_fences_per_hour),
  max_mrs_per_hour: Number(a.max_mrs_per_hour),
  gitlab_url: a.gitlab_url || undefined,
  gitlab_project_id: a.gitlab_project_id || undefined,
  gitlab_target_branch: a.gitlab_target_branch || "main",
  llm_annotate: a.llm_annotate,
  litellm_url: a.litellm_url || undefined,
  litellm_model: a.litellm_model || "local-default",
});

export const setupApi = {
  state: () => call<SetupState>("/api/setup/state"),
  admin: (username: string, password: string) => call("/api/setup/admin", { username, password }),
  approver: (username: string, password: string) => call("/api/setup/approver", { username, password }),
  preview: (a: GtfoAnswers) => call<SetupPreview>("/api/setup/preview", payload(a)),
  complete: (a: GtfoAnswers, confirm_hash: string) => call<SetupDone>("/api/setup/complete", { ...payload(a), confirm_hash }),
};
