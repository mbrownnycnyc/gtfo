// First-run setup wizard logic (no HTTP): validates operator answers, selects telemetry
// backend (bundled Loki, external Loki, external Elastic, or in-memory), renders runtime
// config + safety.json, and mirrors ANTEX/ARTREKHA two-person onboarding.
import { createHash } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { AuthError } from "./accounts.ts";
import { parseRange } from "../shared/net.ts";

export type TelemetryChoice = "bundled_loki" | "external_loki" | "external_elastic" | "memory";

export type GtfoSetupConfig = {
  engagement: string;
  roe_ack: boolean;
  telemetry_mode: TelemetryChoice;
  telemetry_url: string;
  antex_url: string;
  antex_ingest_token?: string;
  fence_mode: "two_speed" | "pure_mr";
  iac_backends: string[];
  allowlist_cidrs: string[];
  management_cidrs: string[];
  infra_ips: string[];
  cdn_quarantine_asns: string[];
  cdn_cidrs: string[];
  fenceable_cidrs: string[];
  max_fences_per_hour: number;
  max_mrs_per_hour: number;
  max_active_fences: number;
  max_fenced_addresses: number;
  gitlab_url?: string;
  gitlab_project_id?: string;
  gitlab_target_branch?: string;
  llm_annotate: boolean;
  litellm_url?: string;
  litellm_model?: string;
};

export const GTFO_ROE_RULES = [
  "Never inline: GTFO never sits in the live client-to-origin request path.",
  "ANTEX-signaled only: ANTEX owns client classification; GTFO opens watches and fences strictly on ANTEX signals or relays external sensors back to ANTEX.",
  "Architecture-aware scope: GTFO activates only containment targets applicable to the environment scope and telemetry backend.",
  "Zero-drift GitOps + safety rails: Option B fast TTL feeds and GitLab MRs refuse protected allowlist, management, and infrastructure CIDRs.",
  "Two-person and 0-FP gates: Synthesized profiles must pass zero-false-positive shadow replay and two-person signing before entering ANTEX.",
];

const VALID_TELEMETRY: readonly TelemetryChoice[] = ["bundled_loki", "external_loki", "external_elastic", "memory"];
const VALID_BACKENDS = ["pfsense", "nftables", "haproxy", "cloudflare"];
const CIDR = { test: (c: string) => c.includes("/") && parseRange(c) !== null };
const IP = { test: (c: string) => !c.includes("/") && parseRange(c) !== null };

const bad = (m: string): never => { throw new AuthError(400, m); };
const str = (v: unknown, max = 300): string => String(v ?? "").trim().slice(0, max);

function list(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => str(x, 128)).filter(Boolean);
  return String(v ?? "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
}

function checkUrl(raw: string, field: string): string {
  try {
    const u = new URL(raw);
    if (!/^https?:$/.test(u.protocol)) throw new Error("scheme");
    return raw.replace(/\/+$/, "");
  } catch {
    return bad(`${field} must be an http(s) URL`);
  }
}

export function writeAtomic(path: string, data: string, mode = 0o644): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path + ".tmp", data, { mode });
  renameSync(path + ".tmp", path);
}

export function parseGtfoSetup(
  b: Record<string, unknown>,
  defaults: { bundledLokiUrl: string },
): GtfoSetupConfig {
  const engagement = str(b.engagement, 64).toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{1,63}$/.test(engagement)) {
    bad("engagement: 2-64 chars, lowercase letters, digits, . _ -");
  }

  const telemetry_mode = str(b.telemetry_mode || "bundled_loki", 32) as TelemetryChoice;
  if (!VALID_TELEMETRY.includes(telemetry_mode)) {
    bad(`telemetry_mode must be one of ${VALID_TELEMETRY.join("|")}`);
  }

  let telemetry_url = "";
  if (telemetry_mode === "bundled_loki") {
    telemetry_url = checkUrl(defaults.bundledLokiUrl || "http://loki:3100", "bundled_loki_url");
  } else if (telemetry_mode === "external_loki" || telemetry_mode === "external_elastic") {
    const rawUrl = str(b.telemetry_url, 300);
    if (!rawUrl) bad(`telemetry_url is required when telemetry_mode is ${telemetry_mode}`);
    telemetry_url = checkUrl(rawUrl, "telemetry_url");
  }

  const rawAntexUrl = str(b.antex_url, 300);
  const antex_url = rawAntexUrl ? checkUrl(rawAntexUrl, "antex_url") : "";
  const antex_ingest_token = str(b.antex_ingest_token, 500) || undefined;
  if (antex_ingest_token && antex_ingest_token.length < 16) {
    bad("antex_ingest_token must be at least 16 characters when provided");
  }

  const fence_mode = b.fence_mode === "pure_mr" ? "pure_mr" : "two_speed";
  const iac_backends = list(b.iac_backends?.toString().length ? b.iac_backends : ["pfsense", "nftables"]);
  if (!iac_backends.length) bad("select at least one IaC backend");
  for (const bk of iac_backends) {
    if (!VALID_BACKENDS.includes(bk)) bad(`unknown IaC backend: ${bk}`);
  }

  const allowlist_cidrs = list(b.allowlist_cidrs);
  for (const c of allowlist_cidrs) if (!CIDR.test(c)) bad(`allowlist_cidrs: invalid IPv4 CIDR ${c}`);

  const management_cidrs = b.management_cidrs !== undefined
    ? list(b.management_cidrs)
    : ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];
  for (const c of management_cidrs) if (!CIDR.test(c)) bad(`management_cidrs: invalid IPv4 CIDR ${c}`);

  const infra_ips = list(b.infra_ips);
  for (const ip of infra_ips) {
    if (!IP.test(ip) && !CIDR.test(ip)) bad(`infra_ips: invalid IP or CIDR ${ip}`);
  }

  const cdn_quarantine_asns = list(b.cdn_quarantine_asns).map((a) => a.toUpperCase());

  const cdn_cidrs = list(b.cdn_cidrs);
  for (const c of cdn_cidrs) if (!CIDR.test(c)) bad(`cdn_cidrs: invalid IPv4 CIDR ${c}`);
  const fenceable_cidrs = list(b.fenceable_cidrs);
  for (const c of fenceable_cidrs) if (!CIDR.test(c)) bad(`fenceable_cidrs: invalid IPv4 CIDR ${c}`);

  const max_fences_per_hour = Number(b.max_fences_per_hour ?? 20);
  const max_mrs_per_hour = Number(b.max_mrs_per_hour ?? 10);
  if (!Number.isInteger(max_fences_per_hour) || max_fences_per_hour < 1 || max_fences_per_hour > 1000) {
    bad("max_fences_per_hour must be an integer between 1 and 1000");
  }
  if (!Number.isInteger(max_mrs_per_hour) || max_mrs_per_hour < 1 || max_mrs_per_hour > 500) {
    bad("max_mrs_per_hour must be an integer between 1 and 500");
  }
  const max_active_fences = Number(b.max_active_fences ?? 200);
  const max_fenced_addresses = Number(b.max_fenced_addresses ?? 65536);
  if (!Number.isInteger(max_active_fences) || max_active_fences < 1 || max_active_fences > 100000) {
    bad("max_active_fences must be an integer between 1 and 100000");
  }
  if (!Number.isInteger(max_fenced_addresses) || max_fenced_addresses < 256 || max_fenced_addresses > 4294967296) {
    bad("max_fenced_addresses must be an integer between 256 and 4294967296");
  }

  const rawGitlabUrl = str(b.gitlab_url, 300);
  const gitlab_url = rawGitlabUrl ? checkUrl(rawGitlabUrl, "gitlab_url") : undefined;
  const gitlab_project_id = str(b.gitlab_project_id, 200) || undefined;
  const gitlab_target_branch = str(b.gitlab_target_branch || "main", 64) || "main";

  const llm_annotate = b.llm_annotate === true;
  const rawLlmUrl = str(b.litellm_url, 300);
  const litellm_url = rawLlmUrl ? checkUrl(rawLlmUrl, "litellm_url") : undefined;
  const litellm_model = str(b.litellm_model || "local-default", 128) || "local-default";

  return {
    engagement,
    roe_ack: b.roe_ack === true,
    telemetry_mode,
    telemetry_url,
    antex_url,
    antex_ingest_token,
    fence_mode,
    iac_backends,
    allowlist_cidrs,
    management_cidrs,
    infra_ips,
    cdn_quarantine_asns,
    cdn_cidrs,
    fenceable_cidrs,
    max_fences_per_hour,
    max_mrs_per_hour,
    max_active_fences,
    max_fenced_addresses,
    gitlab_url,
    gitlab_project_id,
    gitlab_target_branch,
    llm_annotate,
    litellm_url,
    litellm_model,
  };
}

export function telemetryBackendOf(mode: TelemetryChoice): "memory" | "loki" | "elastic" {
  if (mode === "memory") return "memory";
  if (mode === "external_elastic") return "elastic";
  return "loki";
}

export function buildRuntimeConfig(c: GtfoSetupConfig): Record<string, unknown> {
  return {
    version: 1,
    engagement: c.engagement,
    telemetry: {
      mode: c.telemetry_mode,
      backend: telemetryBackendOf(c.telemetry_mode),
      url: c.telemetry_url || null,
    },
    antex: {
      url: c.antex_url || null,
    },
    containment: {
      fence_mode: c.fence_mode,
      iac_backends: c.iac_backends,
      max_fences_per_hour: c.max_fences_per_hour,
      max_mrs_per_hour: c.max_mrs_per_hour,
    },
    gitlab: c.gitlab_url
      ? { url: c.gitlab_url, project_id: c.gitlab_project_id ?? null, target_branch: c.gitlab_target_branch ?? "main" }
      : null,
    synthesizer: {
      llm_annotate: c.llm_annotate,
      litellm_url: c.litellm_url ?? null,
      litellm_model: c.litellm_model ?? "local-default",
    },
    // Part of the reviewed document, so the confirmed hash covers the safety rails too.
    safety: buildSafetyFile(c),
  };
}

export function buildSafetyFile(c: GtfoSetupConfig): Record<string, unknown> {
  return {
    allowlist_cidrs: c.allowlist_cidrs,
    management_cidrs: c.management_cidrs,
    infra_ips: c.infra_ips,
    cdn_quarantine_asns: c.cdn_quarantine_asns,
    cdn_cidrs: c.cdn_cidrs,
    fenceable_cidrs: c.fenceable_cidrs,
    max_fences_per_hour: c.max_fences_per_hour,
    max_mrs_per_hour: c.max_mrs_per_hour,
    max_active_fences: c.max_active_fences,
    max_fenced_addresses: c.max_fenced_addresses,
  };
}

export function configHash(runtimeConfig: Record<string, unknown>): string {
  return createHash("sha256").update(JSON.stringify(runtimeConfig)).digest("hex");
}
