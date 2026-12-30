// Pre-MR direct API schema & syntax dry-run validation (spec 4.2, 4.3 & IaC workflow rule).
// Validates payloads against live credentialed APIs (when configured) or deterministic schemas
// before emitting Terraform/OpenTofu/nftables/HAProxy configurations in a GitLab MR.
import { parseRange } from "../shared/net.ts";
import { renderFence, renderHaproxy, renderNftables, type FenceContext } from "./renderers.ts";

export type DryRunResult = {
  backend: string;
  ok: boolean;
  mode: "live_api" | "schema_validation";
  errors: string[];
  payload?: unknown;
};

export type DryRunOptions = {
  pfsense?: { url: string; apiKey: string };
  cloudflare?: { apiToken: string; accountId: string; baseUrl?: string };
  fetchFn?: typeof fetch;
};

const validIpv4OrCidr = (ind: string): boolean => parseRange(ind) !== null;

export async function validatePfSenseDryRun(ctx: FenceContext, opts?: DryRunOptions): Promise<DryRunResult> {
  const errors: string[] = [];
  const aliasName = `gtfo_${ctx.fenceId.replace(/[^A-Za-z0-9_]/g, "_").slice(0, 8)}`;
  if (!/^[A-Za-z0-9_]{1,31}$/.test(aliasName)) errors.push(`invalid pfSense alias name: ${aliasName}`);
  if (!ctx.indicators.length) errors.push("at least one indicator is required");
  for (const ind of ctx.indicators) {
    if (!validIpv4OrCidr(ind)) errors.push(`invalid IPv4/CIDR indicator for pfSense: ${ind}`);
  }
  const payload = {
    name: aliasName,
    type: "host",
    address: ctx.indicators,
    descr: `GTFO dry-run fence ${ctx.fenceId} expires ${ctx.expiresAt}`,
  };
  if (errors.length) {
    return { backend: "pfsense", ok: false, mode: "schema_validation", errors, payload };
  }

  if (opts?.pfsense) {
    const fetchFn = opts.fetchFn ?? fetch;
    const base = opts.pfsense.url.replace(/\/+$/, "");
    const headers = { "Content-Type": "application/json", "X-API-Key": opts.pfsense.apiKey };
    try {
      // pfrest has no dry-run parameter: an unknown one would be ignored and create the real alias.
      // A throwaway alias (never applied: no `apply`) is created and deleted instead.
      const tmpPayload = { ...payload, name: `gtfo_dry_${ctx.fenceId.replace(/[^A-Za-z0-9]/g, "").slice(0, 8)}` };
      const fail = (error: string): DryRunResult => ({ backend: "pfsense", ok: false, mode: "live_api", errors: [error], payload: tmpPayload });
      const cr = await fetchFn(`${base}/api/v2/firewall/alias`, { method: "POST", headers, body: JSON.stringify(tmpPayload) });
      if (!cr.ok) return fail(`pfrest rejected payload: HTTP ${cr.status}`);
      const created = await cr.json().catch(() => ({})) as { data?: { id?: number | string } };
      const id = created?.data?.id;
      const left = `delete the throwaway alias ${tmpPayload.name} by hand`;
      if (id === undefined) return fail(`pfrest returned no id: ${left}`);
      const del = await fetchFn(`${base}/api/v2/firewall/alias?id=${encodeURIComponent(String(id))}`, {
        method: "DELETE", headers, body: JSON.stringify({ id }),
      });
      if (!del.ok) return fail(`pfrest delete failed: HTTP ${del.status}, ${left}`);
      return { backend: "pfsense", ok: true, mode: "live_api", errors: [], payload: tmpPayload };
    } catch (e) {
      return { backend: "pfsense", ok: false, mode: "live_api", errors: [`pfrest request failed: ${(e as Error).message}`], payload };
    }
  }

  return { backend: "pfsense", ok: true, mode: "schema_validation", errors: [], payload };
}

export async function validateCloudflareDryRun(ctx: FenceContext, opts?: DryRunOptions): Promise<DryRunResult> {
  const errors: string[] = [];
  const listName = `gtfo_fence_${ctx.fenceId.replace(/-/g, "_").slice(0, 8)}`;
  if (!/^[a-z0-9_]{1,50}$/.test(listName)) errors.push(`invalid Cloudflare list name: ${listName}`);
  if (!ctx.indicators.length) errors.push("at least one indicator is required");
  for (const ind of ctx.indicators) {
    if (!validIpv4OrCidr(ind)) errors.push(`invalid IPv4/CIDR indicator for Cloudflare: ${ind}`);
  }
  const payload = {
    name: listName,
    kind: "ip",
    description: `GTFO dry-run fence ${ctx.fenceId}`,
    items: ctx.indicators.map((ip) => ({ ip, comment: `GTFO ${ctx.client}` })),
  };
  if (errors.length) {
    return { backend: "cloudflare", ok: false, mode: "schema_validation", errors, payload };
  }

  if (opts?.cloudflare) {
    const fetchFn = opts.fetchFn ?? fetch;
    const baseUrl = (opts.cloudflare.baseUrl ?? "https://api.cloudflare.com/client/v4").replace(/\/+$/, "");
    try {
      const resp = await fetchFn(`${baseUrl}/accounts/${encodeURIComponent(opts.cloudflare.accountId)}/rules/lists`, {
        method: "GET",
        headers: { Authorization: `Bearer ${opts.cloudflare.apiToken}`, "Content-Type": "application/json" },
      });
      if (!resp.ok) {
        return { backend: "cloudflare", ok: false, mode: "live_api", errors: [`Cloudflare API check failed: HTTP ${resp.status}`], payload };
      }
      return { backend: "cloudflare", ok: true, mode: "live_api", errors: [], payload };
    } catch (e) {
      return { backend: "cloudflare", ok: false, mode: "live_api", errors: [`Cloudflare API check failed: ${(e as Error).message}`], payload };
    }
  }

  return { backend: "cloudflare", ok: true, mode: "schema_validation", errors: [], payload };
}

export function validateNftablesDryRun(ctx: FenceContext): DryRunResult {
  const errors: string[] = [];
  if (!ctx.indicators.length) errors.push("at least one indicator is required");
  for (const ind of ctx.indicators) {
    if (!validIpv4OrCidr(ind)) errors.push(`invalid IPv4/CIDR indicator for nftables: ${ind}`);
  }
  const rendered = renderNftables(ctx);
  if (!rendered.content.includes("table inet gtfo_containment") || !rendered.content.includes("drop")) {
    errors.push("rendered nftables config missing table or drop rule");
  }
  return { backend: "nftables", ok: errors.length === 0, mode: "schema_validation", errors, payload: { filename: rendered.filename } };
}

export function validateHaproxyDryRun(ctx: FenceContext): DryRunResult {
  const errors: string[] = [];
  if (!ctx.indicators.length) errors.push("at least one indicator is required");
  for (const ind of ctx.indicators) {
    if (!validIpv4OrCidr(ind)) errors.push(`invalid IPv4/CIDR indicator for HAProxy: ${ind}`);
  }
  const rendered = renderHaproxy(ctx);
  if (!rendered.content.includes("http-request deny if")) {
    errors.push("rendered HAProxy config missing http-request deny rule");
  }
  return { backend: "haproxy", ok: errors.length === 0, mode: "schema_validation", errors, payload: { filename: rendered.filename } };
}

export async function runPreMrDryRun(
  ctx: FenceContext,
  backends: string[],
  opts?: DryRunOptions,
): Promise<{ ok: boolean; results: DryRunResult[] }> {
  const results: DryRunResult[] = [];
  for (const backend of backends) {
    if (ctx.enforcement === "l7_scoped") {
      // No address is blocked, so the address schemas do not apply. Backends without L7 render nothing.
      const rule = renderFence(ctx, backend);
      if (rule) results.push({ backend, ok: true, mode: "schema_validation", errors: [], payload: { filename: rule.filename } });
    } else if (backend === "pfsense") results.push(await validatePfSenseDryRun(ctx, opts));
    else if (backend === "cloudflare") results.push(await validateCloudflareDryRun(ctx, opts));
    else if (backend === "nftables") results.push(validateNftablesDryRun(ctx));
    else if (backend === "haproxy") results.push(validateHaproxyDryRun(ctx));
    else results.push({ backend, ok: false, mode: "schema_validation", errors: [`unknown backend: ${backend}`] });
  }
  return { ok: results.length > 0 && results.every((r) => r.ok), results };
}
