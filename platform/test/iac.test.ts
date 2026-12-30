import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { renderPfSense, renderNftables, renderHaproxy, renderCloudflare, renderFence, renderExpiry, supportedBackends, type FenceContext } from "../src/iac/renderers.ts";
import { validatePfSenseDryRun, validateCloudflareDryRun, validateNftablesDryRun, validateHaproxyDryRun, runPreMrDryRun } from "../src/iac/dryRun.ts";
import { GitLabMrOrchestrator, verifyCommitTrailers } from "../src/iac/gitlab.ts";
import { Signer } from "../src/shared/signing.ts";

function ctx(overrides?: Partial<FenceContext>): FenceContext {
  return {
    fenceId: "abc12345-6789-0000-1111-222233334444",
    client: "10.0.0.50",
    indicators: ["10.0.0.50", "10.0.0.51"],
    expiresAt: "2026-12-14T12:00:00Z",
    mode: "two_speed",
    ...overrides,
  };
}

describe("IaC renderers", () => {
  it("pfSense produces valid Terraform", () => {
    const result = renderPfSense(ctx());
    assert.equal(result.backend, "pfsense");
    assert.ok(result.filename.endsWith(".tf"));
    assert.ok(result.content.includes("pfsense_firewall_alias"));
    assert.ok(result.content.includes("10.0.0.50"));
    assert.ok(result.content.includes("10.0.0.51"));
    assert.ok(result.content.includes("abc12345"));
  });

  it("nftables produces valid nft set", () => {
    const result = renderNftables(ctx());
    assert.equal(result.backend, "nftables");
    assert.ok(result.filename.endsWith(".nft"));
    assert.ok(result.content.includes("table inet gtfo_containment"));
    assert.ok(result.content.includes("10.0.0.50"));
    assert.ok(result.content.includes("drop"));
  });

  it("haproxy produces valid ACL config", () => {
    const result = renderHaproxy(ctx());
    assert.equal(result.backend, "haproxy");
    assert.ok(result.filename.endsWith(".cfg"));
    assert.ok(result.content.includes("acl gtfo_fence_"));
    assert.ok(result.content.includes("http-request deny"));
    assert.ok(result.content.includes("10.0.0.50"));
  });

  it("cloudflare produces valid Terraform", () => {
    const result = renderCloudflare(ctx());
    assert.equal(result.backend, "cloudflare");
    assert.ok(result.filename.endsWith(".tf"));
    assert.ok(result.content.includes("cloudflare_list"));
    assert.ok(result.content.includes("cloudflare_ruleset"));
    assert.ok(result.content.includes("10.0.0.50"));
  });

  it("renderFence dispatches to correct backend", () => {
    for (const backend of supportedBackends()) {
      const result = renderFence(ctx(), backend);
      assert.ok(result);
      assert.equal(result.backend, backend);
    }
  });

  it("renderFence returns null for unknown backend", () => {
    assert.equal(renderFence(ctx(), "unknown"), null);
  });

  it("supportedBackends lists all 4", () => {
    const backends = supportedBackends();
    assert.ok(backends.includes("pfsense"));
    assert.ok(backends.includes("nftables"));
    assert.ok(backends.includes("haproxy"));
    assert.ok(backends.includes("cloudflare"));
    assert.equal(backends.length, 4);
  });

  it("renderExpiry produces cleanup stub", () => {
    const result = renderExpiry(ctx(), "pfsense");
    assert.ok(result.content.includes("REMOVED"));
    assert.ok(result.content.includes("expired"));
  });

  it("renders single indicator fence", () => {
    const result = renderNftables(ctx({ client: "1.2.3.4", indicators: ["1.2.3.4"] }));
    assert.ok(result.content.includes("1.2.3.4"));
    assert.ok(!result.content.includes("10.0.0.50"));
  });

  it("cloudflare list name uses underscores for Cloudflare compliance", () => {
    const result = renderCloudflare(ctx());
    assert.ok(result.content.includes('name        = "gtfo_fence_abc12345"'));
    assert.ok(result.content.includes("ip.src in $gtfo_fence_abc12345"));
  });
});

describe("Direct API dry-run validation", () => {
  it("validates schemas for all 4 backends", async () => {
    const res = await runPreMrDryRun(ctx(), supportedBackends());
    assert.equal(res.ok, true);
    assert.equal(res.results.length, 4);
    for (const r of res.results) {
      assert.equal(r.ok, true);
      assert.equal(r.mode, "schema_validation");
    }
  });

  it("rejects invalid IP indicators", async () => {
    const res = await runPreMrDryRun(ctx({ indicators: ["not-an-ip"] }), ["pfsense", "cloudflare", "nftables", "haproxy"]);
    assert.equal(res.ok, false);
    assert.ok(res.results.every((r) => !r.ok));
  });

  it("runs live pfrest dry-run and throwaway create-then-delete fallback", async () => {
    const calls: string[] = [];
    const mockFetch = (async (url: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${url}`);
      if (url.includes("dry_run=true")) return new Response("unsupported", { status: 400 });
      if (init?.method === "POST") return new Response(JSON.stringify({ data: { id: 99 } }), { status: 201 });
      if (init?.method === "DELETE") return new Response("", { status: 200 });
      return new Response("", { status: 404 });
    }) as typeof fetch;

    const r = await validatePfSenseDryRun(ctx(), {
      pfsense: { url: "https://pfsense.local", apiKey: "test-key" },
      fetchFn: mockFetch,
    });
    assert.equal(r.ok, true);
    assert.equal(r.mode, "live_api");
    assert.ok(calls.some((c) => c.startsWith("DELETE https://pfsense.local/api/v2/firewall/alias?id=99")));
  });

  it("runs live Cloudflare API check", async () => {
    const mockFetch = (async () => new Response(JSON.stringify({ success: true, result: [] }), { status: 200 })) as typeof fetch;
    const r = await validateCloudflareDryRun(ctx(), {
      cloudflare: { apiToken: "cf-tok", accountId: "acct-1" },
      fetchFn: mockFetch,
    });
    assert.equal(r.ok, true);
    assert.equal(r.mode, "live_api");
    assert.equal(validateNftablesDryRun(ctx()).ok, true);
    assert.equal(validateHaproxyDryRun(ctx()).ok, true);
  });
});

describe("GitLabMrOrchestrator & commit trailers", () => {
  it("creates fence, expiry, and profile MRs with verifiable Ed25519 trailers", async () => {
    const signer = new Signer();
    const commits: { branch: string; commit_message: string; actions: unknown[] }[] = [];
    const mrs: Record<string, unknown>[] = [];
    let iid = 10;

    const mockFetch = (async (url: string, init?: RequestInit) => {
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      if (url.endsWith("/repository/branches")) return new Response(JSON.stringify({ name: body.branch }), { status: 201 });
      if (url.endsWith("/repository/commits")) {
        commits.push(body);
        return new Response(JSON.stringify({ id: "deadbeef" }), { status: 201 });
      }
      if (url.endsWith("/merge_requests")) {
        iid++;
        mrs.push(body);
        return new Response(JSON.stringify({ iid, web_url: `https://gitlab.local/mr/${iid}` }), { status: 201 });
      }
      return new Response("", { status: 404 });
    }) as typeof fetch;

    const orch = new GitLabMrOrchestrator(
      { url: "https://gitlab.local", projectId: "sec/iac", token: "glpat-test", targetBranch: "main" },
      signer,
      mockFetch,
    );

    const rule = renderPfSense(ctx());
    const mr = await orch.createFenceMr(ctx().fenceId, ctx().expiresAt, [rule]);
    assert.ok(mr);
    assert.ok(mr.labels.includes("gtfo-auto-merge"));
    assert.ok(mr.labels.includes("gtfo-validated"));
    assert.ok(!("merge_when_pipeline_succeeds" in mrs[0]), "the create call has no such parameter");

    const verified = verifyCommitTrailers(commits[0].commit_message, signer.publicKeyPem, signer.fingerprint);
    assert.equal(verified.valid, true);
    assert.equal(verified.action, "fence");
    assert.equal(verified.fenceId, ctx().fenceId);

    const tampered = verifyCommitTrailers(
      commits[0].commit_message.replaceAll(ctx().fenceId, "tampered-id"),
      signer.publicKeyPem,
      signer.fingerprint,
    );
    assert.equal(tampered.valid, false);

    // Dry-run failure withholds gtfo-validated
    const manualMr = await orch.createFenceMr(ctx().fenceId, ctx().expiresAt, [rule], { dryRunPassed: false });
    assert.ok(manualMr);
    assert.ok(!manualMr.labels.includes("gtfo-validated"));

    // Expiry MR
    const expMr = await orch.createExpiryMr(ctx().fenceId, ctx().expiresAt, [rule.filename]);
    assert.ok(expMr);
    assert.ok(expMr.branch.startsWith("gtfo/expire-"));
    assert.ok(expMr.labels.includes("fence-expiry"));
    const expVerified = verifyCommitTrailers(commits[2].commit_message, signer.publicKeyPem, signer.fingerprint);
    assert.equal(expVerified.valid, true);
    assert.equal(expVerified.action, "expire");

    // Profile export MR
    const profMr = await orch.createProfileMr("synth-1", [{ filename: "suricata/s.rules", content: "alert tcp any any -> any any (sid:1;)" }]);
    assert.ok(profMr);
    assert.ok(profMr.branch.startsWith("gtfo/profile-"));
  });
});
