// Behaviour the first version got wrong: each test names the spec section it holds.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { FencePlanner, loadSafetyConfig, type SafetyConfig } from "../src/control/fencePlanner.ts";
import { Hub } from "../src/control/hub.ts";
import { createGtfoServer } from "../src/control/server.ts";
import { GitLabMrOrchestrator, verifyCommitTrailers } from "../src/iac/gitlab.ts";
import { renderFence, supportedBackends, type FenceContext } from "../src/iac/renderers.ts";
import { runPreMrDryRun, validatePfSenseDryRun } from "../src/iac/dryRun.ts";
import { mergeRanges, parseRange } from "../src/shared/net.ts";
import { Signer } from "../src/shared/signing.ts";
import { extractProfile, type ExtractedProfile } from "../src/synthesizer/extractor.ts";
import { shadowReplay } from "../src/synthesizer/replay.ts";
import { renderL7VirtualPatch, renderSigma, renderSuricata } from "../src/synthesizer/ruleExport.ts";
import { ProfileSynthesizer } from "../src/synthesizer/synthesizer.ts";
import { ElasticStore, LokiStore, MemoryStore, type TelemetryRecord } from "../src/telemetry/store.ts";

const tmp = () => mkdtempSync(join(tmpdir(), "gtfo-gaps-"));
const OPEN: SafetyConfig = { allowlistCidrs: [], managementCidrs: [], infraIps: [], cdnQuarantineAsns: [], maxFencesPerHour: 20, maxMrsPerHour: 10 };
const contain = (client: string, extra = {}) => ({ client, stage: "contain" as const, antex_state: "confirmed", ...extra });
const JA4 = "t13d1516h2_8daaf6152771_02713d6af862";

describe("safety rails (spec 4.4)", () => {
  it("compares ranges, not the base address of a CIDR", () => {
    const p = new FencePlanner({ ...OPEN, managementCidrs: ["10.0.0.0/8"], infraIps: ["198.51.100.53"], allowlistCidrs: ["203.0.113.128/25"] });
    for (const ind of ["0.0.0.0/0", "8.0.0.0/6", "9.255.0.0/16", "203.0.112.0/23"]) assert.equal(p.evaluate([ind], 0, 0).safe, false, ind);
    assert.equal(p.evaluate(["198.51.100.0/24"], 0, 0).hard, true, "contains the DNS server");
    assert.equal(p.evaluate(["203.0.113.0/24"], 0, 0).hard, true, "half of it is allowlisted");
    assert.equal(p.evaluate(["203.0.113.0/25"], 0, 0).safe, true);
    assert.deepEqual(p.evaluateForFeed(["0.0.0.0/0", "198.51.100.0/24", "192.0.2.7"]).allowed, ["192.0.2.7"]);
  });

  it("refuses what it cannot judge, and accepts a JA4 for an L7 rule only", () => {
    const p = new FencePlanner(OPEN);
    for (const ind of ["999.1.1.1", "010.0.0.1", "1.2.3.4/33", "2001:db8::1", "evil.example", "1.2.3.4\n5.6.7.8", ""]) {
      const e = p.evaluate([ind], 0, 0);
      assert.equal(e.safe, false, JSON.stringify(ind));
      assert.equal(e.hard, true, JSON.stringify(ind));
    }
    assert.equal(p.evaluate([JA4], 0, 0).mode, "l7_scoped");
    assert.equal(p.evaluate([], 0, 0).safe, false);
  });

  it("downgrades only addresses in a CDN range when the ranges are known", () => {
    const p = new FencePlanner({ ...OPEN, cdnQuarantineAsns: ["AS13335"], cdnCidrs: ["104.16.0.0/13"] });
    assert.equal(p.evaluate(["104.17.1.1"], 0, 0).mode, "l7_scoped");
    assert.equal(p.evaluate(["192.0.2.1"], 0, 0).mode, "l3_block");
  });

  it("an explicitly fenceable range is carved out of management, never out of infrastructure", () => {
    const p = new FencePlanner({ ...OPEN, managementCidrs: ["172.16.0.0/16"], fenceableCidrs: ["172.16.66.0/24"], infraIps: ["172.16.66.1"] });
    assert.equal(p.evaluate(["172.16.66.20"], 0, 0).safe, true);
    assert.equal(p.evaluate(["172.16.66.1"], 0, 0).hard, true);
    assert.equal(p.evaluate(["172.16.62.5"], 0, 0).safe, false);
  });

  it("an unreadable safety file closes the rails instead of dropping them", () => {
    for (const text of ["{ not json", JSON.stringify({ allowlist_cidrs: ["203.0.113.0/99"], management_cidrs: [] })]) {
      const dir = tmp();
      writeFileSync(join(dir, "safety.json"), text);
      assert.equal(new FencePlanner(loadSafetyConfig(dir)).evaluate(["192.0.2.1"], 0, 0).safe, false);
    }
  });
});

describe("hub lifecycle", () => {
  it("the breaker resets after an hour even when nothing was fenced meanwhile", (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: Date.parse("2026-12-23T10:00:00Z") });
    const hub = new Hub(tmp(), new MemoryStore(), { safetyConfig: { ...OPEN }, maxFencesPerHour: 1 });
    assert.ok(hub.processAntexSignal(contain("192.0.2.1")).fence);
    assert.equal(hub.processAntexSignal(contain("192.0.2.2")).fence, undefined);
    t.mock.timers.tick(3_600_001);
    assert.ok(hub.processAntexSignal(contain("192.0.2.2")).fence);
  });

  it("a repeated signal renews the fence; the breaker count survives a restart", () => {
    const dir = tmp();
    const hub = new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } });
    const first = hub.processAntexSignal(contain("192.0.2.1", { antex_state: "suspect" })).fence!;
    const before = first.expires_at;
    const again = hub.processAntexSignal(contain("192.0.2.1"));
    assert.equal(again.renewed, true);
    assert.equal(again.fence!.id, first.id);
    assert.ok(first.expires_at > before, "suspect 24h -> confirmed 7d");
    assert.equal(hub.fences.size, 1);
    const next = new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } });
    assert.equal(next.overview().safety.fences_this_hour, 1);
  });

  it("watches are saved, evidence and events are bounded, a corrupt state file is kept", () => {
    const dir = tmp();
    const hub = new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } });
    for (let i = 0; i < 120; i++) hub.processAntexSignal({ client: "192.0.2.9", stage: "watch", antex_state: "suspect", evidence: [{ i }] });
    for (let i = 0; i < 5200; i++) hub.ingest([{ ts: new Date().toISOString(), event: "x", component: "t", client: "c" }]);
    const [w] = new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } }).watches.values();
    assert.equal(w.client, "192.0.2.9");
    assert.equal(w.evidence.length, 50);
    assert.equal(w.evidence.at(-1)!.i, 119);
    assert.equal(hub.events.length, 5000);
    writeFileSync(join(dir, "gtfo-state.json"), "{");
    new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } });
    assert.ok(readdirSync(dir).some((f) => f.startsWith("gtfo-state.json.corrupt-")));
  });

  it("a refused fence waits for an approver, who cannot override hard protections", () => {
    const dir = tmp();
    const hub = new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN, managementCidrs: ["172.16.0.0/16"], infraIps: ["172.16.1.1"] } });
    const soft = hub.processAntexSignal(contain("172.16.7.7")).review!;
    hub.processAntexSignal(contain("172.16.7.7"));
    const hard = hub.processAntexSignal(contain("172.16.1.1")).review!;
    assert.equal(hub.overview().reviews.pending, 2, "the same request is queued once");
    assert.equal(soft.signals, 2);
    assert.match(hub.decideReview(hard.id, true, "ann").error!, /not approvable/);
    const out = hub.decideReview(soft.id, true, "ann");
    assert.equal(out.fence!.approved_by, "ann");
    assert.ok(hub.generatePfSenseFeed().content.includes("172.16.7.7"));
    assert.ok(hub.decideReview(soft.id, false, "bob").error, "decided once");
    assert.equal(hub.decideReview(hard.id, false, "ann").review!.status, "rejected");
    assert.equal(new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } }).reviews.size, 2);
  });

  it("feeds hold merged ranges", () => {
    assert.deepEqual(mergeRanges(["192.0.2.4", "192.0.2.0/24", "192.0.2.4", "bad", "198.51.100.1/32"]), ["192.0.2.0/24", "198.51.100.1"]);
    assert.equal(parseRange("192.0.2.77/24")!.lo, parseRange("192.0.2.0")!.lo);
  });
});

describe("rendering", () => {
  const evil = 'x"\n}\nresource "null_resource" "pwn" { provisioner "local-exec" { command = "${file("/etc/passwd")}" } }';
  const ctx = (o: Partial<FenceContext> = {}): FenceContext => ({
    fenceId: "abc12345-6789-0000-1111-222233334444", client: "192.0.2.9", indicators: ["192.0.2.9"], expiresAt: "2026-12-30T00:00:00Z", mode: "two_speed", ...o,
  });

  it("a hostile client name cannot leave its comment or string", () => {
    for (const b of supportedBackends()) {
      for (const o of [{ pfsenseProvider: "native" as const }, { pfsenseProvider: "restapi" as const }]) {
        const text = renderFence(ctx({ client: evil, mode: "a\nb", expiresAt: "x\ny" }), b, o)!.content;
        assert.ok(!/^\s*(resource "null|provisioner|\})\s*local/m.test(text), b);
        assert.ok(!text.includes("${file") && !text.includes('"null_resource"') && !/^b|^y/m.test(text), `${b}:\n${text}`);
      }
    }
  });

  it("indicators that are not addresses never reach a file", () => {
    const text = renderFence(ctx({ indicators: ["192.0.2.9", '1.1.1.1" }\ndrop'] }), "nftables")!.content;
    assert.ok(!text.includes("1.1.1.1"));
    assert.equal(renderFence(ctx({ indicators: ["evil"] }), "pfsense"), null);
  });

  it("all four backends have their own file", () => {
    assert.equal(new Set(supportedBackends().map((b) => renderFence(ctx(), b)!.filename)).size, 4);
  });

  it("an L7 scoped fence blocks a fingerprint and never an address", () => {
    const l7 = ctx({ enforcement: "l7_scoped", l7: { ja4: [JA4], userAgents: ['sqlmap/1.8 "x" $HOME'], paths: ["/login", "/a b;evil"] } });
    for (const b of ["pfsense", "nftables"]) assert.equal(renderFence(l7, b), null, b);
    const ha = renderFence(l7, "haproxy")!.content;
    assert.ok(!ha.replace(/^#.*$/gm, "").includes("192.0.2.9"));
    assert.ok(ha.includes(`req.hdr(x-ja4) -m str "${JA4}"`) && ha.includes('"sqlmap/1.8 \\"x\\" \\$HOME"') && ha.includes('path -m str "/login"\n'));
    assert.match(ha, /http-request deny if \S+_ja4 \S+_ua \S+_path\n/);
    const cf = renderFence(l7, "cloudflare")!.content;
    assert.ok(cf.includes("cf.bot_management.ja4 in") && !cf.includes("cloudflare_list"));
    const weak = ctx({ enforcement: "l7_scoped", l7: { ja4: [], userAgents: ["curl/8"], paths: ["/"] } });
    assert.equal(renderFence(weak, "haproxy"), null, "a User-Agent and a path alone also match other people");
  });

  it("the hub builds the L7 rule from the lead-up", async () => {
    const commits: { actions: { content: string }[] }[] = [];
    const f = (async (url: string, init?: RequestInit) => {
      if (url.endsWith("/commits")) commits.push(JSON.parse(String(init!.body)));
      return new Response(JSON.stringify({ iid: 1, web_url: "u" }), { status: 201 });
    }) as typeof fetch;
    const hub = new Hub(tmp(), new MemoryStore(), {
      safetyConfig: { ...OPEN, cdnCidrs: ["104.16.0.0/13"] }, iacBackends: ["pfsense", "haproxy"],
      gitlab: new GitLabMrOrchestrator({ url: "http://gl", projectId: "p", token: "t", targetBranch: "main" }, new Signer(), f),
    });
    hub.processAntexSignal({ client: "104.17.1.1", stage: "watch", antex_state: "suspect" });
    const { fence } = hub.processAntexSignal(contain("104.17.1.1"));
    assert.match((await hub.openFenceMr(fence!.id)).reason!, /JA4/);
    hub.ingestLeadup("104.17.1.1", [{ ts: "bad", method: "GET", path: "/wp-login.php", queryKeys: [], headerNames: [], ua: "scan/1", ja4: JA4, status: 404, bytes: 1 }]);
    assert.equal((await hub.openFenceMr(fence!.id)).opened, true);
    assert.equal(commits[0].actions.length, 1);
    assert.ok(commits[0].actions[0].content.includes("/wp-login.php"));
  });

  it("the live pfSense check never sends the real alias, and reports a leftover", async () => {
    const names: string[] = [];
    const f = (async (_u: string, init?: RequestInit) => {
      if (init?.method === "POST") names.push(JSON.parse(String(init.body)).name);
      return init?.method === "DELETE" ? new Response("", { status: 500 }) : new Response(JSON.stringify({ data: { id: 3 } }));
    }) as typeof fetch;
    const r = await validatePfSenseDryRun(ctx(), { pfsense: { url: "http://pf", apiKey: "k" }, fetchFn: f });
    assert.deepEqual(names, ["gtfo_dry_abc12345"]);
    assert.equal(r.ok, false);
    assert.match(r.errors[0], /by hand/);
    assert.equal((await runPreMrDryRun(ctx({ indicators: ["0.0.0.0/99"] }), ["pfsense"])).ok, false);
  });
});

describe("GitLab lifecycle (spec 4.3)", () => {
  function fakeGitlab() {
    const st = { fail: new Set<string>(), mr: {} as Record<string, unknown>, merges: [] as Record<string, unknown>[], closed: 0, commits: [] as string[], iid: 0 };
    const f = (async (url: string, init?: RequestInit) => {
      const m = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : {};
      const ok = (o: unknown) => new Response(JSON.stringify(o));
      if (url.endsWith("/repository/branches")) return ok({});
      if (url.endsWith("/repository/commits")) {
        if (st.fail.has("commit")) return new Response("", { status: 500 });
        st.commits.push(body.commit_message);
        return ok({});
      }
      if (url.endsWith("/merge")) { st.merges.push(body); return ok({}); }
      if (/\/merge_requests\/\d+$/.test(url)) {
        if (m === "PUT") { st.closed++; return ok({}); }
        return ok(st.mr);
      }
      return ok({ iid: ++st.iid, web_url: "u" });
    }) as typeof fetch;
    const dir = tmp();
    const signer = new Signer(join(dir, "keys"));
    const gitlab = new GitLabMrOrchestrator({ url: "http://gl", projectId: "p", token: "t", targetBranch: "main", pathPrefix: "terraform" }, signer, f);
    return { st, gitlab, signer, hub: new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN }, gitlab, iacBackends: ["pfsense", "cloudflare"] }) };
  }

  it("asks for auto-merge only once the pipeline exists: before that GitLab would merge at once", async () => {
    const { st, hub } = fakeGitlab();
    const fence = hub.processAntexSignal(contain("192.0.2.1")).fence!;
    await hub.openFenceMr(fence.id);
    assert.deepEqual(fence.mr_files.map((x) => x.split("/")[0]), ["terraform", "terraform"]);
    st.mr = { state: "opened", sha: "s1", head_pipeline: null };
    await hub.expireStaleWithMr();
    assert.equal(st.merges.length, 0);
    st.mr = { state: "opened", sha: "s1", head_pipeline: { status: "running" } };
    await hub.expireStaleWithMr();
    assert.deepEqual([st.merges[0].auto_merge, st.merges[0].sha, fence.auto_merge], [true, "s1", "set"]);
    await hub.expireStaleWithMr();
    assert.equal(st.merges.length, 1);
  });

  it("a failed pipeline is reported, not merged", async () => {
    const { st, gitlab } = fakeGitlab();
    st.mr = { state: "opened", sha: "s", head_pipeline: { status: "failed" } };
    assert.equal((await gitlab.tryAutoMerge(1)).state, "failed");
    assert.equal(st.merges.length, 0);
  });

  it("retries MRs that could not be opened, and cleanup MRs", async (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
    const { st, hub } = fakeGitlab();
    const fence = hub.processAntexSignal(contain("192.0.2.1")).fence!;
    st.fail.add("commit");
    await hub.openFenceMr(fence.id);
    assert.equal(hub.overview().mr_problems, 1);
    st.fail.clear();
    await hub.expireStaleWithMr();
    assert.equal(fence.mr_iid, null, "waits before trying again");
    t.mock.timers.tick(61_000);
    await hub.expireStaleWithMr();
    assert.ok(fence.mr_iid);

    st.mr = { state: "merged" };
    st.fail.add("commit");
    await hub.releaseFenceWithExpiryMr(fence.id, "ann");
    assert.equal(fence.expiry_mr_iid, null);
    st.fail.clear();
    t.mock.timers.tick(61_000);
    await hub.expireStaleWithMr();
    assert.ok(fence.expiry_mr_iid, "the durable rule is removed in the end");
  });

  it("a fence MR nobody merged is closed instead", async () => {
    const { st, hub } = fakeGitlab();
    const fence = hub.processAntexSignal(contain("192.0.2.1")).fence!;
    await hub.openFenceMr(fence.id);
    st.mr = { state: "opened" };
    await hub.releaseFenceWithExpiryMr(fence.id, "ann");
    assert.deepEqual([st.closed, fence.expiry_done, fence.expiry_mr_iid], [1, true, null]);
  });

  it("a fence an approver let through is left for a human to merge", async () => {
    const { hub } = fakeGitlab();
    hub.planner = new FencePlanner({ ...OPEN, managementCidrs: ["172.16.0.0/16"] });
    const rv = hub.processAntexSignal(contain("172.16.3.3")).review!;
    const fence = hub.decideReview(rv.id, true, "ann").fence!;
    await hub.openFenceMr(fence.id);
    assert.ok(fence.mr_iid);
    assert.equal(fence.auto_merge, undefined);
  });
});

const TEMPLATE = readFileSync(new URL("../../deploy/gitlab/gtfo-fence-ci.yml", import.meta.url), "utf8");
const HAS_GIT = spawnSync("git", ["--version"]).status === 0;
describe("CI template, run against a real repository", { skip: HAS_GIT ? false : "git is not installed" }, () => {
  const script = (mark: string) => TEMPLATE.split(`<<'${mark}'\n`)[1].split(mark)[0].replace(/^ {6}/gm, "");

  function repo(files: Record<string, string>, tamper?: (dir: string) => void) {
    const dir = tmp();
    const signer = new Signer();
    const git = (...a: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { cwd: dir, encoding: "utf8" }).trim();
    git("init", "-q");
    git("commit", "-q", "--allow-empty", "-m", "base");
    const base = git("rev-parse", "HEAD");
    let message = "";
    const f = (async (url: string, init?: RequestInit) => {
      if (url.endsWith("/commits")) message = JSON.parse(String(init!.body)).commit_message;
      return new Response(JSON.stringify({ iid: 1, web_url: "u" }));
    }) as typeof fetch;
    const gl = new GitLabMrOrchestrator({ url: "http://gl", projectId: "p", token: "t", targetBranch: "main" }, signer, f);
    const rules = Object.entries(files).map(([filename, content]) => ({ backend: "x", filename, content }));
    return gl.createFenceMr("abc12345-1", new Date(Date.now() + 3_600_000).toISOString(), rules).then(() => {
      assert.equal(verifyCommitTrailers(message, signer.publicKeyPem, signer.fingerprint).valid, true);
      for (const [n, c] of Object.entries(files)) { mkdirSync(dirname(join(dir, n)), { recursive: true }); writeFileSync(join(dir, n), c); }
      tamper?.(dir);
      git("add", "-A");
      git("commit", "-q", "-m", message);
      return (mark: string, env: Record<string, string> = {}) => spawnSync(process.execPath, ["-"], {
        cwd: dir, input: script(mark), encoding: "utf8",
        env: {
          PATH: process.env.PATH, GTFO_PUBLIC_KEY_PEM: signer.publicKeyPem, CI_MERGE_REQUEST_DIFF_BASE_SHA: base,
          CI_COMMIT_SHA: git("rev-parse", "HEAD"), CI_MERGE_REQUEST_SOURCE_BRANCH_NAME: "gtfo/fence-abc12345", ...env,
        },
      });
    });
  }

  it("accepts what GTFO signed and refuses changed content", async () => {
    const files = { "terraform/a.tf": "x = 1\n", "b.nft": "y\n" };
    const good = (await repo(files))("EOF_SIGNATURE");
    assert.equal(good.status, 0, good.stderr);
    const changed = (await repo(files, (d) => writeFileSync(join(d, "b.nft"), "z\n")))("EOF_SIGNATURE");
    assert.match(changed.stderr, /not what GTFO signed/);
    const extra = (await repo(files, (d) => writeFileSync(join(d, ".gitlab-ci.yml"), "z\n")))("EOF_SIGNATURE");
    assert.match(extra.stderr, /not what GTFO signed/);
  });

  it("applies the same rails as GTFO", async () => {
    const run = async (text: string, safety?: object) => (await repo({ "a.nft": text }))("EOF_SAFETY", safety ? { GTFO_SAFETY_JSON: JSON.stringify(safety) } : {});
    assert.equal((await run("elements = { 192.0.2.4, 198.51.100.0/24 }\n")).status, 0);
    assert.match((await run("elements = { 0.0.0.0/0 }\n")).stderr, /wider than/);
    assert.match((await run("elements = { 172.16.1.4 }\n")).stderr, /management/);
    assert.match((await run("elements = { 192.0.2.0/24 }\n", { infra_ips: ["192.0.2.53"] })).stderr, /protected 192.0.2.53/);
    assert.equal((await run("elements = { 172.16.66.4 }\n", { fenceable_cidrs: ["172.16.66.0/24"] })).status, 0);
  });
});

describe("synthesizer (spec 5)", () => {
  const rec = (client: string, data: Record<string, unknown>, o: Partial<TelemetryRecord> = {}): TelemetryRecord =>
    ({ ts: new Date().toISOString(), client, event: "leadup", component: "ingest", labels: {}, data, ...o });
  const browser = rec("203.0.113.9", { ua: "Mozilla/5.0 Chrome/130", ja4: "t13d1516h2_browser", headerNames: ["accept-language", "sec-ch-ua", "sec-fetch-mode"] }, { stage: "normal" });

  it("selects history by JA4, tool or campaign", async () => {
    const store = new MemoryStore();
    await store.push([
      rec("192.0.2.1", { ja4: JA4, ua: "a" }), rec("192.0.2.2", { ja4: JA4, ua: "b" }),
      rec("192.0.2.3", { ua: "c" }, { tool: "nuclei" }), rec("192.0.2.4", { ua: "d", campaign: "red-7" }), browser,
    ]);
    assert.deepEqual((await extractProfile(store, { ja4: JA4 })).indicators, ["192.0.2.1", "192.0.2.2"]);
    assert.deepEqual((await extractProfile(store, { tool: "nuclei" })).http.uaFamilies, ["c"]);
    assert.deepEqual((await extractProfile(store, { campaign: "red-7" })).http.uaFamilies, ["d"]);
  });

  it("a replay against no benign history does not pass", async () => {
    const store = new MemoryStore();
    await store.push([rec("192.0.2.1", { ja4: JA4, ua: "scan/1" })]);
    const p = await extractProfile(store, "192.0.2.1");
    const none = await shadowReplay(store, p);
    assert.equal(none.passed, false);
    assert.match(none.reason!, /antex_state "normal"/);
    await store.push([browser]);
    assert.equal((await shadowReplay(store, p)).passed, true);
    assert.equal((await shadowReplay(store, p, 14, 100)).passed, false);
    await store.push([rec("203.0.113.10", { ua: "Company-SCAN/1.2 agent" }, { stage: "normal" })]);
    assert.equal((await shadowReplay(store, p)).passed, false, "the exported rules match a User-Agent as a substring");
  });

  it("candidates survive a restart, and the wizard's store is used", async () => {
    const statePath = join(tmp(), "candidates.json");
    const signer = new Signer();
    const a = new ProfileSynthesizer(new MemoryStore(), signer, { statePath, minSources: 1 }); // SOD/token test, not X1
    const live = new MemoryStore();
    await live.push([rec("192.0.2.1", { ja4: JA4, ua: "scan/1" }), browser]);
    a.reconfigure(live, {});
    const c = await a.synthesize({ client: "192.0.2.1", createdBy: "ann" });
    assert.equal(c.replay.passed, true);
    const b = new ProfileSynthesizer(live, signer, { statePath, minSources: 1 });
    assert.equal(b.getCandidate(c.candidateId)?.createdBy, "ann");
    assert.match((await b.approvePush(c.candidateId, "ann")).reason!, /SOD/);
    b.reconfigure(live, { antexUrl: "http://antex.invalid" });
    const noToken = await b.approvePush(c.candidateId, "bob");
    assert.equal(noToken.pushed, false, "an ANTEX address without a token is not a push");
    assert.match(noToken.reason!, /token/);
  });

  it("exported rules are valid and scoped", () => {
    const p: ExtractedProfile = {
      client: 'x"; drop', tls: { ja4: JA4 }, indicators: ["192.0.2.1", "192.0.2.2"], extractedAt: "2026-12-23T00:00:00Z", confidence: 1,
      http: { orderedHeaderNames: [], missingBrowserHeaders: ["accept-language", "sec-ch-ua", "sec-fetch-mode"], uaFamilies: ['a "b"; |c| $d'], cookiePatterns: [], uriTemplates: ["/api/health"] },
      behavior: { avgIntervalMs: 0, intervalVariance: 0, burstHashCount: 0, errorRatio404: 0, errorRatio401: 0 },
    };
    const s = renderSuricata(p);
    const sids = [...s.matchAll(/sid:(\d+)/g)].map((m) => m[1]);
    assert.equal(new Set(sids).size, sids.length);
    assert.ok(s.includes("[192.0.2.1,192.0.2.2]") && s.includes("|22|b|22||3b| |7c|c|7c|"));
    assert.ok(renderSigma(p).includes("condition: 1 of sel_*"));
    const l7 = renderL7VirtualPatch(p);
    assert.ok(!l7.includes("/api/health"), "a path alone would block everybody");
    assert.equal(l7.match(/http-request deny/g)!.length, 1);
    assert.match(l7, /deny if gtfo_synth_ja4 gtfo_synth_ua !gtfo_synth_has_accept_language/);
  });
});

describe("telemetry backends (spec 3.2)", () => {
  const at = (i: number) => new Date(Date.UTC(2026, 11, 20) + i).toISOString();
  const rec = (i: number, o: Partial<TelemetryRecord> = {}): TelemetryRecord => ({ ts: at(i), client: "c", event: "leadup", component: "ingest", labels: {}, data: { i }, ...o });

  it("Loki: pages past the 5000 line limit, applies every filter, escapes values", async () => {
    const all = Array.from({ length: 5200 }, (_, i) => rec(i, i % 2 ? { event: "other" } : {}));
    const queries: URLSearchParams[] = [];
    const f = (async (url: string) => {
      const q = new URL(url).searchParams;
      queries.push(q);
      const rows = all.filter((r) => r.ts >= (q.get("start") ?? "")).slice(0, Number(q.get("limit")));
      return new Response(JSON.stringify({ data: { result: [{ values: rows.map((r) => [String(Date.parse(r.ts)), JSON.stringify(r)]) }] } }));
    }) as typeof fetch;
    const r = await new LokiStore("http://l", f).query({ since: at(0), event: "leadup", engagement: 'a"} |= "', limit: 50_000 });
    assert.equal(r.records.length, 0, "engagement does not match");
    assert.ok(queries[0].get("query")!.includes('engagement="a\\"} |= \\""'));
    const all2 = await new LokiStore("http://l", f).query({ since: at(0), event: "leadup", limit: 50_000 });
    assert.equal(all2.records.length, 2600);
    assert.ok(queries.every((q) => Number(q.get("limit")) <= 5000));
  });

  it("Loki labels carry antex_state, signal_layer and fence_mode", async () => {
    let body: { streams: { stream: Record<string, string> }[] } | undefined;
    const f = (async (_u: string, init?: RequestInit) => { body = JSON.parse(String(init!.body)); return new Response(null, { status: 204 }); }) as typeof fetch;
    await new LokiStore("http://l", f).push([rec(1, { stage: "contain", labels: { antex_state: "confirmed", signal_layer: "tls", fence_mode: "two_speed" } })]);
    const s = body!.streams[0].stream;
    assert.deepEqual([s.antex_state, s.signal_layer, s.fence_mode], ["confirmed", "tls", "two_speed"]);
  });

  it("Elastic: a stage matches stage or antex_state, refused documents are an error", async () => {
    let q = "";
    const f = (async (url: string, init?: RequestInit) => {
      if (url.endsWith("_bulk")) return new Response(JSON.stringify({ errors: true }));
      assert.equal((init!.headers as Record<string, string>).Authorization, "ApiKey k");
      q = String(init!.body);
      return new Response(JSON.stringify({ hits: { hits: [{ _id: "1", _source: rec(1, { labels: { antex_state: "normal" } }) }] } }));
    }) as typeof fetch;
    const store = new ElasticStore("http://e", "i", f, "k");
    assert.equal((await store.query({ stage: "normal" })).records.length, 1);
    assert.ok(q.includes("labels.antex_state") && q.includes("stage.keyword"));
    await assert.rejects(store.push([rec(1)]), /refused/);
  });
});

describe("HTTP", () => {
  it("feed credentials, bad input and the isolated scorecard", async (t) => {
    const dir = tmp();
    const hub = new Hub(dir, new MemoryStore(), { safetyConfig: { ...OPEN } });
    const token = "machine-token-1234567890";
    const { server } = createGtfoServer({ hub, ingestToken: token, log: () => {}, feedAuth: { user: "pf", password: "feed-password-123" } });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    t.after(() => server.close());
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const get = (p: string, authorization?: string) => fetch(base + p, { headers: authorization ? { authorization } : {} });
    const basic = (s: string) => `Basic ${Buffer.from(s).toString("base64")}`;
    for (const p of ["/api/feeds/pfsense-blocklist.txt", "/api/feeds/nftables-set.nft.sig"]) {
      const no = await get(p);
      assert.equal(no.status, 401);
      assert.match(no.headers.get("www-authenticate")!, /Basic/);
      assert.equal((await get(p, basic("pf:wrong"))).status, 401);
      assert.equal((await get(p, basic("pf:feed-password-123"))).status, 200);
      assert.equal((await get(p, "Bearer feed-password-123")).status, 200);
    }
    assert.equal((await get("/api/feeds/public-key.pem")).status, 200);

    const post = (p: string, body: string) => fetch(base + p, { method: "POST", headers: { authorization: `Bearer ${token}` }, body });
    for (const body of ["{", JSON.stringify({ client: "a\nb", stage: "contain" }), JSON.stringify({ client: "a", stage: "boom" }), JSON.stringify({ client: "a", stage: "contain", indicators: "x" })]) {
      assert.equal((await post("/api/signals/antex", body)).status, 400, body);
    }
    const refused = await (await post("/api/signals/antex", JSON.stringify({ client: "192.0.2.1", stage: "contain", indicators: ["0.0.0.0/0"] }))).json() as { review_id: string };
    assert.ok(refused.review_id);
    const reviews = await (await get("/api/reviews")).json() as { reviews: { id: string }[] };
    assert.equal(reviews.reviews[0].id, refused.review_id);
    assert.equal((await fetch(`${base}/api/reviews/${refused.review_id}/approve`, { method: "POST" })).status, 409);

    const card = await (await post("/api/scorecard/run", "")).json() as { passed: boolean };
    assert.equal(card.passed, true);
    assert.equal(hub.fences.size, 0, "the self-test does not touch the live hub");
    assert.ok(existsSync(dir));
  });

  it("sign-in attempts are limited", async (t) => {
    const { server, accounts } = createGtfoServer({ hub: new Hub(tmp(), new MemoryStore()), ingestToken: "machine-token-1234567890", log: () => {} });
    accounts.create("ann", "correct-horse-battery", "admin");
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    t.after(() => server.close());
    const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/api/auth/login`;
    const login = async (username: string, password: string) => (await fetch(url, { method: "POST", body: JSON.stringify({ username, password }) })).status;
    for (let i = 0; i < 10; i++) assert.equal(await login("bob", "wrong"), 401);
    assert.equal(await login("bob", "wrong"), 429);
    assert.equal(await login("ann", "correct-horse-battery"), 200);
  });
});
