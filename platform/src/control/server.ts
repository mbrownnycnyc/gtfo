// GTFO HTTP API server: signals, ingest, signed feeds, fences, synthesizer, architecture, auth/RBAC.
// Machine-authenticated endpoints use Bearer ingest token; console endpoints use RBAC session auth.
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import type { Hub, AntexSignal, LeadupEntry } from "./hub.ts";
import { Accounts, AuthError, RANK, type Role } from "./accounts.ts";
import {
  GTFO_ROE_RULES,
  buildRuntimeConfig,
  buildSafetyFile,
  configHash,
  parseGtfoSetup,
  telemetryBackendOf,
  writeAtomic,
  type GtfoSetupConfig,
} from "./setup.ts";
import { createStore } from "../telemetry/store.ts";
import { loadSafetyConfig } from "./fencePlanner.ts";
import { ProfileSynthesizer, type SynthesizeRequest } from "../synthesizer/synthesizer.ts";
import { runPreMrDryRun, type DryRunOptions } from "../iac/dryRun.ts";
import type { FenceContext } from "../iac/renderers.ts";
import type { GitLabMrOrchestrator } from "../iac/gitlab.ts";
import { runIsolatedScorecard } from "../triad/loop.ts";
import { plain } from "../shared/net.ts";
import type { DetectionManager, PackFile } from "../detections/manager.ts";
import { parseEngineConfig, type EngineConfig } from "../detections/engines.ts";

type Opts = {
  hub: Hub;
  ingestToken: string;
  /** ARTREKHA's token for the intel cycle: imports draft rules into packs named artrekha-*, and nothing else. */
  tradecraftToken?: string;
  webDir?: string;
  synthesizer?: ProfileSynthesizer;
  gitlab?: GitLabMrOrchestrator;
  detections?: DetectionManager;
  /** Saves and applies the detection engine settings. */
  setDetectionEngine?: (cfg: EngineConfig) => void;
  accounts?: Accounts;
  dataDir?: string;
  features?: string[];
  requireAuth?: boolean;
  dryRunOpts?: DryRunOptions;
  bundledLokiUrl?: string;
  /** Native TLS for the console/API (GTFO_TLS_CERT + GTFO_TLS_KEY). Unset: plain HTTP behind the LAN or a reverse proxy. */
  tls?: { cert: Buffer | string; key: Buffer | string } | null;
  /** Basic credentials (or the password as a bearer token) for the feeds. Unset: feeds are open. */
  feedAuth?: { user: string; password: string };
  telemetryApiKey?: string;
  /** From the environment: used when the wizard's token field stays empty. */
  antexIngestToken?: string;
  onSetupComplete?: (cfg: GtfoSetupConfig, runtimeObj: Record<string, unknown>) => void;
  log: (s: string) => void;
};

const SEC_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

const safeEq = (a: string, b: string): boolean => {
  const x = createHash("sha256").update(a).digest();
  const y = createHash("sha256").update(b).digest();
  return timingSafeEqual(x, y);
};

function json(res: ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(payload),
    "Cache-Control": "no-store",
    ...SEC_HEADERS,
    ...extraHeaders,
  });
  res.end(payload);
}

function readBody(req: IncomingMessage, limit = 2 * 1024 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= limit) chunks.push(c);
      else { req.pause(); reject(new AuthError(413, "body too large")); }
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString()));
    req.on("error", reject);
  });
}

function cookie(req: IncomingMessage, name: string): string | undefined {
  for (const part of String(req.headers.cookie ?? "").split(";")) {
    const idx = part.indexOf("=");
    if (idx > 0 && part.slice(0, idx).trim() === name) return part.slice(idx + 1).trim();
  }
  return undefined;
}

// Signals become file content, log lines and state: refuse anything malformed at the door.
function parseSignal(b: Record<string, unknown>): AntexSignal {
  const bad = (m: string): never => { throw new AuthError(400, m); };
  const text = (v: unknown, max: number): v is string => typeof v === "string" && v.length > 0 && v.length <= max && /^[\x20-\x7e]+$/.test(v);
  if (!text(b.client, 128) || !b.stage) return bad("client and stage required (printable ASCII)");
  if (b.stage !== "watch" && b.stage !== "contain") return bad("stage must be watch or contain");
  if (b.indicators !== undefined && !(Array.isArray(b.indicators) && b.indicators.length <= 64 && b.indicators.every((i) => text(i, 256)))) {
    return bad("indicators must be up to 64 strings");
  }
  if (b.mode !== undefined && b.mode !== "two_speed" && b.mode !== "pure_mr") return bad("mode must be two_speed or pure_mr");
  const evidence = Array.isArray(b.evidence) ? b.evidence.filter((e) => e && typeof e === "object" && !Array.isArray(e)).slice(-50) : undefined;
  return {
    client: b.client, stage: b.stage, mode: b.mode,
    antex_state: text(b.antex_state, 32) ? b.antex_state : b.stage === "contain" ? "confirmed" : "suspect",
    indicators: b.indicators as string[] | undefined, evidence,
  };
}

export function createGtfoServer(opts: Opts): {
  server: ReturnType<typeof createServer>;
  accounts: Accounts;
  ensureSetupToken: () => string | null;
} {
  const { hub, ingestToken, webDir, synthesizer, gitlab, log, dryRunOpts } = opts;
  const dataDir = opts.dataDir ?? hub.dataDir;
  const accounts = opts.accounts ?? new Accounts(join(dataDir, "users.json"));
  const features = { mock: (opts.features ?? []).includes("mock") };
  const bundledLokiUrl = opts.bundledLokiUrl ?? "http://loki:3100";

  const pendingPath = join(dataDir, "setup-pending");
  const tokenPath = join(dataDir, "setup-token");
  const wizardRequired = () => accounts.count === 0 || existsSync(pendingPath);
  const dropToken = () => { try { unlinkSync(tokenPath); } catch { /* absent */ } };
  const readSetupToken = () => { try { return readFileSync(tokenPath, "utf8").trim(); } catch { return ""; } };
  const ensureSetupToken = (): string | null => {
    if (!wizardRequired()) { dropToken(); return null; }
    let t = readSetupToken();
    if (!t) { t = randomBytes(18).toString("base64url"); writeAtomic(tokenPath, t + "\n", 0o600); }
    log(`GTFO setup token: ${t}`);
    return t;
  };
  const setupFails = new Map<string, { n: number; until: number }>();
  const loginFails = new Map<string, { n: number; until: number }>();
  const setupAdmin = () => accounts.list().find((u) => u.created_by === "setup" && u.role === "admin");
  const setupApprover = () => accounts.list().find((u) => u.created_by === "setup" && u.role === "approver");
  const setupGate = (req: IncomingMessage) => {
    if (!wizardRequired()) throw new AuthError(410, "setup is complete");
    if (loopback(req)) return;
    const peer = req.socket.remoteAddress ?? "?";
    const now = Date.now();
    let rec = setupFails.get(peer);
    if (!rec || rec.until < now) { rec = { n: 0, until: now + 60_000 }; setupFails.set(peer, rec); }
    if (rec.n >= 10) throw new AuthError(429, "too many setup token attempts: wait a minute");
    const t = readSetupToken();
    const given = String(req.headers["x-setup-token"] ?? "");
    if (!t || !given || !safeEq(given, t)) {
      rec.n++;
      throw new AuthError(403, "SETUP_TOKEN_REQUIRED: enter the setup token printed in the container log or /data/setup-token");
    }
  };

  function bearer(req: IncomingMessage, token: string | undefined): boolean {
    const auth = String(req.headers.authorization ?? "");
    return !!token && auth.toLowerCase().startsWith("bearer ") && safeEq(auth.slice(7).trim(), token);
  }
  const authed = (req: IncomingMessage): boolean => bearer(req, ingestToken);

  function sessionTokenOf(req: IncomingMessage): string | undefined {
    const auth = String(req.headers.authorization ?? "");
    if (auth.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim();
    return cookie(req, "gtfo_session");
  }

  function sessionOf(req: IncomingMessage) {
    return accounts.session(sessionTokenOf(req));
  }

  function loopback(req: IncomingMessage): boolean {
    return ["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(req.socket.remoteAddress ?? "")
      && !req.headers["x-forwarded-for"]
      && !req.headers["forwarded"]
      && !req.headers["x-real-ip"];
  }

  function requireConsoleRole(req: IncomingMessage, minRole: Role): { actor: string; role: Role; viaMachine: boolean } {
    // The ingest token is held by ANTEX and the sensors. It reads and drafts; a decision needs a person.
    if (authed(req)) {
      if (RANK.operator < RANK[minRole]) throw new AuthError(403, `RBAC_DENIED: the ingest token cannot act as '${minRole}': sign in`);
      return { actor: "machine", role: "operator", viaMachine: true };
    }
    if (accounts.count > 0 || opts.requireAuth) {
      const s = sessionOf(req);
      if (!s) throw new AuthError(401, "AUTH_REQUIRED");
      if (RANK[s.role] < RANK[minRole]) {
        throw new AuthError(403, `RBAC_DENIED: '${s.role}' lacks '${minRole}'`);
      }
      return { actor: s.username, role: s.role, viaMachine: false };
    }
    return { actor: "local", role: "admin", viaMachine: false };
  }

  function requireFeedAuth(req: IncomingMessage): void {
    const want = opts.feedAuth;
    if (!want) return;
    const auth = String(req.headers.authorization ?? "");
    const basic = /^basic\s+(\S+)$/i.exec(auth);
    const ok = basic
      ? safeEq(Buffer.from(basic[1], "base64").toString("utf8"), `${want.user}:${want.password}`)
      : /^bearer\s/i.test(auth) && safeEq(auth.slice(7).trim(), want.password);
    if (!ok) throw new AuthError(401, "FEED_AUTH_REQUIRED");
  }

  const handler = async (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const path = url.pathname;
    const method = req.method ?? "GET";

    try {
      // Health check
      if (path === "/healthz") {
        const th = await hub.store.health();
        return json(res, th.ok ? 200 : 503, { status: th.ok ? "ok" : "degraded", telemetry: th });
      }

      // Auth & RBAC endpoints (Obsidian Command contract)
      if (path === "/api/auth/status" && method === "GET") {
        const s = sessionOf(req);
        return json(res, 200, {
          mode: "accounts",
          setupNeeded: accounts.count === 0,
          wizard: wizardRequired(),
          tokenFile: wizardRequired() && existsSync(tokenPath) ? tokenPath : null,
          loopback: loopback(req),
          features,
          me: s ? { username: s.username, role: s.role } : null,
        });
      }

      // First-run setup wizard (mirrors ANTEX /api/setup/*)
      if (path === "/api/setup/state" && method === "GET") {
        setupGate(req);
        return json(res, 200, {
          complete: false,
          loopback: loopback(req),
          admin: setupAdmin()?.username ?? null,
          approver: setupApprover()?.username ?? null,
          roe: GTFO_ROE_RULES,
          defaults: {
            bundled_loki_url: bundledLokiUrl,
            antex_url: process.env.GTFO_ANTEX_URL ?? "https://203.0.113.10:8950",
            fence_mode: "two_speed",
          },
        });
      }

      if (path === "/api/setup/admin" && method === "POST") {
        setupGate(req);
        if (setupAdmin() || accounts.count > 0) throw new AuthError(409, "the first admin already exists");
        const b = JSON.parse((await readBody(req)) || "{}") as { username?: string; password?: string };
        const username = String(b.username ?? "");
        accounts.create(username, String(b.password ?? ""), "admin", "setup");
        writeAtomic(pendingPath, "1\n");
        log(`setup_admin: ${username}`);
        return json(res, 201, { ok: true, username });
      }

      if (path === "/api/setup/approver" && method === "POST") {
        setupGate(req);
        const adm = setupAdmin();
        if (!adm) throw new AuthError(409, "create the first admin first");
        if (setupApprover()) throw new AuthError(409, "the approver already exists");
        const b = JSON.parse((await readBody(req)) || "{}") as { username?: string; password?: string };
        const username = String(b.username ?? "");
        if (username === adm.username) {
          throw new AuthError(400, "the approver must be a different person than the admin (two-person rule)");
        }
        accounts.create(username, String(b.password ?? ""), "approver", "setup");
        log(`setup_approver: ${username}`);
        return json(res, 201, { ok: true, username });
      }

      if (path === "/api/setup/preview" && method === "POST") {
        setupGate(req);
        const b = JSON.parse((await readBody(req)) || "{}") as Record<string, unknown>;
        const cfg = parseGtfoSetup(b, { bundledLokiUrl });
        const runtimeObj = buildRuntimeConfig(cfg);
        return json(res, 200, {
          config_json: JSON.stringify(runtimeObj, null, 2),
          errors: [],
          hash: configHash(runtimeObj),
          telemetry_mode: cfg.telemetry_mode,
          fence_mode: cfg.fence_mode,
        });
      }

      if (path === "/api/setup/complete" && method === "POST") {
        setupGate(req);
        const adm = setupAdmin();
        const apr = setupApprover();
        if (!adm || !apr) throw new AuthError(409, "create the admin and the approver first");
        const b = JSON.parse((await readBody(req)) || "{}") as Record<string, unknown>;
        const cfg = parseGtfoSetup(b, { bundledLokiUrl });
        if (!cfg.roe_ack) throw new AuthError(400, "acknowledge the rules of engagement to continue");
        const runtimeObj = buildRuntimeConfig(cfg);
        const hash = configHash(runtimeObj);
        if (String(b.confirm_hash ?? "") !== hash) {
          throw new AuthError(409, "the reviewed config hash does not match: preview again");
        }
        writeAtomic(join(dataDir, "safety.json"), JSON.stringify(buildSafetyFile(cfg), null, 2));
        writeAtomic(join(dataDir, "runtime-config.json"), JSON.stringify(runtimeObj, null, 2));
        if (cfg.antex_ingest_token) {
          writeAtomic(join(dataDir, "setup-secrets.json"), JSON.stringify({ antexIngestToken: cfg.antex_ingest_token }, null, 1), 0o600);
        }
        writeAtomic(join(dataDir, "setup.json"), JSON.stringify({
          completed_at: new Date().toISOString(),
          engagement: cfg.engagement,
          admin: adm.username,
          approver: apr.username,
          telemetry_mode: cfg.telemetry_mode,
          telemetry_url: cfg.telemetry_url || null,
          fence_mode: cfg.fence_mode,
          config_hash: hash,
        }, null, 2));
        const backend = telemetryBackendOf(cfg.telemetry_mode);
        const store = createStore(backend, cfg.telemetry_url || undefined, opts.telemetryApiKey);
        const antexToken = cfg.antex_ingest_token ?? opts.antexIngestToken;
        if (cfg.antex_url && !antexToken) log("warning: no ANTEX ingest token: profiles and sensor signals cannot reach ANTEX");
        synthesizer?.reconfigure(store, {
          llmEnabled: cfg.llm_annotate,
          ...(cfg.litellm_url ? { llmUrl: cfg.litellm_url } : {}),
          llmModel: cfg.litellm_model,
          antexUrl: cfg.antex_url || undefined,
          antexToken,
        });
        hub.reconfigure({
          store,
          safetyConfig: loadSafetyConfig(dataDir),
          defaultFenceMode: cfg.fence_mode,
          iacBackends: cfg.iac_backends,
          antexRelayUrl: cfg.antex_url || null,
          antexIngestToken: antexToken ?? null,
        });
        opts.onSetupComplete?.(cfg, runtimeObj);
        try { unlinkSync(pendingPath); } catch { /* absent */ }
        dropToken();
        log(`setup_complete: engagement=${cfg.engagement} telemetry=${cfg.telemetry_mode} mode=${cfg.fence_mode}`);
        return json(res, 201, {
          ok: true,
          hash,
          drafter: adm.username,
          approver: apr.username,
          telemetry_mode: cfg.telemetry_mode,
          fence_mode: cfg.fence_mode,
          next: "Sign in as admin or operator/approver. Point ANTEX_GTFO_URL at this GTFO console URL.",
        });
      }

      if (path === "/api/auth/setup" && method === "POST") {
        if (accounts.count > 0) throw new AuthError(409, "already set up: sign in");
        if (!loopback(req)) throw new AuthError(403, "SETUP_LOOPBACK_ONLY: create the first admin from this machine");
        const b = JSON.parse((await readBody(req)) || "{}") as { username?: string; password?: string };
        const username = String(b.username ?? "");
        accounts.create(username, String(b.password ?? ""), "admin", "first-run");
        log(`auth_setup: admin=${username}`);
        return json(res, 201, { ok: true, username });
      }

      if (path === "/api/auth/login" && method === "POST") {
        const b = JSON.parse((await readBody(req)) || "{}") as { username?: string; password?: string };
        const username = String(b.username ?? "").slice(0, 64);
        // Per address and account, so nobody can lock another person out.
        const who = `${req.socket.remoteAddress ?? "?"} ${username}`;
        const now = Date.now();
        if (loginFails.size > 10_000) loginFails.clear();
        let rec = loginFails.get(who);
        if (!rec || rec.until < now) { rec = { n: 0, until: now + 60_000 }; loginFails.set(who, rec); }
        if (rec.n >= 10) throw new AuthError(429, "too many sign-in attempts: wait a minute");
        const tok = accounts.login(username, String(b.password ?? "").slice(0, 1024));
        if (!tok) { rec.n++; throw new AuthError(401, "invalid credentials"); }
        loginFails.delete(who);
        const s = accounts.session(tok)!;
        const secure = !!opts.tls
          || process.env.GTFO_COOKIE_SECURE === "1"
          || String(req.headers["x-forwarded-proto"] ?? "").split(",")[0].trim() === "https";
        return json(
          res,
          200,
          { username: s.username, role: s.role, authMode: "accounts", token: tok },
          { "Set-Cookie": `gtfo_session=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${secure ? "; Secure" : ""}` },
        );
      }

      if (path === "/api/auth/logout" && method === "POST") {
        const tok = sessionTokenOf(req);
        if (tok) accounts.logout(tok);
        return json(res, 200, { ok: true }, { "Set-Cookie": "gtfo_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0" });
      }

      if (path === "/api/auth/whoami" && method === "GET") {
        const ctx = requireConsoleRole(req, "viewer");
        return json(res, 200, { username: ctx.actor, role: ctx.role, authMode: "accounts" });
      }

      if (path === "/api/users" && method === "GET") {
        requireConsoleRole(req, "admin");
        return json(res, 200, accounts.list());
      }

      if (path === "/api/users" && method === "POST") {
        const ctx = requireConsoleRole(req, "admin");
        const b = JSON.parse((await readBody(req)) || "{}") as { username?: string; password?: string; role?: Role };
        accounts.create(String(b.username ?? ""), String(b.password ?? ""), (b.role ?? "viewer") as Role, ctx.actor);
        return json(res, 201, { ok: true });
      }

      const roleMatch = path.match(/^\/api\/users\/([a-z][a-z0-9._-]{1,31})\/role$/);
      if (roleMatch && method === "PUT") {
        requireConsoleRole(req, "admin");
        const b = JSON.parse((await readBody(req)) || "{}") as { role?: Role };
        accounts.setRole(roleMatch[1], (b.role ?? "") as Role);
        return json(res, 200, { ok: true });
      }

      const delUserMatch = path.match(/^\/api\/users\/([a-z][a-z0-9._-]{1,31})$/);
      if (delUserMatch && method === "DELETE") {
        const ctx = requireConsoleRole(req, "admin");
        if (delUserMatch[1] === ctx.actor) throw new AuthError(409, "you cannot remove your own account");
        accounts.remove(delUserMatch[1]);
        return json(res, 200, { ok: true });
      }

      // Overview
      if (path === "/api/overview" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, hub.overview());
      }

      // ANTEX signal (spec section 3.1)
      if (path === "/api/signals/antex" && method === "POST") {
        if (!authed(req)) return json(res, 401, { error: "unauthorized" });
        const body = parseSignal(JSON.parse(await readBody(req)) as Record<string, unknown>);
        const result = hub.processAntexSignal(body);
        if (result.fence && !result.renewed && gitlab) {
          void hub.openFenceMr(result.fence.id).catch((e: Error) => log(`fence MR: ${e.message}`));
        }
        log(`antex signal: ${body.client} stage=${body.stage} -> watch=${result.watch?.id ?? "none"} fence=${result.fence?.id ?? "none"}${result.evaluation && !result.evaluation.safe ? ` REJECTED: ${result.evaluation.reasons.join("; ")}` : ""}`);
        return json(res, 200, {
          watch_id: result.watch?.id,
          fence_id: result.fence?.id,
          review_id: result.review?.id,
          evaluation: result.evaluation ? { safe: result.evaluation.safe, mode: result.evaluation.mode, reasons: result.evaluation.reasons } : undefined,
        });
      }

      // Lead-up ingest (spec section 3.1 Stage 1)
      if (path === "/api/ingest/leadup" && method === "POST") {
        if (!authed(req)) return json(res, 401, { error: "unauthorized" });
        const body = JSON.parse(await readBody(req)) as { client: string; entries: LeadupEntry[]; antex_state?: string };
        if (typeof body.client !== "string" || !body.client || !Array.isArray(body.entries)) return json(res, 400, { error: "client and entries required" });
        if (body.entries.length > 500 || !body.entries.every((e) => e && typeof e === "object")) return json(res, 400, { error: "at most 500 entry objects per request" });
        if (body.antex_state !== undefined && body.antex_state !== "normal" && body.antex_state !== "pre_suspect") {
          return json(res, 400, { error: "antex_state must be normal or pre_suspect" });
        }
        hub.ingestLeadup(body.client.slice(0, 128), body.entries, body.antex_state);
        return json(res, 200, { stored: body.entries.length });
      }

      // ANTEX's event record (spec section 3.4). At least once: `batch` lets a repeated one be recognised.
      if (path === "/api/ingest/antex" && method === "POST") {
        if (!authed(req)) return json(res, 401, { error: "unauthorized" });
        const body = JSON.parse(await readBody(req, 8 * 1024 * 1024)) as { batch?: unknown; events?: unknown; lost_bytes?: unknown };
        if (typeof body.batch !== "string" || !/^[\w:.-]{1,128}$/.test(body.batch)) return json(res, 400, { error: "batch required" });
        if (!Array.isArray(body.events) || body.events.length > 2000 || !body.events.every((e) => e && typeof e === "object" && !Array.isArray(e))) return json(res, 400, { error: "events: at most 2000 objects" });
        try { return json(res, 200, await hub.ingestAntex(body.batch, body.events as Record<string, unknown>[], Number(body.lost_bytes) || 0)); }
        catch (e) { log(`antex telemetry: ${(e as Error).message}`); return json(res, 503, { error: "the telemetry store does not accept records: keep them and try again" }); }
      }

      // External sensor signals (spec section 3.3)
      if (path === "/api/ingest/signals" && method === "POST") {
        if (!authed(req)) return json(res, 401, { error: "unauthorized" });
        const body = JSON.parse(await readBody(req)) as { signals: Record<string, unknown>[] };
        if (!Array.isArray(body.signals)) return json(res, 400, { error: "signals array required" });
        if (!body.signals.every((x) => x && typeof x === "object")) return json(res, 400, { error: "signals must be objects" });
        if (body.signals.length > 500) return json(res, 400, { error: "max 500 signals per request" });
        const result = await hub.relaySensorSignals(body.signals);
        return json(res, 200, result);
      }

      // Signed TTL feeds & public key (spec section 4.2)
      if (path === "/api/feeds/public-key.pem" && method === "GET") {
        res.writeHead(200, {
          "Content-Type": "application/x-pem-file",
          "X-GTFO-Key-Fingerprint": hub.signer.fingerprint,
          ...SEC_HEADERS,
        });
        return res.end(hub.signer.publicKeyPem);
      }

      if (path.startsWith("/api/feeds/")) requireFeedAuth(req);

      if (path === "/api/feeds/pfsense-blocklist.txt" && method === "GET") {
        const { content, signature } = hub.generatePfSenseFeed();
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "X-GTFO-Signature": signature,
          "X-GTFO-Key-Fingerprint": hub.signer.fingerprint,
          ...SEC_HEADERS,
        });
        return res.end(content);
      }

      if (path === "/api/feeds/pfsense-blocklist.txt.sig" && method === "GET") {
        const { signature } = hub.generatePfSenseFeed();
        res.writeHead(200, { "Content-Type": "text/plain", ...SEC_HEADERS });
        return res.end(signature + "\n");
      }

      if (path === "/api/feeds/nftables-set.nft" && method === "GET") {
        const { content, signature } = hub.generateNftablesFeed();
        res.writeHead(200, {
          "Content-Type": "text/plain",
          "X-GTFO-Signature": signature,
          "X-GTFO-Key-Fingerprint": hub.signer.fingerprint,
          ...SEC_HEADERS,
        });
        return res.end(content);
      }

      if (path === "/api/feeds/nftables-set.nft.sig" && method === "GET") {
        const { signature } = hub.generateNftablesFeed();
        res.writeHead(200, { "Content-Type": "text/plain", ...SEC_HEADERS });
        return res.end(signature + "\n");
      }

      const det = opts.detections;
      const detFeed = /^\/api\/feeds\/(detections\.json|suricata\.rules)(\.sig)?$/.exec(path);
      if (det && detFeed && method === "GET") {
        const { content, signature } = detFeed[1] === "detections.json" ? det.feed() : det.suricataFeed();
        res.writeHead(200, { "Content-Type": detFeed[2] || detFeed[1] !== "detections.json" ? "text/plain" : "application/json", ...(detFeed[2] ? {} : { "X-GTFO-Signature": signature, "X-GTFO-Key-Fingerprint": hub.signer.fingerprint }), ...SEC_HEADERS });
        return res.end(detFeed[2] ? signature + "\n" : content);
      }

      // Detection rules (spec section 8)
      if (path.startsWith("/api/detections")) {
        if (!det) return json(res, 501, { error: "detections are not configured" });
        if (path === "/api/detections" && method === "GET") {
          requireConsoleRole(req, "viewer");
          return json(res, 200, { engine: det.engineName, sources: det.sources, rules: det.list() });
        }
        if (path === "/api/detections/coverage" && method === "GET") {
          requireConsoleRole(req, "viewer");
          return json(res, 200, { sources: await det.coverage(url.searchParams.get("fresh") === "1") });
        }
        if (path === "/api/detections/frameworks" && method === "GET") {
          requireConsoleRole(req, "viewer");
          return json(res, 200, { frameworks: det.frameworks() });
        }
        if (path === "/api/detections/alerts" && method === "GET") {
          requireConsoleRole(req, "viewer");
          try { return json(res, 200, { alerts: await det.alerts() }); } catch (e) { return json(res, 502, { error: `detection engine: ${(e as Error).message}` }); }
        }
        if (path === "/api/detections/engine" && method === "PUT") {
          const ctx = requireConsoleRole(req, "admin");
          if (!opts.setDetectionEngine) return json(res, 501, { error: "the detection engine is fixed in this deployment" });
          let cfg: EngineConfig;
          try { cfg = parseEngineConfig(JSON.parse(await readBody(req))); opts.setDetectionEngine(cfg); } catch (e) { return json(res, 400, { error: (e as Error).message }); }
          log(`detection engine: ${cfg.engine} set by ${ctx.actor}`);
          return json(res, 200, { ok: true, engine: det.engineName });
        }
        if (path === "/api/detections/import" && method === "POST") {
          const cycle = bearer(req, opts.tradecraftToken);
          const ctx = cycle ? null : requireConsoleRole(req, "operator");
          const b = JSON.parse(await readBody(req)) as { pack?: unknown; files?: unknown; origin?: unknown };
          if (cycle && !/^artrekha-/.test(String(b.pack ?? ""))) throw new AuthError(403, "RBAC_DENIED: this token imports only packs named artrekha-*");
          const by = cycle ? "artrekha" : ctx!.viaMachine ? "machine" : ctx!.actor;
          return json(res, 200, det.importPack(String(b.pack ?? ""), b.files as PackFile[], by, plain(b.origin ?? "console", 200)));
        }
        const m = /^\/api\/detections\/([a-z0-9-]{1,64})(?:\/(backtest|verdict|tested-outside|approve|rollback|retire|exclusions)(?:\/([a-f0-9]{12}))?)?$/.exec(path);
        if (m && !m[2] && method === "GET") { requireConsoleRole(req, "viewer"); return json(res, 200, det.detail(m[1])); }
        if (m && m[2] && (method === "POST" || (method === "DELETE" && m[2] === "exclusions" && m[3]))) {
          const decision = ["approve", "rollback", "retire", "exclusions"].includes(m[2]);
          const ctx = requireConsoleRole(req, decision ? "approver" : "operator");
          // A verdict or a test claim counts towards an approval: a person has to stand behind it.
          if (ctx.viaMachine && m[2] !== "backtest") throw new AuthError(403, "RBAC_DENIED: sign in");
          const b = JSON.parse((await readBody(req)) || "{}") as Record<string, unknown>;
          const by = ctx.viaMachine ? "machine" : ctx.actor;
          if (m[2] === "backtest") {
            try { return json(res, 200, await det.backtest(m[1], Number(b.days ?? 14), by)); }
            catch (e) { if (e instanceof AuthError) throw e; return json(res, 502, { error: `detection engine: ${(e as Error).message}` }); }
          }
          if (m[2] === "verdict") return json(res, 200, det.verdict(m[1], String(b.group ?? ""), b.verdict, b.note, by));
          if (m[2] === "tested-outside") return json(res, 200, det.testedOutside(m[1], b.note, by));
          if (m[2] === "approve") return json(res, 200, await det.approve(m[1], Number(b.version), by));
          if (m[2] === "rollback") return json(res, 200, await det.rollback(m[1], Number(b.version), by));
          if (m[2] === "retire") return json(res, 200, await det.retire(m[1], b.reason, by));
          if (method === "DELETE") { await det.endExclusion(m[1], m[3], by); return json(res, 200, { ok: true }); }
          return json(res, 201, await det.exclude(m[1], b, by));
        }
        return json(res, 404, { error: "not found" });
      }

      // Fence release (spec section 4.3, approver)
      const fenceRelease = path.match(/^\/api\/fences\/([^/]+)\/release$/);
      if (fenceRelease && method === "POST") {
        const ctx = requireConsoleRole(req, "approver");
        const fence = await hub.releaseFenceWithExpiryMr(fenceRelease[1], ctx.actor);
        if (!fence) return json(res, 404, { error: "fence not found or not active" });
        return json(res, 200, fence);
      }

      // Fences the safety rails refused, waiting for an approver (spec 4.4)
      if (path === "/api/reviews" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, { reviews: [...hub.reviews.values()].reverse() });
      }
      const reviewMatch = path.match(/^\/api\/reviews\/([^/]+)\/(approve|reject)$/);
      if (reviewMatch && method === "POST") {
        const ctx = requireConsoleRole(req, "approver");
        const out = hub.decideReview(reviewMatch[1], reviewMatch[2] === "approve", ctx.actor);
        if (out.error) return json(res, out.review ? 409 : 404, { error: out.error });
        log(`review ${reviewMatch[1]}: ${reviewMatch[2]} by ${ctx.actor}`);
        if (out.fence && gitlab) void hub.openFenceMr(out.fence.id).catch((e: Error) => log(`fence MR: ${e.message}`));
        return json(res, 200, out);
      }

      // List watches
      if (path === "/api/watches" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, { watches: [...hub.watches.values()] });
      }

      // List fences
      if (path === "/api/fences" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, { fences: [...hub.fences.values()] });
      }

      // Recent GTFO events / audit trail
      if (path === "/api/events" && method === "GET") {
        requireConsoleRole(req, "viewer");
        const lim = Math.min(1000, Math.max(1, Number(url.searchParams.get("limit") ?? 200)));
        const comp = url.searchParams.get("component");
        const filtered = comp ? hub.events.filter((e) => e.component === comp) : hub.events;
        return json(res, 200, { events: filtered.slice(-lim).reverse() });
      }

      // Profile synthesizer (spec section 5)
      if (path === "/api/profiles" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, { candidates: synthesizer ? synthesizer.listCandidates() : [] });
      }

      if (path === "/api/profiles/synthesize" && method === "POST") {
        const ctx = requireConsoleRole(req, "operator");
        if (!synthesizer) return json(res, 501, { error: "synthesizer not configured" });
        const body = JSON.parse(await readBody(req)) as SynthesizeRequest;
        if (![body.client, body.ja4, body.tool, body.campaign].some((v) => typeof v === "string" && v)) {
          return json(res, 400, { error: "client, ja4, tool or campaign is required" });
        }
        // The machine may say for whom it drafts, but never under a person's bare name.
        const createdBy = ctx.viaMachine ? `machine:${plain(body.createdBy ?? "api", 64)}` : ctx.actor;
        const result = await synthesizer.synthesize({ ...body, createdBy });
        log(`synthesize: client=${result.profile.client} confidence=${(result.profile.confidence * 100).toFixed(0)}% replay=${result.replay.passed ? "PASS" : "FAIL"} fps=${result.replay.falsePositives}`);
        return json(res, 200, {
          candidate_id: result.candidateId,
          confidence: result.profile.confidence,
          replay_passed: result.replay.passed,
          false_positives: result.replay.falsePositives,
          rules: result.rules,
          llm_annotation: result.llmAnnotation,
          profile: result.profile,
          replay: result.replay,
          created_by: result.createdBy,
        });
      }

      const pushMatch = path.match(/^\/api\/profiles\/([^/]+)\/push-antex$/);
      if (pushMatch && method === "POST") {
        const ctx = requireConsoleRole(req, "approver");
        if (!synthesizer) return json(res, 501, { error: "synthesizer not configured" });
        // X1: an approver may override the multi-source poisoning gate explicitly in the body.
        const pb = JSON.parse((await readBody(req)) || "{}") as { override_unverified?: boolean };
        const result = await synthesizer.approvePush(pushMatch[1], ctx.actor, pb.override_unverified === true);
        return json(res, result.pushed ? 200 : 400, result);
      }

      const exportMrMatch = path.match(/^\/api\/profiles\/([^/]+)\/export-mr$/);
      if (exportMrMatch && method === "POST") {
        requireConsoleRole(req, "approver");
        if (!synthesizer) return json(res, 501, { error: "synthesizer not configured" });
        if (!gitlab) return json(res, 501, { error: "GitLab not configured" });
        const result = await synthesizer.exportRulesMr(exportMrMatch[1], gitlab);
        return json(res, result.exported ? 200 : 400, result);
      }

      // IaC pre-MR dry-run validation (spec 4.2, 4.3)
      if (path === "/api/iac/dry-run" && method === "POST") {
        requireConsoleRole(req, "operator");
        const body = JSON.parse(await readBody(req)) as { context: FenceContext; backends?: string[] };
        if (!body.context || !Array.isArray(body.context.indicators)) {
          return json(res, 400, { error: "context with indicators required" });
        }
        const result = await runPreMrDryRun(body.context, body.backends ?? ["pfsense", "nftables"], dryRunOpts);
        return json(res, result.ok ? 200 : 422, result);
      }

      // Architecture capability report (spec section 6)
      if (path === "/api/architecture" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, { report: hub.getArchitectureReport() });
      }

      if (path === "/api/architecture" && method === "POST") {
        requireConsoleRole(req, "operator");
        const body = JSON.parse(await readBody(req)) as { report: Record<string, unknown> };
        if (!body.report || typeof body.report !== "object") {
          return json(res, 400, { error: "report object required" });
        }
        hub.setArchitectureReport(body.report);
        return json(res, 200, { ok: true, report: body.report });
      }

      // Purple loop scorecard (spec Phase 4)
      if (path === "/api/scorecard/run" && method === "POST") {
        if (!authed(req)) return json(res, 401, { error: "unauthorized" });
        // In a throwaway hub: a self-test must not fence, open MRs, or approve anything in production.
        const scorecard = await runIsolatedScorecard();
        log(`scorecard: ${scorecard.runId} score=${(scorecard.score * 100).toFixed(0)}% passed=${scorecard.passed}`);
        return json(res, 200, scorecard);
      }

      // Safety rails config
      if (path === "/api/safety" && method === "GET") {
        requireConsoleRole(req, "viewer");
        return json(res, 200, { config: hub.planner.config });
      }

      // Telemetry health
      if (path === "/api/telemetry/health" && method === "GET") {
        requireConsoleRole(req, "viewer");
        const th = await hub.store.health();
        return json(res, 200, th);
      }

      // Static web console (fall through to index.html for SPA routing)
      if (webDir && method === "GET") {
        const safePath = path.replace(/\.\./g, "").replace(/^\/+/, "");
        const filePath = join(webDir, safePath || "index.html");
        if (existsSync(filePath) && !filePath.includes("..")) {
          const ext = filePath.split(".").pop() ?? "";
          const mime: Record<string, string> = { html: "text/html", js: "application/javascript", css: "text/css", svg: "image/svg+xml", png: "image/png", woff2: "font/woff2", woff: "font/woff", json: "application/json" };
          res.writeHead(200, { "Content-Type": mime[ext] ?? "application/octet-stream", ...SEC_HEADERS });
          return res.end(readFileSync(filePath));
        }
        const indexPath = join(webDir, "index.html");
        if (existsSync(indexPath)) {
          res.writeHead(200, { "Content-Type": "text/html", ...SEC_HEADERS });
          return res.end(readFileSync(indexPath));
        }
      }

      json(res, 404, { error: "not found" });
    } catch (e) {
      if (e instanceof AuthError) {
        const headers: Record<string, string> = e.message === "FEED_AUTH_REQUIRED" ? { "WWW-Authenticate": 'Basic realm="gtfo-feeds"' } : {};
        if (e.status === 413) headers.Connection = "close";
        return json(res, e.status, { error: e.message }, headers);
      }
      if (e instanceof SyntaxError) return json(res, 400, { error: "invalid JSON" });
      log(`API error: ${(e as Error).stack}`);
      json(res, 500, { error: "internal server error" });
    }
  };

  const server = opts.tls
    ? createTlsServer({ cert: opts.tls.cert, key: opts.tls.key, minVersion: "TLSv1.2" }, handler)
    : createServer(handler);

  return { server, accounts, ensureSetupToken };
}
