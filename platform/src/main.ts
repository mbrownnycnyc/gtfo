// GTFO launcher: node platform/src/main.ts <role>
//   control  control plane API + console             GTFO_CONTROL_LISTEN (127.0.0.1:8960), GTFO_DATA_DIR
//   all      everything in one process (local lab)
// Shared: GTFO_INGEST_TOKEN (>= 16 chars), GTFO_TELEMETRY_BACKEND (memory|loki|elastic),
//         GTFO_TELEMETRY_URL, GTFO_BUNDLED_LOKI_URL, GTFO_ANTEX_URL, GTFO_ANTEX_INGEST_TOKEN,
//         GTFO_FENCE_MODE (two_speed|pure_mr), GTFO_MAX_FENCES_PER_HOUR, GTFO_MAX_MRS_PER_HOUR,
//         GTFO_GITLAB_URL, GTFO_GITLAB_PROJECT_ID, GTFO_GITLAB_TOKEN, GTFO_GITLAB_TARGET_BRANCH,
//         GTFO_SYNTH_LLM_ANNOTATE, GTFO_LITELLM_URL, GTFO_LITELLM_MODEL, GTFO_LITELLM_API_KEY,
//         GTFO_TLS_CERT + GTFO_TLS_KEY (PEM paths; console serves HTTPS, cookies Secure), GTFO_COOKIE_SECURE,
//         GTFO_FEATURES, GTFO_ARCHITECTURE_PATH, GTFO_TELEMETRY_API_KEY (Elastic),
//         GTFO_FEED_USER, GTFO_FEED_PASSWORD, GTFO_MIN_BENIGN_RECORDS, GTFO_IAC_PATH,
//         GTFO_PFSENSE_PROVIDER (native|restapi), GTFO_PFSENSE_INTERFACES, GTFO_PFSENSE_URL,
//         GTFO_DETECT_API_KEY, GTFO_LOKI_RULES_DIR, GTFO_PACKS_DIR, GTFO_RESERVED_APPROVERS,
//         GTFO_PFSENSE_API_KEY, GTFO_CLOUDFLARE_ACCOUNT_ID, GTFO_CLOUDFLARE_API_TOKEN.
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { Hub } from "./control/hub.ts";
import { Accounts, type Role } from "./control/accounts.ts";
import { createGtfoServer } from "./control/server.ts";
import { tlsFromEnv } from "./shared/tls.ts";
import { createStore } from "./telemetry/store.ts";
import { GitLabMrOrchestrator } from "./iac/gitlab.ts";
import { ProfileSynthesizer } from "./synthesizer/synthesizer.ts";
import { Signer } from "./shared/signing.ts";
import { DetectionManager, readFrameworks, readPacks } from "./detections/manager.ts";
import { antexSource, createEngine, parseEngineConfig, type EngineConfig } from "./detections/engines.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const role = process.argv[2] ?? "all";
const env = (k: string, d?: string) => (process.env[k] ? process.env[k] : d);
const log = (s: string) => process.stdout.write(`${new Date().toISOString()} gtfo[${role}] ${s}\n`);
const dataDir = resolve(env("GTFO_DATA_DIR", join(ROOT, "data"))!);
mkdirSync(dataDir, { recursive: true });

type PersistedRuntime = {
  telemetry?: { backend?: string; url?: string | null };
  antex?: { url?: string | null };
  containment?: { fence_mode?: "two_speed" | "pure_mr"; iac_backends?: string[]; max_fences_per_hour?: number; max_mrs_per_hour?: number };
  gitlab?: { url?: string; project_id?: string | null; target_branch?: string } | null;
  synthesizer?: { llm_annotate?: boolean; litellm_url?: string | null; litellm_model?: string };
};

function loadJson<T>(path: string): T | null {
  if (!existsSync(path)) return null;
  try { return JSON.parse(readFileSync(path, "utf8")) as T; } catch { return null; }
}

async function secrets(): Promise<{ ingestToken: string }> {
  const f = join(dataDir, "secrets.json");
  const supplied = !!env("GTFO_INGEST_TOKEN");
  if (!supplied && !existsSync(f)) {
    const s = { ingestToken: randomBytes(24).toString("base64url") };
    writeFileSync(f + ".tmp", JSON.stringify(s, null, 1), { mode: 0o600 });
    renameSync(f + ".tmp", f);
  }
  const s = existsSync(f) ? JSON.parse(readFileSync(f, "utf8")) : {};
  const ingestToken = env("GTFO_INGEST_TOKEN", s.ingestToken)!;
  if (ingestToken.length < 16) { log("fatal: GTFO_INGEST_TOKEN must be at least 16 characters"); process.exit(2); }
  if ((env("GTFO_TRADECRAFT_TOKEN")?.length ?? 16) < 16) { log("fatal: GTFO_TRADECRAFT_TOKEN must be at least 16 characters"); process.exit(2); }
  return { ingestToken };
}

const S = await secrets();
const persisted = loadJson<PersistedRuntime>(join(dataDir, "runtime-config.json"));
const setupSecrets = loadJson<{ antexIngestToken?: string }>(join(dataDir, "setup-secrets.json"));

const telemetryBackend = persisted?.telemetry?.backend ?? env("GTFO_TELEMETRY_BACKEND");
const telemetryUrl = persisted?.telemetry?.url ?? env("GTFO_TELEMETRY_URL");
const store = createStore(telemetryBackend, telemetryUrl ?? undefined, env("GTFO_TELEMETRY_API_KEY"));
const signer = new Signer(join(dataDir, "keys"));

const gitlabUrl = persisted?.gitlab?.url ?? env("GTFO_GITLAB_URL");
const gitlabProject = persisted?.gitlab?.project_id ?? env("GTFO_GITLAB_PROJECT_ID");
const gitlabToken = env("GTFO_GITLAB_TOKEN");
const gitlab = gitlabUrl && gitlabProject && gitlabToken
  ? new GitLabMrOrchestrator(
      { url: gitlabUrl, projectId: gitlabProject, token: gitlabToken, targetBranch: persisted?.gitlab?.target_branch ?? env("GTFO_GITLAB_TARGET_BRANCH", "main")!, pathPrefix: env("GTFO_IAC_PATH") },
      signer,
    )
  : undefined;

const defaultFenceMode = (persisted?.containment?.fence_mode ?? env("GTFO_FENCE_MODE")) === "pure_mr" ? "pure_mr" : "two_speed";
const iacBackends = persisted?.containment?.iac_backends?.length
  ? persisted.containment.iac_backends
  : (env("GTFO_IAC_BACKENDS", "pfsense,nftables") ?? "pfsense,nftables").split(",").map((s) => s.trim()).filter(Boolean);

const antexRelayUrl = persisted?.antex?.url ?? env("GTFO_ANTEX_URL");
const antexIngestToken = setupSecrets?.antexIngestToken ?? env("GTFO_ANTEX_INGEST_TOKEN");

// Live pre-MR validation (spec 4.2). Without credentials only the schema is checked.
const pfUrl = env("GTFO_PFSENSE_URL"), pfKey = env("GTFO_PFSENSE_API_KEY");
const cfAccount = env("GTFO_CLOUDFLARE_ACCOUNT_ID"), cfToken = env("GTFO_CLOUDFLARE_API_TOKEN");
const dryRunOpts = {
  ...(pfUrl && pfKey ? { pfsense: { url: pfUrl, apiKey: pfKey } } : {}),
  ...(cfAccount && cfToken ? { cloudflare: { accountId: cfAccount, apiToken: cfToken } } : {}),
};

const hub = new Hub(dataDir, store, {
  maxFencesPerHour: persisted?.containment?.max_fences_per_hour ?? Number(env("GTFO_MAX_FENCES_PER_HOUR", "20")),
  maxMrsPerHour: persisted?.containment?.max_mrs_per_hour ?? Number(env("GTFO_MAX_MRS_PER_HOUR", "10")),
  defaultFenceMode,
  antexRelayUrl: antexRelayUrl ?? undefined,
  antexIngestToken,
  gitlab,
  iacBackends,
  dryRunOpts,
  renderOpts: {
    pfsenseProvider: env("GTFO_PFSENSE_PROVIDER") === "restapi" ? "restapi" : "native",
    pfsenseInterfaces: env("GTFO_PFSENSE_INTERFACES", "wan")!.split(",").map((x) => x.trim()).filter(Boolean),
  },
  architecturePath: env("GTFO_ARCHITECTURE_PATH"),
});

const reservedApprovers = env("GTFO_RESERVED_APPROVERS", "")!.split(",").map((s) => s.trim()).filter(Boolean);
const synthesizer = new ProfileSynthesizer(store, hub.signer, {
  llmEnabled: persisted?.synthesizer?.llm_annotate ?? (env("GTFO_SYNTH_LLM_ANNOTATE") === "true"),
  llmUrl: persisted?.synthesizer?.litellm_url ?? env("GTFO_LITELLM_URL"),
  llmModel: persisted?.synthesizer?.litellm_model ?? env("GTFO_LITELLM_MODEL"),
  llmApiKey: env("GTFO_LITELLM_API_KEY"),
  antexUrl: antexRelayUrl ?? undefined,
  antexToken: antexIngestToken,
  statePath: join(dataDir, "candidates.json"),
  minBenignRecords: Number(env("GTFO_MIN_BENIGN_RECORDS", "100")) || 1,
  reservedApprovers,
});

// The engine that runs detection rules (spec section 8): <data>/detection-engine.json, set in the console.
// Without it, the bundled Loki is used when its rules directory is shared with this process.
const enginePath = join(dataDir, "detection-engine.json");
const rulesDir = env("GTFO_LOKI_RULES_DIR");
const engineConfig = (): EngineConfig => {
  const saved = existsSync(enginePath) ? parseEngineConfig(JSON.parse(readFileSync(enginePath, "utf8"))) : null;
  return saved ?? (telemetryBackend === "loki" && telemetryUrl && rulesDir ? { engine: "loki", url: telemetryUrl, rules_dir: rulesDir, sources: [] } : { engine: "none", sources: [] });
};
// ANTEX's records are usable only where GTFO writes them.
const withAntex = (c: EngineConfig) => {
  const here = (c.engine === "loki") === (telemetryBackend === "loki") && !!c.url && c.url.replace(/\/+$/, "") === telemetryUrl?.replace(/\/+$/, "");
  return here ? [...c.sources, antexSource(telemetryBackend!)] : c.sources;
};
let engineCfg: EngineConfig = { engine: "none", sources: [] };
try { engineCfg = engineConfig(); } catch (e) { log(`fatal: detection-engine.json: ${(e as Error).message}`); process.exit(2); }
const packsDir = env("GTFO_PACKS_DIR", join(ROOT, "packs"))!;
const detections = new DetectionManager({
  frameworks: readFrameworks(packsDir),
  statePath: join(dataDir, "detections.json"), signer: hub.signer, engine: createEngine(engineCfg, env("GTFO_DETECT_API_KEY")), sources: withAntex(engineCfg),
  gitlab, emit: (e) => hub.ingest([e]), log, minRecords: Number(env("GTFO_MIN_BENIGN_RECORDS", "100")) || 1, reservedApprovers,
});
for (const p of readPacks(packsDir)) {
  for (const r of detections.importPack(p.pack, p.files, "shipped-pack", "shipped with GTFO").rules) if (r.result.includes("refused") || r.result.includes("fail")) log(`pack ${p.pack}: ${r.path}: ${r.result}: ${r.detail}`);
}
const setDetectionEngine = (cfg: EngineConfig): void => {
  const engine = createEngine(cfg, env("GTFO_DETECT_API_KEY")); // throws before anything is saved
  writeFileSync(enginePath + ".tmp", JSON.stringify(cfg, null, 2), { mode: 0o600 });
  renameSync(enginePath + ".tmp", enginePath);
  detections.configure(engine, withAntex(cfg));
};

const accounts = new Accounts(join(dataDir, "users.json"));
const bootstrap = env("GTFO_BOOTSTRAP_USERS");
if (bootstrap && accounts.count === 0) {
  for (const entry of bootstrap.split(",")) {
    const [u, pw, r] = entry.split(":").map((x) => x.trim());
    if (u && pw && r) {
      try { accounts.create(u, pw, r as Role, "bootstrap"); } catch (e) { log(`bootstrap skip ${u}: ${(e as Error).message}`); }
    }
  }
}

const features = (env("GTFO_FEATURES", "") ?? "").split(",").map((x) => x.trim()).filter(Boolean);

// Every 30s: expire fences, open and retry MRs, turn auto-merge on once a pipeline exists.
setInterval(() => {
  void hub.expireStaleWithMr().then(() => (gitlab ? synthesizer.sweepAutoMerge(gitlab) : undefined))
    .catch((e: Error) => log(`sweep: ${e.message}`));
}, 30_000).unref();
setInterval(() => void detections.sweep().catch((e: Error) => log(`detections: ${e.message}`)), 60_000).unref();

const feedPassword = env("GTFO_FEED_PASSWORD");
if (feedPassword && feedPassword.length < 16) { log("fatal: GTFO_FEED_PASSWORD must be at least 16 characters"); process.exit(2); }
if (!feedPassword) log("warning: the blocklist feeds are readable without credentials (set GTFO_FEED_PASSWORD)");

let tls: ReturnType<typeof tlsFromEnv> = null;
try { tls = tlsFromEnv(process.env); }
catch (e) { log(`fatal: ${(e as Error).message}`); process.exit(2); }

const { server, ensureSetupToken } = createGtfoServer({
  hub,
  ingestToken: S.ingestToken, tradecraftToken: env("GTFO_TRADECRAFT_TOKEN"),
  tls,
  webDir: join(ROOT, "web", "dist"),
  synthesizer,
  gitlab,
  detections,
  setDetectionEngine,
  accounts,
  features,
  requireAuth: true,
  dryRunOpts,
  feedAuth: feedPassword ? { user: env("GTFO_FEED_USER", "gtfo")!, password: feedPassword } : undefined,
  telemetryApiKey: env("GTFO_TELEMETRY_API_KEY"),
  antexIngestToken: env("GTFO_ANTEX_INGEST_TOKEN"),
  bundledLokiUrl: env("GTFO_BUNDLED_LOKI_URL", "http://loki:3100"),
  log,
});
ensureSetupToken();

const listenAddr = env("GTFO_CONTROL_LISTEN", "127.0.0.1:8960")!;
const [host, port] = [listenAddr.slice(0, listenAddr.lastIndexOf(":")), Number(listenAddr.slice(listenAddr.lastIndexOf(":") + 1))];
server.listen(port, host, () => log(`control plane listening on ${tls ? "https" : "http"}://${listenAddr} (mode=${defaultFenceMode}, telemetry=${telemetryBackend ?? "memory"}, features=${features.join(",") || "none"})`));

process.on("unhandledRejection", (e) => log(`unhandled rejection: ${(e as Error)?.stack ?? e}`));
process.on("uncaughtException", (e) => { log(`fatal uncaught: ${e.stack}`); process.exit(1); });
process.on("SIGINT", () => process.exit(0));
process.on("SIGTERM", () => process.exit(0));
