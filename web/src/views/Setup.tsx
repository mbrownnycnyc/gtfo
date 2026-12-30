// First-run setup wizard: unlock -> admin -> engagement -> telemetry (bundled Loki vs external)
// -> containment & ANTEX -> approver -> review config -> hand off. Runs before any session exists.
import { useEffect, useId, useMemo, useState, type ReactNode } from "react";
import { AlertTriangle, Check, ChevronRight, KeyRound, Shield } from "lucide-react";
import {
  setupApi,
  setSetupToken,
  type GtfoAnswers,
  type SetupDone,
  type SetupPreview,
  type TelemetryChoice,
} from "../setupApi";

const STEPS = [
  "Unlock",
  "Admin",
  "Engagement",
  "Telemetry",
  "Containment",
  "Approver",
  "Review config",
  "Hand off",
];

const DEFAULT_ROE = [
  "Never inline: GTFO never sits in the live client-to-origin request path.",
  "ANTEX-signaled only: ANTEX owns client classification; GTFO acts strictly on ANTEX signals.",
  "Architecture-aware scope: activate only containment targets relevant to the engagement.",
  "Safety rails: refuse allowlisted, management, and protected infrastructure CIDRs.",
  "Two-person and 0-FP gates: synthesized profiles require 0 false positives and two-person signing.",
];

const initialAnswers = (): GtfoAnswers => ({
  engagement: "antex-edge-lab",
  roe_ack: false,
  telemetry_mode: "bundled_loki",
  telemetry_url: "http://loki:3100",
  antex_url: "http://203.0.113.10:8950",
  antex_ingest_token: "",
  fence_mode: "two_speed",
  iac_backends: ["pfsense", "nftables"],
  allowlist_cidrs: "",
  management_cidrs: "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
  infra_ips: "",
  cdn_quarantine_asns: "",
  cdn_cidrs: "",
  fenceable_cidrs: "",
  max_fences_per_hour: 20,
  max_mrs_per_hour: 10,
  gitlab_url: "",
  gitlab_project_id: "",
  gitlab_target_branch: "main",
  llm_annotate: false,
  litellm_url: "http://198.51.100.139:4000",
  litellm_model: "glm-5.3",
});

function Field(p: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="sw-field">
      <span className="sw-label">{p.label}</span>
      {p.children}
      {p.hint && <span className="sw-hint">{p.hint}</span>}
    </label>
  );
}

function PurpleShieldHero() {
  const uid = useId().replace(/:/g, "");
  const g = `pg-${uid}`;
  const f = `pf-${uid}`;
  return (
    <svg width={132} height={110} viewBox="0 0 120 120" role="img" aria-label="GTFO purple shield emblem">
      <defs>
        <linearGradient id={g} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#d8b4fe" />
          <stop offset="50%" stopColor="#c084fc" />
          <stop offset="100%" stopColor="#9333ea" />
        </linearGradient>
        <linearGradient id={f} x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#9333ea" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#0a0514" stopOpacity="0.95" />
        </linearGradient>
      </defs>
      <path d="M60 12 L102 28 V58 C102 82 84 99 60 108 C36 99 18 82 18 58 V28 Z" fill={`url(#${f})`} stroke={`url(#${g})`} strokeWidth={3.2} strokeLinejoin="round" />
      <path d="M60 22 L92 34 V58 C92 77 78 90 60 98 C42 90 28 77 28 58 V34 Z" fill="none" stroke={`url(#${g})`} strokeWidth={1.3} strokeOpacity={0.55} />
      <circle cx="60" cy="58" r="11" fill="#0a0514" stroke={`url(#${g})`} strokeWidth={2.2} />
      <circle cx="60" cy="58" r="3.8" fill={`url(#${g})`} />
    </svg>
  );
}

export function SetupView({
  loopback,
  tokenFile,
  canMock,
  onUseMock,
  onDone,
}: {
  loopback: boolean;
  tokenFile?: string | null;
  canMock: boolean;
  onUseMock: () => void;
  onDone: () => void;
}) {
  const [step, setStep] = useState(0);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [tok, setTok] = useState("");
  const [roe, setRoe] = useState<string[]>(DEFAULT_ROE);
  const [admin, setAdmin] = useState<string | null>(null);
  const [approver, setApprover] = useState<string | null>(null);
  const [bundledLokiUrl, setBundledLokiUrl] = useState("http://loki:3100");
  const [au, setAu] = useState("admin");
  const [ap, setAp] = useState("");
  const [ap2, setAp2] = useState("");
  const [pu, setPu] = useState("");
  const [pp, setPp] = useState("");
  const [a, setA] = useState<GtfoAnswers>(initialAnswers);
  const [pv, setPv] = useState<SetupPreview | null>(null);
  const [done, setDone] = useState<SetupDone | null>(null);

  const run = async (fn: () => Promise<void>) => {
    setErr(null);
    setBusy(true);
    try { await fn(); }
    catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };

  const enter = async () => {
    const s = await setupApi.state();
    setRoe(s.roe?.length ? s.roe : DEFAULT_ROE);
    setAdmin(s.admin);
    setApprover(s.approver);
    if (s.defaults?.bundled_loki_url) setBundledLokiUrl(s.defaults.bundled_loki_url);
    setA((prev) => ({
      ...prev,
      telemetry_url: prev.telemetry_mode === "bundled_loki" ? (s.defaults?.bundled_loki_url ?? prev.telemetry_url) : prev.telemetry_url,
      antex_url: s.defaults?.antex_url ?? prev.antex_url,
    }));
    setStep(s.admin ? 2 : 1);
  };

  useEffect(() => {
    if (loopback) void run(enter);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const back = () => {
    setErr(null);
    setStep(Math.max(admin ? 2 : 0, step - 1));
  };

  const toggleBackend = (bk: string) => {
    setA((prev) => {
      const has = prev.iac_backends.includes(bk);
      const next = has ? prev.iac_backends.filter((x) => x !== bk) : [...prev.iac_backends, bk];
      return { ...prev, iac_backends: next };
    });
  };

  const setTelemetryMode = (mode: TelemetryChoice) => {
    setA((prev) => ({
      ...prev,
      telemetry_mode: mode,
      telemetry_url: mode === "bundled_loki"
        ? bundledLokiUrl
        : mode === "external_loki"
          ? (prev.telemetry_url && prev.telemetry_url !== bundledLokiUrl ? prev.telemetry_url : "http://198.51.100.113:3100")
          : mode === "external_elastic"
            ? (prev.telemetry_url && prev.telemetry_url !== bundledLokiUrl ? prev.telemetry_url : "http://198.51.100.113:9200")
            : "",
    }));
  };

  const stepper = useMemo(
    () => (
      <ol className="sw-stages">
        {STEPS.map((label, i) => (
          <li key={label} className={i === step ? "current" : i < step ? "done" : ""}>
            <span className="sw-stage-num">{i < step ? <Check size={12} /> : i + 1}</span>
            {label}
          </li>
        ))}
      </ol>
    ),
    [step],
  );

  return (
    <div className="sw-shell">
      <header className="sw-header">
        <div className="sw-brand">
          <span className="brand-icon"><Shield size={16} /></span>
          <span>GTFO Setup Wizard</span>
        </div>
        {canMock && <button className="btn btn-sm" onClick={onUseMock}>Preview in MOCK mode</button>}
      </header>
      <div className="sw-body">
        <aside className="sw-rail">
          {stepper}
          <p className="sw-rail-note">
            Two-person setup: admin drafts the containment & telemetry config, approver locks separation of duties.
          </p>
        </aside>
        <main className="sw-main">
          {err && (
            <div className="sw-errors">
              <AlertTriangle size={16} />
              <div>{err}</div>
            </div>
          )}

          {step === 0 && (
            <div className="sw-card">
              <div className="sw-hero"><PurpleShieldHero /></div>
              <h2><KeyRound size={18} /> Unlock first-run setup</h2>
              <p>Enter the one-time setup token printed in the container log or stored at <span className="mono">{tokenFile ?? "/data/setup-token"}</span>.</p>
              <Field label="Setup token" hint="Example: journalctl -t gtfo-control -n 30">
                <input className="input mono" value={tok} onChange={(e) => setTok(e.target.value)} autoFocus />
              </Field>
              <div className="sw-actions">
                <button className="btn btn-primary" disabled={!tok.trim() || busy} onClick={() => { setSetupToken(tok); void run(enter); }}>
                  Unlock <ChevronRight size={14} />
                </button>
              </div>
            </div>
          )}

          {step === 1 && (
            <div className="sw-card">
              <h2>Create first administrator</h2>
              <p>This account manages GTFO users and system guardrails. Password must be at least 12 characters.</p>
              <div className="sw-grid">
                <Field label="Admin username"><input className="input" value={au} onChange={(e) => setAu(e.target.value)} /></Field>
                <div />
                <Field label="Password"><input className="input" type="password" value={ap} onChange={(e) => setAp(e.target.value)} /></Field>
                <Field label="Confirm password"><input className="input" type="password" value={ap2} onChange={(e) => setAp2(e.target.value)} /></Field>
              </div>
              <div className="sw-actions">
                <button
                  className="btn btn-primary"
                  disabled={busy || !au.trim() || ap.length < 12 || ap !== ap2}
                  onClick={() => void run(async () => { await setupApi.admin(au.trim(), ap); setAdmin(au.trim()); setStep(2); })}
                >
                  Create admin <ChevronRight size={14} />
                </button>
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="sw-card">
              <h2>Engagement & Rules of Engagement</h2>
              <p>Identify this containment deployment and confirm the core out-of-band invariants.</p>
              <Field label="Engagement slug" hint="Lowercase letters, digits, . _ - (e.g. antex-edge-lab)">
                <input className="input mono" value={a.engagement} onChange={(e) => setA({ ...a, engagement: e.target.value })} />
              </Field>
              <div className="sw-panel">
                <div className="sw-label">GTFO Rules of Engagement</div>
                <ol className="sw-rules">{roe.map((r) => <li key={r}>{r}</li>)}</ol>
              </div>
              <label className="sw-check">
                <input type="checkbox" checked={a.roe_ack} onChange={(e) => setA({ ...a, roe_ack: e.target.checked })} />
                I acknowledge that GTFO remains strictly out-of-band and ANTEX-signaled only.
              </label>
              <div className="sw-actions">
                <button className="btn" onClick={back}>Back</button>
                <button className="btn btn-primary" disabled={!a.engagement.trim() || !a.roe_ack || busy} onClick={() => setStep(3)}>
                  Next <ChevronRight size={14} />
                </button>
              </div>
            </div>
          )}

          {step === 3 && (
            <div className="sw-card">
              <h2>Telemetry Store Selection</h2>
              <p>Choose whether GTFO stores ECS events and lead-up history in the bundled lightweight Loki instance or binds to an existing external store.</p>
              <div className="sw-choice-grid">
                <button type="button" className={`sw-choice ${a.telemetry_mode === "bundled_loki" ? "selected" : ""}`} onClick={() => setTelemetryMode("bundled_loki")}>
                  <strong>Bundled Loki (Recommended)</strong>
                  <span className="small">Self-contained Loki sidecar on {bundledLokiUrl}</span>
                </button>
                <button type="button" className={`sw-choice ${a.telemetry_mode === "external_loki" ? "selected" : ""}`} onClick={() => setTelemetryMode("external_loki")}>
                  <strong>External Loki</strong>
                  <span className="small">Bind to central estate Loki (e.g. 198.51.100.113:3100)</span>
                </button>
                <button type="button" className={`sw-choice ${a.telemetry_mode === "external_elastic" ? "selected" : ""}`} onClick={() => setTelemetryMode("external_elastic")}>
                  <strong>External Elastic</strong>
                  <span className="small">Bind to existing Elasticsearch cluster</span>
                </button>
                <button type="button" className={`sw-choice ${a.telemetry_mode === "memory" ? "selected" : ""}`} onClick={() => setTelemetryMode("memory")}>
                  <strong>In-memory (ephemeral)</strong>
                  <span className="small">Lab / smoke-test only; resets on restart</span>
                </button>
              </div>
              {(a.telemetry_mode === "external_loki" || a.telemetry_mode === "external_elastic" || a.telemetry_mode === "bundled_loki") && (
                <Field label="Telemetry URL" hint={a.telemetry_mode === "bundled_loki" ? "Managed by Compose/NixOS sidecar" : "HTTP(S) endpoint reachable from GTFO"}>
                  <input
                    className="input mono"
                    disabled={a.telemetry_mode === "bundled_loki"}
                    value={a.telemetry_url}
                    onChange={(e) => setA({ ...a, telemetry_url: e.target.value })}
                  />
                </Field>
              )}
              <div className="sw-actions">
                <button className="btn" onClick={back}>Back</button>
                <button className="btn btn-primary" disabled={busy || ((a.telemetry_mode === "external_loki" || a.telemetry_mode === "external_elastic") && !a.telemetry_url.trim())} onClick={() => setStep(4)}>
                  Next <ChevronRight size={14} />
                </button>
              </div>
            </div>
          )}

          {step === 4 && (
            <div className="sw-card">
              <h2>Containment, ANTEX Relay & Safety Rails</h2>
              <p>Configure ANTEX linkage, Option B/A containment mode, IaC targets, and protected CIDRs.</p>
              <div className="sw-grid">
                <Field label="ANTEX control URL" hint="Sensor relay + profile candidate queue">
                  <input className="input mono" value={a.antex_url} onChange={(e) => setA({ ...a, antex_url: e.target.value })} />
                </Field>
                <Field label="ANTEX ingest token (optional)" hint="Stored mode 0600 on /data; blank: GTFO_ANTEX_INGEST_TOKEN from the environment">
                  <input className="input mono" type="password" value={a.antex_ingest_token} onChange={(e) => setA({ ...a, antex_ingest_token: e.target.value })} />
                </Field>
                <Field label="Containment mode">
                  <select className="select" value={a.fence_mode} onChange={(e) => setA({ ...a, fence_mode: e.target.value as "two_speed" | "pure_mr" })}>
                    <option value="two_speed">Option B: Two-speed (signed TTL feed + GitLab MR)</option>
                    <option value="pure_mr">Option A: Pure MR (GitLab CI apply only)</option>
                  </select>
                </Field>
                <Field label="Max fences / hour & MRs / hour">
                  <div className="form-row">
                    <input className="input mono" style={{ width: 90 }} type="number" min={1} max={1000} value={a.max_fences_per_hour} onChange={(e) => setA({ ...a, max_fences_per_hour: Number(e.target.value) })} />
                    <input className="input mono" style={{ width: 90 }} type="number" min={1} max={500} value={a.max_mrs_per_hour} onChange={(e) => setA({ ...a, max_mrs_per_hour: Number(e.target.value) })} />
                  </div>
                </Field>
              </div>
              <div className="sw-field">
                <span className="sw-label">IaC containment targets</span>
                <div className="form-row">
                  {["pfsense", "nftables", "haproxy", "cloudflare"].map((bk) => (
                    <label key={bk} className="check-row">
                      <input type="checkbox" checked={a.iac_backends.includes(bk)} onChange={() => toggleBackend(bk)} />
                      {bk}
                    </label>
                  ))}
                </div>
              </div>
              <div className="sw-grid">
                <Field label="Management CIDRs (never fenced)"><input className="input mono" value={a.management_cidrs} onChange={(e) => setA({ ...a, management_cidrs: e.target.value })} /></Field>
                <Field label="Allowlist CIDRs (never fenced)"><input className="input mono" placeholder="e.g. 198.51.100.0/28" value={a.allowlist_cidrs} onChange={(e) => setA({ ...a, allowlist_cidrs: e.target.value })} /></Field>
                <Field label="Protected infra IPs"><input className="input mono" placeholder="e.g. 198.51.100.113, 198.51.100.146" value={a.infra_ips} onChange={(e) => setA({ ...a, infra_ips: e.target.value })} /></Field>
                <Field label="CDN quarantine ASNs (downgrade to L7)"><input className="input mono" placeholder="e.g. AS13335" value={a.cdn_quarantine_asns} onChange={(e) => setA({ ...a, cdn_quarantine_asns: e.target.value })} /></Field>
                <Field label="CDN ranges (with ASNs but no ranges, every fence is L7)"><input className="input mono" placeholder="e.g. 104.16.0.0/13" value={a.cdn_cidrs} onChange={(e) => setA({ ...a, cdn_cidrs: e.target.value })} /></Field>
                <Field label="Fenceable ranges inside management"><input className="input mono" placeholder="e.g. 203.0.113.0/24" value={a.fenceable_cidrs} onChange={(e) => setA({ ...a, fenceable_cidrs: e.target.value })} /></Field>
              </div>
              <label className="sw-check">
                <input type="checkbox" checked={a.llm_annotate} onChange={(e) => setA({ ...a, llm_annotate: e.target.checked })} />
                Enable optional LiteLLM advisory annotations in Profile Synthesizer
              </label>
              {a.llm_annotate && (
                <div className="sw-grid">
                  <Field label="LiteLLM URL"><input className="input mono" value={a.litellm_url} onChange={(e) => setA({ ...a, litellm_url: e.target.value })} /></Field>
                  <Field label="Model"><input className="input mono" value={a.litellm_model} onChange={(e) => setA({ ...a, litellm_model: e.target.value })} /></Field>
                </div>
              )}
              <div className="sw-actions">
                <button className="btn" onClick={back}>Back</button>
                <button className="btn btn-primary" disabled={busy || a.iac_backends.length === 0} onClick={() => setStep(approver ? 6 : 5)}>
                  Next <ChevronRight size={14} />
                </button>
              </div>
            </div>
          )}

          {step === 5 && (
            <div className="sw-card">
              <h2>Create second-person approver</h2>
              <p>Separation of duties requires a distinct approver account (different from <span className="mono">{admin}</span>) to release fences and sign ANTEX profile pushes.</p>
              {approver ? (
                <p>Approver <span className="mono">{approver}</span> already exists.</p>
              ) : (
                <div className="sw-grid">
                  <Field label="Approver username"><input className="input" value={pu} onChange={(e) => setPu(e.target.value)} /></Field>
                  <Field label="Password (min 12 chars)"><input className="input" type="password" value={pp} onChange={(e) => setPp(e.target.value)} /></Field>
                </div>
              )}
              <div className="sw-actions">
                <button className="btn" onClick={back}>Back</button>
                {approver ? (
                  <button className="btn btn-primary" onClick={() => void run(async () => { const p = await setupApi.preview(a); setPv(p); setStep(6); })}>
                    Preview config <ChevronRight size={14} />
                  </button>
                ) : (
                  <button
                    className="btn btn-primary"
                    disabled={busy || !pu.trim() || pp.length < 12 || pu.trim() === admin}
                    onClick={() => void run(async () => {
                      await setupApi.approver(pu.trim(), pp);
                      setApprover(pu.trim());
                      const p = await setupApi.preview(a);
                      setPv(p);
                      setStep(6);
                    })}
                  >
                    Create approver & preview <ChevronRight size={14} />
                  </button>
                )}
              </div>
            </div>
          )}

          {step === 6 && (
            <div className="sw-card">
              <h2>Review GTFO configuration</h2>
              <p>Verify the telemetry binding, containment mode, and safety guardrails before sealing setup.</p>
              {!pv ? (
                <button className="btn btn-primary" disabled={busy} onClick={() => void run(async () => setPv(await setupApi.preview(a)))}>Generate preview</button>
              ) : (
                <>
                  <div className="sw-block">
                    <div className="sw-block-title">Runtime config (secrets omitted)</div>
                    <pre className="sw-yaml">{pv.config_json}</pre>
                    <div className="sw-hash">SHA-256: {pv.hash}</div>
                  </div>
                  <div className="sw-actions">
                    <button className="btn" onClick={() => setStep(4)}>Edit settings</button>
                    <button
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => void run(async () => {
                        const res = await setupApi.complete(a, pv.hash);
                        setDone(res);
                        setStep(7);
                      })}
                    >
                      Confirm & apply configuration <ChevronRight size={14} />
                    </button>
                  </div>
                </>
              )}
            </div>
          )}

          {step === 7 && done && (
            <div className="sw-card">
              <h2>GTFO setup complete</h2>
              <p>{done.next}</p>
              <div className="sw-panel small stack">
                <div>Telemetry mode: <span className="mono">{done.telemetry_mode}</span></div>
                <div>Containment mode: <span className="mono">{done.fence_mode}</span></div>
                <div>Admin: <span className="mono">{done.drafter}</span> | Approver: <span className="mono">{done.approver}</span></div>
                <div>Config hash: <span className="mono">{done.hash}</span></div>
              </div>
              <div className="sw-actions">
                <button className="btn btn-primary" onClick={onDone}>Proceed to sign in <ChevronRight size={14} /></button>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
