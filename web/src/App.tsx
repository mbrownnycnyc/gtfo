import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Activity, Compass, Cpu, Fence, ListChecks, LogOut, Radio, Settings, Shield } from "lucide-react";
import { api, setMockMode, usePoll, type AuthStatusDto, type Role } from "./api";
import { OverviewView } from "./views/Overview";
import { WatchesView } from "./views/Watches";
import { FencesView } from "./views/Fences";
import { SynthesizerView } from "./views/Synthesizer";
import { DetectionsView } from "./views/Detections";
import { CapabilitiesView } from "./views/Capabilities";
import { SystemView } from "./views/System";
import { SetupView } from "./views/Setup";

type ViewId = "overview" | "watches" | "fences" | "synthesizer" | "detections" | "capabilities" | "system";
type Mod = { id: ViewId; label: string; question: string; icon: typeof Activity };

const MODULES: Mod[] = [
  { id: "overview", label: "Overview", question: "Is containment working, and does anything need me?", icon: Activity },
  { id: "watches", label: "Signals & Lead-Up", question: "Who has ANTEX flagged, and what is their lead-up?", icon: Radio },
  { id: "fences", label: "Fences", question: "What is blocked, expiring, or pending a merge request?", icon: Fence },
  { id: "synthesizer", label: "Synthesizer", question: "What deterministic profiles passed 0-FP shadow replay?", icon: Cpu },
  { id: "detections", label: "Detections", question: "Which log rules run, are they right, and do their logs arrive?", icon: ListChecks },
  { id: "capabilities", label: "Capabilities", question: "Which controls and sensor gaps apply to this target?", icon: Compass },
  { id: "system", label: "System", question: "What guardrails, accounts, and audit events are active?", icon: Settings },
];

const RANK: Record<Role, number> = { viewer: 0, operator: 1, approver: 2, admin: 3 };

function LoginScreen({
  setup,
  canMock,
  onLogin,
  onSetup,
  onUseMock,
}: {
  setup: boolean;
  canMock: boolean;
  onLogin: (u: string, p: string) => Promise<void>;
  onSetup: (u: string, p: string) => Promise<void>;
  onUseMock: () => void;
}) {
  const [u, setU] = useState(setup ? "admin" : "");
  const [p, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      if (setup) await onSetup(u, p);
      await onLogin(u, p);
    } catch (x) {
      setErr((x as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={(e) => void submit(e)}>
        <div className="login-head">
          <span className="brand-icon"><Shield size={16} /></span>
          <h1>GTFO</h1>
        </div>
        <div className="small muted">
          {setup
            ? "First run: create the administrator account (min 12 chars). Add an operator and approver in System for two-person SoD."
            : "Sign in. Your RBAC role controls fence releases, profile synthesis, and ANTEX candidate submission."}
        </div>
        <label className="field">Username<input className="input" autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} autoFocus /></label>
        <label className="field">Password{setup && " (min 12 characters)"}<input className="input" type="password" value={p} onChange={(e) => setP(e.target.value)} /></label>
        {err && <div className="notice notice-error">{err}</div>}
        <button className="btn btn-primary" type="submit" disabled={!u || !p || busy || (setup && p.length < 12)}>
          {setup ? "Create admin" : "Sign in"}
        </button>
        {canMock && (
          <button type="button" className="btn-link" onClick={onUseMock}>Preview in MOCK mode</button>
        )}
      </form>
    </div>
  );
}

export function App() {
  const [view, setView] = useState<ViewId>("overview");
  const [mock, setMock] = useState(false);
  const [auth, setAuth] = useState<AuthStatusDto | null>(null);
  const [authChecked, setAuthChecked] = useState(false);

  const [unreachable, setUnreachable] = useState<string | null>(null);

  const loadAuth = useCallback(async () => {
    try {
      setAuth(await api.authStatus());
      setUnreachable(null);
    } catch (e) {
      // Only the Vite dev server falls back to fixtures. A real console must never show invented
      // fences because its API is down.
      if (!import.meta.env.DEV) { setUnreachable((e as Error).message); return; }
      setAuth({ mode: "accounts", setupNeeded: false, loopback: true, features: { mock: true }, me: null });
      setMock(true);
    } finally {
      setAuthChecked(true);
    }
  }, []);

  useEffect(() => { void loadAuth(); }, [loadAuth]);

  setMockMode(mock);
  const { data: overview } = usePoll(api.overview, 4000, mock);
  const mod = MODULES.find((m) => m.id === view) ?? MODULES[0];

  const showMockToggle = auth?.features.mock ?? false;
  const role: Role = mock ? "admin" : (auth?.me?.role ?? "viewer");
  const canOperate = RANK[role] >= RANK.operator;
  const canApprove = RANK[role] >= RANK.approver;
  const isAdmin = RANK[role] >= RANK.admin;

  if (!authChecked) {
    return <div className="login-wrap"><div className="small muted">Connecting to GTFO control plane...</div></div>;
  }

  if (unreachable && !auth) {
    return (
      <div className="login-wrap">
        <div className="stack">
          <div className="small">The GTFO control plane does not answer: {unreachable}</div>
          <button className="btn btn-sm" onClick={() => void loadAuth()}>Try again</button>
        </div>
      </div>
    );
  }

  if (!mock && auth?.wizard) {
    return (
      <SetupView
        loopback={auth.loopback}
        tokenFile={auth.tokenFile}
        canMock={auth.features.mock}
        onUseMock={() => setMock(true)}
        onDone={() => { void loadAuth(); }}
      />
    );
  }

  if (!mock && auth && !auth.me) {
    return (
      <LoginScreen
        setup={auth.setupNeeded}
        canMock={auth.features.mock}
        onSetup={async (u, p) => { await api.authSetup(u, p); }}
        onLogin={async (u, p) => { await api.authLogin(u, p); await loadAuth(); }}
        onUseMock={() => setMock(true)}
      />
    );
  }

  return (
    <div className="app-shell">
      <header className="header-bar">
        <div className="brand-group">
          <button className="brand-home" onClick={() => setView("overview")} aria-label="Overview">
            <span className="brand-icon"><Shield size={16} /></span>
            <span className="brand-title">GTFO</span>
          </button>
          <span className="breadcrumb">{mod.label}</span>
        </div>
        <div className="header-actions">
          {showMockToggle && (
            <div className="mode-toggle" role="group" aria-label="Data source">
              <button className={`mode-btn ${mock ? "active-mock" : ""}`} onClick={() => setMock(true)}>MOCK</button>
              <button className={`mode-btn ${!mock ? "active-live" : ""}`} onClick={() => setMock(false)}>LIVE</button>
            </div>
          )}
          {overview && <span className="small muted">key {overview.key_fingerprint.slice(0, 12)}</span>}
          {!mock && auth?.me && (
            <span className="user-menu">
              <span className="user-pill">{auth.me.username} <span className="muted">({auth.me.role})</span></span>
              <button className="btn btn-sm" title="Sign out" aria-label="Sign out" onClick={() => void api.authLogout().then(loadAuth)}>
                <LogOut size={12} />
              </button>
            </span>
          )}
        </div>
      </header>
      <div className="app-body">
        <nav className="side-nav" aria-label="Modules">
          {MODULES.map((m) => {
            const Icon = m.icon;
            const active = m.id === view;
            return (
              <button key={m.id} className={`side-nav-item ${active ? "active" : ""}`} title={m.question} onClick={() => setView(m.id)}>
                <Icon size={17} /><span className="side-nav-label">{m.label}</span>
              </button>
            );
          })}
          <div className="rail-footer">
            <span className="mono small muted">{overview ? `${overview.fences.active} active fences` : ""}</span>
            <span className="mono small muted">Obsidian Command (purple)</span>
          </div>
        </nav>
        <main className="main-canvas">
          <div className="module-head">
            <div><h1 className="module-title">{mod.label}</h1><p className="module-question">{mod.question}</p></div>
          </div>
          {view === "overview" && <OverviewView />}
          {view === "watches" && <WatchesView />}
          {view === "fences" && <FencesView canApprove={canApprove} />}
          {view === "synthesizer" && <SynthesizerView canOperate={canOperate} canApprove={canApprove} />}
          {view === "detections" && <DetectionsView canOperate={canOperate} canApprove={canApprove} isAdmin={isAdmin} />}
          {view === "capabilities" && <CapabilitiesView />}
          {view === "system" && <SystemView isAdmin={isAdmin} />}
        </main>
      </div>
    </div>
  );
}
