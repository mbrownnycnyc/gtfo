import type { ReactNode } from "react";

export function Kpi({ label, value, caption, tone }: { label: string; value: ReactNode; caption?: ReactNode; tone?: string }) {
  return (
    <div className={`kpi-tile ${tone ? `tone-${tone}` : ""}`}>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value}</span>
      {caption !== undefined && <span className="kpi-caption">{caption}</span>}
    </div>
  );
}

export function Panel({ title, icon, actions, children }: { title: ReactNode; icon?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h3>{icon}{title}</h3>
        {actions && <div>{actions}</div>}
      </div>
      {children}
    </section>
  );
}

export function StagePill({ stage }: { stage: string }) {
  const cls = stage === "contain" || stage === "active"
    ? "pill-primary"
    : stage === "watch"
      ? "pill-amber"
      : stage === "released"
        ? "pill-emerald"
        : "pill-slate";
  return <span className={`pill ${cls}`}>{stage.toUpperCase()}</span>;
}

export function SeverityPill({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const cls = s === "high" || s === "critical" || s === "fail"
    ? "pill-red"
    : s === "medium" || s === "warn"
      ? "pill-amber"
      : s === "pass" || s === "ok"
        ? "pill-emerald"
        : "pill-slate";
  return <span className={`pill ${cls}`}>{severity.toUpperCase()}</span>;
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null;
  return <div className="notice notice-error">{error}</div>;
}

export function OkNote({ message }: { message: string | null }) {
  if (!message) return null;
  return <div className="notice notice-ok">{message}</div>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty-state">{children}</div>;
}
