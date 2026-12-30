import { useState } from "react";
import { Settings, Users } from "lucide-react";
import { api, isMockMode, usePoll, type Role } from "../api";
import { Empty, ErrorNote, OkNote, Panel } from "../ui";

export function SystemView({ isAdmin }: { isAdmin: boolean }) {
  const { data: safetyData, error: safetyErr } = usePoll(api.safety, 15000);
  const { data: evData } = usePoll(api.events, 8000);
  const { data: usersData, refresh: refreshUsers } = usePoll(api.users, 15000, !isAdmin || isMockMode());

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("operator");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const createUser = async () => {
    setMsg(null);
    setErr(null);
    try {
      await api.createUser(username.trim(), password, role);
      setMsg(`Created user ${username.trim()} (${role}).`);
      setUsername("");
      setPassword("");
      refreshUsers();
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const removeUser = async (u: string) => {
    setMsg(null);
    setErr(null);
    try {
      await api.deleteUser(u);
      setMsg(`Removed user ${u}.`);
      refreshUsers();
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const cfg = safetyData?.config;

  return (
    <div className="stack">
      <ErrorNote error={safetyErr ?? err} />
      <OkNote message={msg} />
      <Panel title="Hard containment safety guardrails" icon={<Settings size={15} />}>
        {!cfg ? <Empty>Loading safety config...</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <tbody>
                <tr><td className="mono small">allowlist_cidrs</td><td className="mono small">{cfg.allowlistCidrs.join(", ") || "(none)"}</td></tr>
                <tr><td className="mono small">management_cidrs</td><td className="mono small">{cfg.managementCidrs.join(", ") || "(none)"}</td></tr>
                <tr><td className="mono small">infra_ips</td><td className="mono small">{cfg.infraIps.join(", ") || "(none)"}</td></tr>
                <tr><td className="mono small">cdn_quarantine_asns</td><td className="mono small">{cfg.cdnQuarantineAsns.join(", ") || "(none)"}</td></tr>
                <tr><td className="mono small">circuit_breakers</td><td className="mono small">{cfg.maxFencesPerHour} fences/hr, {cfg.maxMrsPerHour} MRs/hr</td></tr>
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {isAdmin && (
        <Panel title="Accounts & RBAC (SoD enforced)" icon={<Users size={15} />}>
          <div className="stack">
            {!isMockMode() && (
              <div className="form-row">
                <label className="field">Username<input className="input" value={username} onChange={(e) => setUsername(e.target.value)} /></label>
                <label className="field">Password (min 12)<input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
                <label className="field">
                  Role
                  <select className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
                    <option value="viewer">viewer</option>
                    <option value="operator">operator</option>
                    <option value="approver">approver</option>
                    <option value="admin">admin</option>
                  </select>
                </label>
                <button className="btn btn-primary" disabled={!username.trim() || password.length < 12} onClick={() => void createUser()}>Add user</button>
              </div>
            )}
            {!usersData ? <Empty>Loading accounts...</Empty> : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Username</th><th>Role</th><th>Created</th><th>By</th><th>Actions</th></tr></thead>
                  <tbody>
                    {usersData.map((u) => (
                      <tr key={u.username}>
                        <td className="mono small">{u.username}</td>
                        <td><span className="pill pill-slate">{u.role}</span></td>
                        <td className="small muted">{new Date(u.created_at).toLocaleString()}</td>
                        <td className="small muted">{u.created_by ?? "-"}</td>
                        <td>
                          {!isMockMode() && (
                            <button className="btn btn-sm btn-danger" onClick={() => void removeUser(u.username)}>Remove</button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </Panel>
      )}
      <Panel title="Control & fence audit log">
        {!evData || evData.events.length === 0 ? <Empty>No audit events yet.</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead><tr><th>Time</th><th>Component</th><th>Event</th><th>Client</th><th>Detail</th></tr></thead>
              <tbody>
                {evData.events.slice(0, 40).map((e, i) => (
                  <tr key={`${e.ts}-${i}`}>
                    <td className="small muted">{new Date(e.ts).toLocaleTimeString()}</td>
                    <td className="mono small">{e.component}</td>
                    <td className="mono small">{e.event}</td>
                    <td className="mono small">{e.client}</td>
                    <td className="small muted">{e.detail ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
