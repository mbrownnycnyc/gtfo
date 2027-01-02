import { useState, type FormEvent } from "react";
import { Bell, BookCheck, Database, ListChecks, Upload } from "lucide-react";
import { api, isMockMode, usePoll, type DetectionDetailDto, type DetectionDto, type EngineConfigDto } from "../api";
import { Empty, ErrorNote, OkNote, Panel } from "../ui";

const TONE: Record<string, string> = { deployed: "pill-emerald", ready: "pill-amber", update: "pill-amber", draft: "pill-slate", retired: "pill-slate" };
const LABEL: Record<string, string> = { deployed: "RUNNING", ready: "READY TO APPROVE", update: "NEW VERSION WAITS", draft: "DRAFT", retired: "RETIRED" };

type Act = (what: string, fn: () => Promise<unknown>) => Promise<void>;

function Rule({ r, canOperate, canApprove, act }: { r: DetectionDto; canOperate: boolean; canApprove: boolean; act: Act }) {
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<DetectionDetailDto | null>(null);
  const [native, setNative] = useState(false);
  const [note, setNote] = useState("");
  const [reason, setReason] = useState("");
  const [ex, setEx] = useState({ field: "c-ip", value: "", days: 30 });
  const toggle = () => {
    setOpen(!open);
    if (!open && !isMockMode()) api.detection(r.id).then(setDetail).catch(() => setDetail(null));
  };
  const outside = r.engine_note !== undefined;
  const bad = r.running && r.running.state !== "ok";
  const text = native ? detail?.native ?? detail?.native_note : detail?.versions.at(-1)?.text;
  return (
    <div className="detection">
      <div className="form-row">
        <button className="btn-link" aria-expanded={open} onClick={toggle}>{r.title}</button>
        <span className={`pill ${TONE[r.status] ?? "pill-slate"}`}>{LABEL[r.status] ?? r.status}</span>
        {bad && <span className="pill pill-red">{r.running?.state.toUpperCase()}</span>}
        {r.silent && <span className="pill pill-red">NO LOGS</span>}
        {r.deployed?.error && <span className="pill pill-red">NOT ON ENGINE</span>}
        <span className="small muted">{r.level} | {r.logsource} | {r.pack} | v{r.version}{r.deployed && r.deployed.v !== r.version ? ` (v${r.deployed.v} runs)` : ""}</span>
      </div>
      {open && (
        <div className="stack detection-body">
          {detail?.description && <div className="small">{detail.description}</div>}
          {r.blockers.length > 0 && <div className="small">Before approval: {r.blockers.join("; ")}</div>}
          {(r.deployed?.error ?? r.running?.detail) && <ErrorNote error={r.deployed?.error ?? r.running?.detail ?? null} />}
          <div className="small muted">
            Samples {r.samples.passed}/{r.samples.total}
            {r.backtest && ` | Backtest: ${r.backtest.hits.length} hit group(s) in ${r.backtest.scanned} events over ${r.backtest.days} day(s), by ${r.backtest.by}`}
            {` | Imported by ${r.imported_by}`}{r.approved_by && ` | Approved by ${r.approved_by}`}
            {r.mr && <> | <a href={r.mr.url} target="_blank" rel="noreferrer">MR !{r.mr.iid}</a></>}
          </div>
          {!!detail?.falsepositives?.length && <div className="small muted">Known false positives: {detail.falsepositives.join("; ")}</div>}
          {!!r.backtest?.hits.length && (
            <div className="table-wrap"><table className="data-table">
              <thead><tr><th>Who matched</th><th>Times</th><th>Last</th><th>Verdict</th></tr></thead>
              <tbody>{r.backtest.hits.map((h) => (
                <tr key={h.group}>
                  <td className="mono">{h.group}</td><td>{h.count}</td><td>{h.last?.slice(0, 16).replace("T", " ")}</td>
                  <td>{h.verdict ? `${h.verdict.verdict === "attack" ? "attack" : "false positive"}: ${h.verdict.note} (${h.verdict.by})` : canOperate ? (
                    <span className="form-row">
                      <button className="btn btn-sm" disabled={note.trim().length < 5} onClick={() => void act("Verdict saved", () => api.detectionAct(r.id, "verdict", { group: h.group, verdict: "attack", note }))}>Attack</button>
                      <button className="btn btn-sm" disabled={note.trim().length < 5} onClick={() => void act("Verdict saved", () => api.detectionAct(r.id, "verdict", { group: h.group, verdict: "false_positive", note }))}>False positive</button>
                    </span>) : "open"}</td>
                </tr>))}
              </tbody>
            </table></div>
          )}
          <div className="form-row">
            {canOperate && !outside && <button className="btn btn-sm" onClick={() => void act("Backtest done", () => api.detectionAct(r.id, "backtest", { days: 14 }))}>Backtest 14 days</button>}
            {canApprove && !r.approved_by && <button className="btn btn-sm btn-primary" disabled={r.blockers.length > 0} onClick={() => void act("Approved", () => api.detectionAct(r.id, "approve", { version: r.version }))}>Approve version {r.version}</button>}
            {canApprove && (detail?.versions ?? []).filter((v) => v.approval && v.v !== r.deployed?.v).map((v) => (
              <button key={v.v} className="btn btn-sm" onClick={() => void act(`Version ${v.v} restored`, () => api.detectionAct(r.id, "rollback", { version: v.v }))}>Run version {v.v}</button>
            ))}
            {canApprove && r.deployed && <button className="btn btn-sm" disabled={reason.trim().length < 5} onClick={() => void act("Retired", () => api.detectionAct(r.id, "retire", { reason }))}>Retire</button>}
          </div>
          {canOperate && (!!r.backtest?.hits.some((h) => !h.verdict) || (outside && !r.approved_by)) && (
            <div className="form-row">
              <label className="field">{outside ? "How it was tested outside GTFO" : "Note for the verdict"}<input className="input" value={note} onChange={(e) => setNote(e.target.value)} /></label>
              {outside && <button className="btn btn-sm" disabled={note.trim().length < 20} onClick={() => void act("Saved", () => api.detectionAct(r.id, "tested-outside", { note }))}>Save test note</button>}
            </div>
          )}
          {canApprove && (r.kind === "sigma" || r.deployed) && (
            <div className="form-row">
              <label className="field">Reason (to retire or exclude)<input className="input" value={reason} onChange={(e) => setReason(e.target.value)} /></label>
              {r.kind === "sigma" && <>
                <label className="field">Field<input className="input" value={ex.field} onChange={(e) => setEx({ ...ex, field: e.target.value })} /></label>
                <label className="field">Exact value or range<input className="input" value={ex.value} onChange={(e) => setEx({ ...ex, value: e.target.value })} /></label>
                <label className="field">Days<input className="input" type="number" min={1} max={90} value={ex.days} onChange={(e) => setEx({ ...ex, days: Number(e.target.value) })} /></label>
                <button className="btn btn-sm" disabled={!ex.value || reason.trim().length < 5} onClick={() => void act("Excluded", () => api.detectionAct(r.id, "exclusions", { ...ex, reason }))}>Exclude</button>
              </>}
            </div>
          )}
          {r.exclusions.map((e) => (
            <div key={e.id} className="small form-row">
              Excluded until {e.expires_at.slice(0, 10)}: <span className="mono">{e.field}={e.value}</span> {e.reason} ({e.by})
              {canApprove && <button className="btn btn-sm" onClick={() => void act("Exclusion ended", () => api.endExclusion(r.id, e.id))}>End now</button>}
            </div>
          ))}
          {text && <>
            <div className="tab-bar">
              <button className={`tab-btn ${!native ? "active" : ""}`} onClick={() => setNative(false)}>Rule</button>
              <button className={`tab-btn ${native ? "active" : ""}`} onClick={() => setNative(true)}>As the engine runs it</button>
            </div>
            <pre className="code-block">{text}</pre>
          </>}
        </div>
      )}
    </div>
  );
}

const EXAMPLE: EngineConfigDto = {
  engine: "loki", url: "http://loki:3100", rules_dir: "/rules",
  sources: [{ logsource: { category: "webserver" }, selector: '{service="reverse-proxy"}', entity: "c-ip", map: { "c-ip": "remote_addr", "cs-uri-stem": "path", "cs-user-agent": "user_agent", "sc-status": "status" } }],
};

export function DetectionsView({ canOperate, canApprove, isAdmin }: { canOperate: boolean; canApprove: boolean; isAdmin: boolean }) {
  const { data, error, refresh } = usePoll(api.detections, 10_000);
  const { data: cov } = usePoll(api.detectionCoverage, 60_000);
  const { data: fw } = usePoll(api.detectionFrameworks, 30_000);
  const [fwId, setFwId] = useState("attack");
  const [item, setItem] = useState<string | null>(null);
  const { data: fired, error: firedErr } = usePoll(api.detectionAlerts, 30_000);
  const [only, setOnly] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [cfg, setCfg] = useState<string | null>(null);
  const [pack, setPack] = useState("");

  const act: Act = async (what, fn) => {
    setMsg(null); setErr(null);
    if (isMockMode()) { setMsg(`Mock mode: ${what}.`); return; }
    try { await fn(); setMsg(what); refresh(); } catch (e) { setErr((e as Error).message); }
  };
  const upload = async (list: FileList | null) => {
    if (!list?.length) return;
    const files = await Promise.all([...list].filter((f) => /(\.(ya?ml|rules|jsonl)|^frameworks\.json)$/.test(f.name)).map(async (f) => ({
      // A chosen folder gives <pack>/sigma/x.yml; GTFO wants the path inside the pack.
      path: f.name === "frameworks.json" ? f.name : (f.webkitRelativePath || f.name).split("/").slice(-2).join("/"), content: await f.text(),
    })));
    const name = pack || (list[0].webkitRelativePath.split("/")[0] ?? "").toLowerCase();
    await act("Imported", async () => {
      const out = await api.importPack(name, files);
      const refused = out.rules.filter((r) => r.result.includes("refused") || r.result.includes("fail"));
      if (refused.length) throw new Error(refused.map((r) => `${r.path}: ${r.detail}`).join("; "));
    });
  };
  const saveEngine = async (e: FormEvent) => {
    e.preventDefault();
    await act("Detection engine saved", async () => { await api.setEngine(JSON.parse(cfg ?? "")); setCfg(null); });
  };

  const rules = (data?.rules ?? []).filter((r) => (!only || r.status === only) && (!item || r.frameworks?.[fwId]?.includes(item)));
  const framework = fw?.frameworks.find((f) => f.id === fwId) ?? fw?.frameworks[0];
  const count = (s: string) => (data?.rules ?? []).filter((r) => r.status === s).length;
  return (
    <div className="stack">
      <ErrorNote error={error ?? err} />
      <OkNote message={msg} />
      <Panel title="Firing now" icon={<Bell size={15} />}>
        <ErrorNote error={firedErr} />
        {fired?.alerts.length ? (
          <div className="table-wrap"><table className="data-table">
            <thead><tr><th>Rule</th><th>Level</th><th>Who</th><th>Since</th></tr></thead>
            <tbody>{fired.alerts.map((a, i) => <tr key={i}><td>{a.title}</td><td>{a.level}</td><td className="mono">{a.group}</td><td>{a.since.slice(0, 16).replace("T", " ")}</td></tr>)}</tbody>
          </table></div>
        ) : <Empty>{data?.engine === "none" ? "No detection engine is configured: nothing watches the logs." : "No detection fires. An alert never fences anybody: ANTEX decides that."}</Empty>}
      </Panel>
      <Panel title={`Rules (engine: ${data?.engine ?? "..."})`} icon={<ListChecks size={15} />} actions={
        <div className="form-row">
          {["", "deployed", "ready", "update", "draft"].map((s) => (
            <button key={s} className={`btn btn-sm ${only === s ? "btn-primary" : ""}`} onClick={() => setOnly(s)}>{s ? `${s === "deployed" ? "Running" : s[0].toUpperCase() + s.slice(1)} ${count(s)}` : `All ${data?.rules.length ?? 0}`}</button>
          ))}
        </div>}>
        {rules.length ? rules.map((r) => <Rule key={r.id} r={r} canOperate={canOperate} canApprove={canApprove} act={act} />) : <Empty>No rules here.</Empty>}
      </Panel>
      {framework && <Panel title="Frameworks" icon={<BookCheck size={15} />} actions={
        <select className="input" aria-label="Framework" value={framework.id} onChange={(e) => { setFwId(e.target.value); setItem(null); }}>
          {fw?.frameworks.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
        </select>}>
        <div className="small muted">What the rules support, not proof that an item is met. {framework.edition}. <a href={framework.url} target="_blank" rel="noreferrer">Source</a></div>
        <div className="table-wrap"><table className="data-table">
          <thead><tr><th>Item</th><th>Title</th><th>Running</th><th>Rules</th><th></th></tr></thead>
          <tbody>{framework.items.map((x) => (
            <tr key={x.id}>
              <td className="mono">{x.id}</td><td>{x.title}</td>
              <td><span className={`pill ${x.running ? "pill-emerald" : "pill-slate"}`}>{x.running}</span></td><td>{x.rules}</td>
              <td><button className="btn btn-sm" onClick={() => setItem(item === x.id ? null : x.id)}>{item === x.id ? "Show all rules" : "Show these rules"}</button></td>
            </tr>))}
          </tbody>
        </table></div>
      </Panel>}
      <Panel title="Logs the rules need" icon={<Database size={15} />} actions={isAdmin && <button className="btn btn-sm" onClick={() => setCfg(cfg === null ? JSON.stringify(EXAMPLE, null, 2) : null)}>{cfg === null ? "Set engine and log sources" : "Close"}</button>}>
        <div className="table-wrap"><table className="data-table">
          <thead><tr><th>Log source</th><th>Rules</th><th>Events in 24 h</th><th>Remark</th></tr></thead>
          <tbody>{(cov?.sources ?? []).map((s) => (
            <tr key={s.logsource}>
              <td>{s.logsource}</td><td>{s.rules.length}</td>
              <td>{s.connected ? s.events_24h ?? "?" : <span className="muted">not connected</span>}</td>
              <td className="small">{[s.note, s.missing_fields.length ? `fields not seen: ${s.missing_fields.join(", ")}` : ""].filter(Boolean).join("; ")}</td>
            </tr>))}
          </tbody>
        </table></div>
        {cfg !== null && (
          <form className="stack" onSubmit={(e) => void saveEngine(e)}>
            <div className="small muted">engine: none, loki, elastic_rules, opensearch_security or opensearch_alerting. The API key comes from GTFO_DETECT_API_KEY, never from here. This replaces the saved settings{data?.sources.length ? `; in use now: ${JSON.stringify(data.sources)}` : ""}.</div>
            <textarea className="input mono" aria-label="Detection engine settings" rows={18} value={cfg} onChange={(e) => setCfg(e.target.value)} />
            <div><button className="btn btn-sm btn-primary" type="submit">Save</button></div>
          </form>
        )}
      </Panel>
      {canOperate && (
        <Panel title="Import a pack" icon={<Upload size={15} />}>
          <div className="form-row">
            <label className="field">Pack name<input className="input" placeholder="folder name" value={pack} onChange={(e) => setPack(e.target.value)} /></label>
            <label className="field">Pack folder (sigma/, suricata/, tests/)
              <input className="input" type="file" multiple {...{ webkitdirectory: "" }} onChange={(e) => { void upload(e.target.files); e.target.value = ""; }} />
            </label>
          </div>
        </Panel>
      )}
    </div>
  );
}
