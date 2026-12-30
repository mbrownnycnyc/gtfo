import { useState } from "react";
import { Cpu } from "lucide-react";
import { api, isMockMode, mockPushProfile, mockSynthesize, usePoll, type CandidateDto, type SynthesizeBy } from "../api";
import { Empty, ErrorNote, OkNote, Panel, SeverityPill } from "../ui";

type RuleTab = "suricata" | "sigma" | "l7Patch";

function CandidateCard({
  cand,
  canApprove,
  onPush,
  onExport,
}: {
  cand: CandidateDto;
  canApprove: boolean;
  onPush: (id: string) => void;
  onExport: (id: string) => void;
}) {
  const [tab, setTab] = useState<RuleTab>("suricata");
  const ruleText = tab === "suricata" ? cand.rules.suricata : tab === "sigma" ? cand.rules.sigma : cand.rules.l7Patch;

  return (
    <Panel
      title={<>Candidate <span className="mono">{cand.candidateId}</span> ({cand.profile.client})</>}
      actions={
        <div className="form-row">
          <SeverityPill severity={cand.replay.passed ? "pass" : "fail"} />
          <span className="pill pill-slate">{(cand.profile.confidence * 100).toFixed(0)}% conf</span>
          <button
            className="btn btn-sm btn-primary"
            disabled={!canApprove || !cand.replay.passed || cand.approved}
            onClick={() => onPush(cand.candidateId)}
          >
            {cand.approved ? (cand.antexCandidateId ? `Pushed (${cand.antexCandidateId})` : "Approved") : "Push to ANTEX"}
          </button>
          <button
            className="btn btn-sm"
            disabled={!canApprove || !cand.replay.passed || !!cand.exportMrIid}
            onClick={() => onExport(cand.candidateId)}
          >
            {cand.exportMrIid ? `MR !${cand.exportMrIid}` : "Export MR"}
          </button>
        </div>
      }
    >
      <div className="stack">
        <div className="small muted">
          0-FP Replay: {cand.replay.falsePositives} FPs across {cand.replay.totalBenignRecords} normal records ({cand.replay.benignWindowDays}d window)
          {cand.profile.tls.ja4 ? ` | JA4: ${cand.profile.tls.ja4}` : ""}
          {cand.createdBy ? ` | Drafted by: ${cand.createdBy}` : ""}
        </div>
        {cand.replay.reason && <ErrorNote error={`Replay not passed: ${cand.replay.reason}`} />}
        {cand.llmAnnotation && <div className="notice notice-ok">{cand.llmAnnotation}</div>}
        <div>
          <div className="tab-bar">
            <button className={`tab-btn ${tab === "suricata" ? "active" : ""}`} onClick={() => setTab("suricata")}>Suricata</button>
            <button className={`tab-btn ${tab === "sigma" ? "active" : ""}`} onClick={() => setTab("sigma")}>Sigma</button>
            <button className={`tab-btn ${tab === "l7Patch" ? "active" : ""}`} onClick={() => setTab("l7Patch")}>L7 Virtual Patch</button>
          </div>
          <pre className="code-block">{ruleText}</pre>
        </div>
      </div>
    </Panel>
  );
}

export function SynthesizerView({ canOperate, canApprove }: { canOperate: boolean; canApprove: boolean }) {
  const { data, error, refresh } = usePoll(api.profiles, 8000);
  const [by, setBy] = useState<SynthesizeBy>("client");
  const [client, setClient] = useState("");
  const [windowDays, setWindowDays] = useState(7);
  const [benignWindowDays, setBenignWindowDays] = useState(14);
  const [llmAnnotate, setLlmAnnotate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [actErr, setActErr] = useState<string | null>(null);

  const runSynthesize = async () => {
    if (!client.trim()) return;
    setBusy(true);
    setMsg(null);
    setActErr(null);
    try {
      if (isMockMode()) {
        mockSynthesize(client.trim(), llmAnnotate);
        setMsg(`Synthesized mock candidate for ${client.trim()}.`);
      } else {
        const res = await api.synthesize({ [by]: client.trim(), windowDays, benignWindowDays, llmAnnotate });
        setMsg(`Synthesized candidate ${res.candidate_id}.`);
      }
      refresh();
    } catch (e) {
      setActErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const pushAntex = async (id: string) => {
    setMsg(null);
    setActErr(null);
    try {
      if (isMockMode()) {
        mockPushProfile(id);
        setMsg(`Pushed ${id} to mock ANTEX signing queue.`);
      } else {
        const res = await api.pushAntex(id);
        if (!res.pushed) throw new Error(res.reason ?? "push rejected");
        setMsg(res.reason ? `${id}: ${res.reason}` : `Submitted ${id} to ANTEX two-person signing queue${res.antexCandidateId ? ` (${res.antexCandidateId})` : ""}.`);
      }
      refresh();
    } catch (e) {
      setActErr((e as Error).message);
    }
  };

  const exportMr = async (id: string) => {
    setMsg(null);
    setActErr(null);
    try {
      if (isMockMode()) {
        setMsg(`Mock mode: continuous-prevention MR simulated for ${id}.`);
        return;
      }
      const res = await api.exportProfileMr(id);
      if (!res.exported) throw new Error(res.reason ?? "MR export failed");
      setMsg(`Opened profile MR !${res.mr?.iid ?? "?"}`);
      refresh();
    } catch (e) {
      setActErr((e as Error).message);
    }
  };

  return (
    <div className="stack">
      <ErrorNote error={error ?? actErr} />
      <OkNote message={msg} />
      <Panel title="Synthesize detection profile" icon={<Cpu size={15} />}>
        <div className="form-row">
          <label className="field">
            Look up by
            <select className="input" value={by} onChange={(e) => setBy(e.target.value as SynthesizeBy)}>
              <option value="client">Client</option>
              <option value="ja4">JA4</option>
              <option value="tool">Tool</option>
              <option value="campaign">Campaign</option>
            </select>
          </label>
          <label className="field">
            Value
            <input className="input" placeholder={by === "client" ? "198.51.100.51" : ""} value={client} onChange={(e) => setClient(e.target.value)} />
          </label>
          <label className="field">
            History (days)
            <input className="input" type="number" min={1} max={90} value={windowDays} onChange={(e) => setWindowDays(Number(e.target.value))} />
          </label>
          <label className="field">
            Benign replay (days)
            <input className="input" type="number" min={1} max={90} value={benignWindowDays} onChange={(e) => setBenignWindowDays(Number(e.target.value))} />
          </label>
          <label className="check-row">
            <input type="checkbox" checked={llmAnnotate} onChange={(e) => setLlmAnnotate(e.target.checked)} />
            Optional LiteLLM advisory
          </label>
          <button className="btn btn-primary" disabled={!canOperate || !client.trim() || busy} onClick={() => void runSynthesize()}>
            {busy ? "Synthesizing..." : "Synthesize + 0-FP Replay"}
          </button>
        </div>
      </Panel>
      {!data ? <Empty>Loading candidates...</Empty> : data.candidates.length === 0 ? (
        <Empty>No synthesized profile candidates yet.</Empty>
      ) : (
        data.candidates.map((c) => (
          <CandidateCard key={c.candidateId} cand={c} canApprove={canApprove} onPush={(id) => void pushAntex(id)} onExport={(id) => void exportMr(id)} />
        ))
      )}
    </div>
  );
}
