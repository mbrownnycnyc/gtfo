import { useState } from "react";
import { api, isMockMode, mockDecideReview, mockReleaseFence, usePoll } from "../api";
import { ErrorNote, OkNote, Panel, StagePill, Empty } from "../ui";

// Fences the safety rails refused. A hard refusal (allowlist, infrastructure, too wide) can only be rejected.
function ReviewQueue({ canApprove }: { canApprove: boolean }) {
  const { data, error, refresh } = usePoll(api.reviews, 5000);
  const [busy, setBusy] = useState(false);
  const [actErr, setActErr] = useState<string | null>(null);
  const pending = data?.reviews.filter((v) => v.status === "pending") ?? [];

  const decide = async (id: string, decision: "approve" | "reject") => {
    setBusy(true);
    setActErr(null);
    try {
      if (isMockMode()) mockDecideReview(id, decision === "approve");
      else await api.decideReview(id, decision);
      refresh();
    } catch (e) {
      setActErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Panel title={`Waiting for an approver (${pending.length})`}>
      <ErrorNote error={error ?? actErr} />
      {pending.length === 0 ? <Empty>No refused fences to review.</Empty> : (
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>Client</th><th>Indicators</th><th>Why it was refused</th><th>Signals</th><th>Last</th><th>Actions</th></tr></thead>
            <tbody>
              {pending.map((v) => (
                <tr key={v.id}>
                  <td className="mono small">{v.client}</td>
                  <td className="mono small">{v.indicators.join(", ")}</td>
                  <td className="small">{v.reasons.join("; ")}</td>
                  <td className="small">{v.signals}</td>
                  <td className="small muted">{new Date(v.updated_at).toLocaleString()}</td>
                  <td>
                    <div className="form-row">
                      <button className="btn btn-sm btn-danger" disabled={!canApprove || busy || v.hard} title={v.hard ? "Protected: cannot be approved" : undefined} onClick={() => void decide(v.id, "approve")}>Fence it</button>
                      <button className="btn btn-sm" disabled={!canApprove || busy} onClick={() => void decide(v.id, "reject")}>Reject</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export function FencesView({ canApprove }: { canApprove: boolean }) {
  const { data, error, refresh } = usePoll(api.fences, 5000);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [actErr, setActErr] = useState<string | null>(null);

  const release = async (id: string) => {
    setBusyId(id);
    setMsg(null);
    setActErr(null);
    try {
      if (isMockMode()) {
        mockReleaseFence(id);
      } else {
        await api.releaseFence(id);
      }
      setMsg(`Fence ${id.slice(0, 8)} released.`);
      refresh();
    } catch (e) {
      setActErr((e as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="stack">
      <ErrorNote error={error ?? actErr} />
      <OkNote message={msg} />
      <ReviewQueue canApprove={canApprove} />
      <Panel title="Option B signed TTL feeds">
        <div className="small stack">
          <div>pfSense URL table: <span className="mono">/api/feeds/pfsense-blocklist.txt</span> (signature: <span className="mono">.sig</span>)</div>
          <div>nftables dynamic set: <span className="mono">/api/feeds/nftables-set.nft</span> (signature: <span className="mono">.sig</span>)</div>
          <div>Signing public key: <span className="mono">/api/feeds/public-key.pem</span></div>
        </div>
      </Panel>
      <Panel title="Active and historical fences">
        {!data ? <Empty>Loading fences...</Empty> : data.fences.length === 0 ? <Empty>No fences. Containment has not been triggered.</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Client</th><th>Mode</th><th>Enforcement</th><th>Stage</th><th>Indicators</th><th>Expires</th><th>MR</th><th>Expiry MR</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {data.fences.map((f) => (
                  <tr key={f.id}>
                    <td className="mono small">{f.client}</td>
                    <td className="small">{f.mode}</td>
                    <td className="mono small">{f.enforcement ?? "l3_block"}</td>
                    <td><StagePill stage={f.stage} /></td>
                    <td className="mono small">{f.indicators.join(", ")}</td>
                    <td className="small muted">{new Date(f.expires_at).toLocaleString()}</td>
                    <td className="mono small">{f.mr_iid ? `!${f.mr_iid}` : "-"}{f.mr_error || f.auto_merge?.startsWith("failed") ? <div className="muted">{f.mr_error ?? f.auto_merge}</div> : null}</td>
                    <td className="mono small">{f.expiry_mr_iid ? `!${f.expiry_mr_iid}` : "-"}</td>
                    <td>
                      {f.stage === "active" ? (
                        <button
                          className="btn btn-sm btn-danger"
                          disabled={!canApprove || busyId === f.id}
                          onClick={() => void release(f.id)}
                        >
                          {busyId === f.id ? "Releasing..." : "Release"}
                        </button>
                      ) : (
                        <span className="small muted">{f.released_by ? `by ${f.released_by}` : "-"}</span>
                      )}
                    </td>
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
