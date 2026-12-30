import { api, usePoll } from "../api";
import { ErrorNote, Panel, StagePill, Empty } from "../ui";

export function WatchesView() {
  const { data, error } = usePoll(api.watches, 5000);
  const { data: evData } = usePoll(api.events, 5000);

  return (
    <div className="stack">
      <ErrorNote error={error} />
      <Panel title="ANTEX signal watch queue">
        {!data ? <Empty>Loading watches...</Empty> : data.watches.length === 0 ? <Empty>No active watches. ANTEX has not signaled any suspects.</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Client</th><th>Stage</th><th>ANTEX state</th><th>Lead-up</th><th>Created</th><th>Updated</th><th>Fence</th></tr>
              </thead>
              <tbody>
                {data.watches.map((w) => (
                  <tr key={w.id}>
                    <td className="mono small">{w.client}</td>
                    <td><StagePill stage={w.stage} /></td>
                    <td className="small">{w.antex_state}</td>
                    <td className="mono small">{w.leadup_count}</td>
                    <td className="small muted">{new Date(w.created_at).toLocaleString()}</td>
                    <td className="small muted">{new Date(w.updated_at).toLocaleString()}</td>
                    <td className="mono small">{w.fence_id ? w.fence_id.slice(0, 8) : "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Signal & lead-up event timeline">
        {!evData || evData.events.length === 0 ? <Empty>No signal events recorded yet.</Empty> : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr><th>Time</th><th>Component</th><th>Event</th><th>Client</th><th>Detail</th></tr>
              </thead>
              <tbody>
                {evData.events.slice(0, 50).map((e, i) => (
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
