import { Compass } from "lucide-react";
import { api, usePoll } from "../api";
import { Empty, ErrorNote, Panel, SeverityPill } from "../ui";

export function CapabilitiesView() {
  const { data, error } = usePoll(api.architecture, 15000);
  const report = data?.report;

  return (
    <div className="stack">
      <ErrorNote error={error} />
      {!data ? <Empty>Loading architecture capability report...</Empty> : !report ? (
        <Panel title="No architecture assessment loaded" icon={<Compass size={15} />}>
          <div className="small stack">
            <div>Run <span className="mono">Analyze-ServiceArchitecture.ps1 -InputPath &lt;manifest.json&gt; -Format json</span> and upload via <span className="mono">POST /api/architecture</span> (or configure <span className="mono">GTFO_ARCHITECTURE_PATH</span>).</div>
          </div>
        </Panel>
      ) : (
        <>
          <Panel title={`Architecture scope: ${report.name ?? "engagement"}`} icon={<Compass size={15} />}>
            <div className="stack small">
              <div>Scope: <span className="pill pill-primary">{String(report.scope ?? "unknown").toUpperCase()}</span></div>
              {report.strongestSuggestion && <div><strong>Strongest suggestion:</strong> {report.strongestSuggestion}</div>}
              {report.gtfoWiring && (
                <div className="muted">
                  GTFO wiring: mode=<span className="mono">{report.gtfoWiring.mode ?? "two_speed"}</span>,
                  telemetry=<span className="mono">{report.gtfoWiring.telemetryBackend ?? "loki"}</span>,
                  signals=<span className="mono">{report.gtfoWiring.signalSource ?? "antex"}</span>
                </div>
              )}
            </div>
          </Panel>
          <div className="grid-2">
            <Panel title="Applicable controls">
              {!report.applicable?.length ? <Empty>None listed.</Empty> : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Component</th><th>Owner</th><th>Role</th></tr></thead>
                    <tbody>
                      {report.applicable.map((a) => (
                        <tr key={a.component}>
                          <td className="mono small">{a.component}</td>
                          <td className="small">{a.owner ?? "-"}</td>
                          <td className="small muted">{a.role ?? "-"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
            <Panel title="Excluded controls">
              {!report.excluded?.length ? <Empty>No exclusions.</Empty> : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead><tr><th>Component</th><th>Reason</th></tr></thead>
                    <tbody>
                      {report.excluded.map((e) => (
                        <tr key={e.component}>
                          <td className="mono small">{e.component}</td>
                          <td className="small muted">{e.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          </div>
          <Panel title="Open sensor gaps">
            {!report.sensorGaps?.length ? <Empty>No open sensor gaps.</Empty> : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>ID</th><th>Severity</th><th>Target</th><th>Recommendation</th></tr></thead>
                  <tbody>
                    {report.sensorGaps.map((g) => (
                      <tr key={g.id}>
                        <td className="mono small">{g.id}</td>
                        <td><SeverityPill severity={g.severity} /></td>
                        <td className="small">{g.target ?? "-"}</td>
                        <td className="small muted">{g.recommendation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}
