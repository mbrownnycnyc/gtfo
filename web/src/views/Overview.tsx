import { Activity, Shield, Radio } from "lucide-react";
import { api, usePoll } from "../api";
import { ErrorNote, Kpi, Panel } from "../ui";

export function OverviewView() {
  const { data, error } = usePoll(api.overview, 4000);
  const { data: th } = usePoll(api.telemetryHealth, 10000);

  return (
    <div className="stack">
      <ErrorNote error={error} />
      <div className="kpi-strip">
        <Kpi label="Watch queue" value={data?.watches.watching ?? 0} caption="ANTEX suspect signals" tone="amber" />
        <Kpi label="Containing" value={data?.watches.containing ?? 0} caption="confirmed triggers" tone="primary" />
        <Kpi label="Active fences" value={data?.fences.active ?? 0} caption="signed TTL feeds" tone="primary" />
        <Kpi label="Expired" value={data?.fences.expired ?? 0} caption="TTL lapsed" />
      </div>
      <div className="grid-2">
        <Panel title="Containment status" icon={<Shield size={15} />}>
          <div className="small stack">
            {data ? (
              <>
                <div>{data.watches.total} total watches ({data.watches.watching} watching, {data.watches.containing} containing)</div>
                <div>{data.fences.active} active fences, {data.fences.expired} expired, {data.fences.released} released</div>
                {data.safety && (
                  <div className="muted">
                    Circuit breakers: {data.safety.fences_this_hour}/{data.safety.max_fences_per_hour} fences/hr, max {data.safety.max_mrs_per_hour} MRs/hr
                  </div>
                )}
                <div className="muted">Signing key: <span className="mono">{data.key_fingerprint}</span></div>
              </>
            ) : <span className="muted">Loading...</span>}
          </div>
        </Panel>
        <Panel title="Telemetry store" icon={<Activity size={15} />}>
          <div className="small stack">
            {th ? (
              <>
                <div>
                  <span className={`pill ${th.ok ? "pill-emerald" : "pill-red"}`}>{th.ok ? "HEALTHY" : "DEGRADED"}</span>
                  {" "}Backend: <span className="mono">{th.backend}</span>
                  {th.detail && <span className="muted"> ({th.detail})</span>}
                </div>
                <div className="muted">
                  Option B feeds: <span className="mono">/api/feeds/pfsense-blocklist.txt</span>, <span className="mono">/api/feeds/nftables-set.nft</span>
                </div>
              </>
            ) : <span className="muted">Checking...</span>}
          </div>
        </Panel>
      </div>
      <Panel title="ANTEX signal & sensor relay contract" icon={<Radio size={15} />}>
        <div className="small muted">
          ANTEX signal endpoint: <span className="mono">POST /api/signals/antex</span> (machine token).{" "}
          Pre-suspect lead-up: <span className="mono">POST /api/ingest/leadup</span>.{" "}
          External sensor relay: <span className="mono">POST /api/ingest/signals</span> -{">"} ANTEX <span className="mono">/api/edge/network-signals</span>.
        </div>
      </Panel>
    </div>
  );
}
