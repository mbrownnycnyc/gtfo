// GTFO telemetry events. ECS-aligned JSON lines stored in TelemetryStore.

export type GtfoEvent = {
  ts: string;
  event: string;
  component: string; // control | fence | synthesizer | ingest | relay
  client: string;
  stage?: string; // watch | contain
  fence_id?: string;
  mr_iid?: number;
  tool?: string;
  [k: string]: unknown;
};

export type EventSink = (e: GtfoEvent) => void;

export function mkEvent(component: string, e: Omit<GtfoEvent, "ts" | "component">): GtfoEvent {
  return { ts: new Date().toISOString(), component, ...e } as GtfoEvent;
}

export function toEcs(e: GtfoEvent, engagement: string): Record<string, unknown> {
  const { ts, event, component, client, stage, fence_id, mr_iid, tool, ...rest } = e;
  return {
    "@timestamp": ts,
    "event.kind": "event",
    "event.category": ["intrusion_detection"],
    "event.action": event,
    "event.module": "gtfo",
    "event.dataset": `gtfo.${component.replace(/[^a-z0-9]+/g, "_")}`,
    "source.ip": client,
    "labels.gtfo_stage": stage,
    "labels.fence_id": fence_id,
    "labels.mr_iid": mr_iid,
    "labels.tool": tool,
    "labels.engagement": engagement,
    gtfo: rest,
  };
}
