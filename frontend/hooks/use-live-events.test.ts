import { describe, expect, it } from "vitest";
import { LIVE_BUFFER_LIMIT, mergeEvents, parseLiveMessage } from "@/hooks/use-live-events";
import type { SecurityEvent } from "@/types/operator";

function event(index: number): SecurityEvent {
  return {
    id: `01999c00-0000-7000-8000-${index.toString(16).padStart(12, "0")}`,
    timestamp: "2026-10-02T00:00:00Z",
    event_type: "auth.login_failed",
    source_type: "agent",
    source_name: "test",
    host_id: "lab-host",
    agent_id: null,
    severity: "medium",
    src_ip: null,
    dst_ip: null,
    protocol: null,
  };
}

describe("live event contract", () => {
  it("rejects malformed messages and oversized batches", () => {
    expect(parseLiveMessage({ type: "ready", resumed: false }).success).toBe(true);
    expect(parseLiveMessage({ type: "ready" }).success).toBe(false);
    expect(parseLiveMessage({ type: "events", items: [{ id: "bad" }] }).success).toBe(false);
    expect(parseLiveMessage({ type: "events", items: Array.from({ length: 101 }, (_, i) => event(i)) }).success).toBe(false);
    expect(parseLiveMessage({ type: "events", items: [event(1)] }).success).toBe(true);
  });

  it("deduplicates across reconnects and bounds the local buffer", () => {
    const first = mergeEvents([], Array.from({ length: 400 }, (_, i) => event(i)));
    const second = mergeEvents(first, Array.from({ length: 300 }, (_, i) => event(i + 350)));
    expect(second).toHaveLength(LIVE_BUFFER_LIMIT);
    expect(new Set(second.map(item => item.id)).size).toBe(LIVE_BUFFER_LIMIT);
    expect(second[0].id).toBe(event(649).id);
  });
});
