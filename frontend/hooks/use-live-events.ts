"use client";

import { useEffect, useRef, useState } from "react";
import { z } from "zod";
import { config } from "@/lib/config";
import { supabase } from "@/lib/supabase";
import { activeWorkspace } from "@/lib/workspace-store";
import type { SecurityEvent } from "@/types/operator";

export const LIVE_BUFFER_LIMIT = 500;

const eventSchema = z.object({
  id: z.string().uuid(), timestamp: z.string().datetime(), event_type: z.string(),
  source_type: z.string(), source_name: z.string(), host_id: z.string().nullable(),
  agent_id: z.string().nullable(), severity: z.enum(["info", "low", "medium", "high", "critical"]).nullable(),
  src_ip: z.string().nullable(), dst_ip: z.string().nullable(), protocol: z.string().nullable(),
});
const messageSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("ready"), resumed: z.boolean() }),
  z.object({ type: z.literal("heartbeat") }),
  z.object({ type: z.literal("events"), items: z.array(eventSchema).max(100) }),
]);

export function parseLiveMessage(raw: unknown) {
  return messageSchema.safeParse(raw);
}

export function mergeEvents(previous: SecurityEvent[], incoming: SecurityEvent[]): SecurityEvent[] {
  const seen = new Set(previous.map(item => item.id));
  const novel = incoming.filter(item => { if (seen.has(item.id)) return false; seen.add(item.id); return true; });
  return [...novel.reverse(), ...previous].slice(0, LIVE_BUFFER_LIMIT);
}

export function useLiveEvents(enabled: boolean) {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  const [pendingCount, setPendingCount] = useState(0);
  const [gap, setGap] = useState(false);
  const pausedRef = useRef(false);
  const pending = useRef<SecurityEvent[]>([]);
  const resumeCursor = useRef<string | null>(null);

  useEffect(() => {
    if (!enabled || !config.apiUrl) return;
    let stopped = false;
    let socket: WebSocket | null = null;
    let reconnect: ReturnType<typeof setTimeout> | null = null;
    let flush: ReturnType<typeof setInterval> | null = null;
    let heartbeat: ReturnType<typeof setInterval> | null = null;
    let attempts = 0;
    let lastMessage = Date.now();

    const connect = async () => {
      if (stopped) return;
      let data;
      try { ({ data } = await supabase().auth.getSession()); }
      catch { setConnected(false); reconnect = setTimeout(connect, 2000); return; }
      const token = data.session?.access_token;
      if (!token) { setConnected(false); return; }
      const url = new URL(`${config.apiUrl}/api/v1/operator/live/events`);
      url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(url);
      socket.onopen = () => { socket?.send(JSON.stringify({ type: "auth", token, after_event_id: resumeCursor.current, workspace_id: activeWorkspace() })); lastMessage = Date.now(); };
      socket.onmessage = event => {
        lastMessage = Date.now();
        let decoded: unknown;
        try { decoded = JSON.parse(event.data as string); } catch { return; }
        const parsed = parseLiveMessage(decoded);
        if (!parsed.success) return;
        if (parsed.data.type === "ready") { setConnected(true); setGap(resumeCursor.current !== null && !parsed.data.resumed); attempts = 0; }
        if (parsed.data.type === "events") {
          if (parsed.data.items.length) resumeCursor.current = parsed.data.items[parsed.data.items.length - 1].id;
          pending.current = [...pending.current, ...parsed.data.items].slice(-LIVE_BUFFER_LIMIT);
          if (pausedRef.current) setPendingCount(pending.current.length);
        }
      };
      socket.onclose = () => {
        setConnected(false);
        if (stopped) return;
        const delay = Math.min(30000, 500 * 2 ** Math.min(attempts++, 6));
        reconnect = setTimeout(connect, delay + Math.random() * 250);
      };
      socket.onerror = () => socket?.close();
    };

    flush = setInterval(() => {
      if (pausedRef.current || !pending.current.length) return;
      const batch = pending.current.splice(0);
      setEvents(previous => mergeEvents(previous, batch));
      setPendingCount(0);
    }, 250);
    heartbeat = setInterval(() => { if (socket?.readyState === WebSocket.OPEN && Date.now() - lastMessage > 10000) socket.close(); }, 5000);
    void connect();
    return () => {
      stopped = true;
      if (reconnect) clearTimeout(reconnect);
      if (flush) clearInterval(flush);
      if (heartbeat) clearInterval(heartbeat);
      socket?.close();
      setConnected(false);
    };
  }, [enabled]);

  const togglePause = () => { pausedRef.current = !pausedRef.current; setPaused(pausedRef.current); };
  const clear = () => { setEvents([]); pending.current = []; setPendingCount(0); };
  return { events, connected, paused, pendingCount, gap, togglePause, clear };
}
