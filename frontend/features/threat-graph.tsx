"use client";

import cytoscape from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { Panel } from "@/components/ui";
import { dateTime } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { GraphData, Severity } from "@/types/operator";

const colors: Record<string, string> = { threat: "#ef777c", host: "#41d5c0", event: "#8db3eb", anomaly: "#e8bc62", response: "#bd9be8", cluster: "#80caa7" };

export function ThreatGraph({ data }: { data: GraphData }) {
  const { t } = useI18n();
  const container = useRef<HTMLDivElement>(null);
  const graph = useRef<cytoscape.Core | null>(null);
  const [selected, setSelected] = useState<GraphData["nodes"][number] | null>(null);
  const [type, setType] = useState("");
  const [severity, setSeverity] = useState("");
  const [hours, setHours] = useState("");

  useEffect(() => {
    if (!container.current) return;
    const cutoff = hours ? Date.now() - Number(hours) * 3600000 : null;
    const nodes = data.nodes.filter(node => {
      if (["host", "threat"].includes(node.type)) return true;
      if (type && node.type !== type) return false;
      if (severity && node.severity !== severity) return false;
      if (cutoff && node.at && Date.parse(node.at) < cutoff) return false;
      return true;
    });
    const visible = new Set(nodes.map(node => node.id));
    const edges = data.edges.filter(edge => visible.has(edge.source) && visible.has(edge.target));
    const instance = cytoscape({
      container: container.current,
      elements: [
        ...nodes.map(node => ({ data: { ...node, color: colors[node.type] ?? "#8fa1b7" } })),
        ...edges.map((edge, index) => ({ data: { ...edge, id: `edge-${index}` } })),
      ],
      style: [
        { selector: "node", style: { "background-color": "data(color)", label: t("data(label)"), color: "#e7edf5", "font-size": 10, "text-valign": "bottom", "text-margin-y": 6, width: 25, height: 25, "border-width": 2, "border-color": "#122033" } },
        { selector: "node[type='threat']", style: { width: 42, height: 42, "font-size": 12, "font-weight": "bold" } },
        { selector: "node[type='host']", style: { width: 34, height: 34 } },
        { selector: "edge", style: { width: 1.5, "line-color": "#53697e", "target-arrow-color": "#53697e", "target-arrow-shape": "triangle", "curve-style": "bezier" } },
        { selector: ":selected", style: { "border-width": 4, "border-color": "#fff" } },
      ],
      layout: { name: "cose", animate: false, fit: true, padding: 30 },
      wheelSensitivity: 0.2,
      minZoom: 0.25,
      maxZoom: 3,
    });
    graph.current = instance;
    instance.on("tap", "node", event => {
      const id = event.target.id() as string;
      setSelected(data.nodes.find(node => node.id === id) ?? null);
    });
    return () => { instance.destroy(); graph.current = null; };
  }, [data, type, severity, hours, t]);

  return <Panel title={t("Threat relationship graph")} action={<div className="graph-controls"><button className="button secondary" onClick={() => graph.current?.zoom(Math.min((graph.current?.zoom() ?? 1) * 1.25, 3))}>＋</button><button className="button secondary" onClick={() => graph.current?.zoom(Math.max((graph.current?.zoom() ?? 1) / 1.25, .25))}>−</button><button className="button secondary" onClick={() => graph.current?.fit(undefined, 30)}>{t("Fit")}</button></div>}>
    <div className="filter-bar"><select aria-label={t("Graph node type")} value={type} onChange={event => setType(event.target.value)}><option value="">{t("All node types")}</option>{["event", "anomaly", "response", "cluster"].map(item => <option key={item} value={item}>{t(item)}</option>)}</select><select aria-label={t("Graph severity")} value={severity} onChange={event => setSeverity(event.target.value)}><option value="">{t("All severities")}</option>{(["critical", "high", "medium", "low", "info"] satisfies Severity[]).map(item => <option key={item} value={item}>{t(item)}</option>)}</select><select aria-label={t("Graph time range")} value={hours} onChange={event => setHours(event.target.value)}><option value="">{t("All times")}</option><option value="1">{t("Last hour")}</option><option value="24">{t("24 hours")}</option><option value="168">{t("7 days")}</option><option value="720">{t("30 days")}</option></select></div>
    <div ref={container} className="graph-wrap" role="img" aria-label={t("Graph of the threat, affected host, stored events, anomalies and responses")} />
    {selected && <div className="notice info" style={{ marginTop: 12 }}><strong>{t(selected.type).toUpperCase()}</strong> · {selected.id}<br />{selected.at && <>{t("Observed:")} {dateTime(selected.at)}<br /></>}{selected.severity && <>{t("Severity:")} {t(selected.severity)}</>}</div>}
    {data.truncated && <p className="subtle-note">{t("Graph limited to the latest 100 records per relation.")}</p>}
  </Panel>;
}
