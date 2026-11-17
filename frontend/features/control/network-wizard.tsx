"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, ChevronLeft, ChevronRight, FileText, Monitor, Network, Radio, Router, ScrollText, ServerCog } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Panel } from "@/components/ui";
import { useCreateJob } from "@/features/control/hooks";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { ControlWorker, NetworkProfile, SourceKind } from "@/types/operator";

type Step = 0 | 1 | 2 | 3;
export const NAME = /^[a-z0-9][a-z0-9-]{1,62}$/;
export const CIDR = /^[0-9a-fA-F:.]+\/\d{1,3}$/;
const LISTEN = /^(?:\[[0-9A-Fa-f:.]+\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):[0-9]{1,5}$/;

export const SOURCES: { kind: SourceKind; icon: typeof Network; title: string; body: string; gives: string; needs: string }[] = [
  { kind: "live_capture", icon: Radio, title: "Live packet capture", body: "Capture this host's traffic on one interface and build bidirectional flows.", gives: "network.flow events", needs: "Npcap (Windows) or libpcap (Linux) installed by an administrator" },
  { kind: "netflow", icon: Router, title: "NetFlow / IPFIX from routers", body: "Receive flow exports from routers, switches or firewalls of the whole network.", gives: "network.flow events for every exporter", needs: "Exporters configured to send to this host; GoFlow2 or its JSON output" },
  { kind: "syslog", icon: ServerCog, title: "Syslog from servers and devices", body: "Receive RFC 5424/3164 syslog; sshd and PAM lines become authentication events.", gives: "system.syslog and authentication events", needs: "Devices configured to send syslog to this host" },
  { kind: "windows_logs", icon: Monitor, title: "Windows Event Logs", body: "Read System/Application channels and, optionally, the Security log (logons, sessions).", gives: "system and authentication events, session vectors", needs: "A Windows host; the Security log needs Event Log Readers" },
  { kind: "pcap", icon: FileText, title: "Capture files (PCAP)", body: "Replay recorded captures from this host into flows, read again when they change.", gives: "network.flow events", needs: "PCAP or PCAPNG files on the sensor host" },
  { kind: "log_files", icon: ScrollText, title: "Log files", body: "Tail application or system log files on the sensor host.", gives: "log events", needs: "Readable log files on the sensor host" },
];

const WINDOWS_CHANNELS = ["System", "Application", "Setup", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational"];

export function lines(text: string): string[] {
  return text.split(/[\n,]/).map(item => item.trim()).filter(Boolean);
}

type Exporter = { id: string; address: string };

/** Values a guided flow already collected: the wizard then starts at the source step. */
export type WizardInitial = { name: string; description: string; cidrs: string[]; note: string; authorized: boolean };

export function NetworkWizard({ worker, onDone, onCancel, initial }: { worker: ControlWorker | undefined; onDone: (profile: NetworkProfile, sensorJobId: string | null) => void; onCancel: () => void; initial?: WizardInitial }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const createJob = useCreateJob();
  const first: Step = initial ? 1 : 0;
  const [step, setStep] = useState<Step>(first);
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [cidrsText, setCidrsText] = useState(initial?.cidrs.join("\n") ?? "");
  const [note, setNote] = useState(initial?.note ?? "");
  const [authorized, setAuthorized] = useState(initial?.authorized ?? false);
  const [kind, setKind] = useState<SourceKind | null>(null);
  const [deployment, setDeployment] = useState<"this_host" | "remote_host">("this_host");
  const [startNow, setStartNow] = useState(true);
  // Per-source settings.
  const [iface, setIface] = useState("");
  const [promiscuous, setPromiscuous] = useState(false);
  const [snaplen, setSnaplen] = useState(160);
  const [exporters, setExporters] = useState<Exporter[]>([{ id: "", address: "" }]);
  const [netflowListen, setNetflowListen] = useState("127.0.0.1:2055");
  const [netflowMode, setNetflowMode] = useState<"goflow2" | "records">("goflow2");
  const [goflow2Path, setGoflow2Path] = useState("");
  const [recordsFile, setRecordsFile] = useState("");
  const [udpListen, setUdpListen] = useState("127.0.0.1:5514");
  const [tcpListen, setTcpListen] = useState("");
  const [sendersText, setSendersText] = useState("");
  const [filesText, setFilesText] = useState("");
  const [readFromStart, setReadFromStart] = useState(false);
  const [channels, setChannels] = useState<string[]>(["System", "Application"]);
  const [security, setSecurity] = useState(false);
  const [backfill, setBackfill] = useState(0);

  const report = worker?.report;
  const interfaces = report?.interfaces?.interfaces ?? [];
  const captureAvailable = report?.interfaces?.capture_available ?? false;
  const cidrs = lines(cidrsText);

  const settings = useMemo<Record<string, unknown>>(() => {
    switch (kind) {
      case "live_capture": return { interface: iface, promiscuous, snaplen };
      case "netflow": return { exporters: exporters.filter(item => item.id && item.address).map(item => `${item.id}=${item.address}`), listen: netflowListen, goflow2_path: netflowMode === "goflow2" ? goflow2Path : "", records_file: netflowMode === "records" ? recordsFile : "" };
      case "syslog": return { udp_listen: udpListen, tcp_listen: tcpListen, allowed_senders: lines(sendersText || cidrsText) };
      case "pcap": return { files: lines(filesText) };
      case "log_files": return { files: lines(filesText), read_from_start: readFromStart };
      case "windows_logs": return { channels, security_enabled: security, backfill_minutes: backfill };
      default: return {};
    }
  }, [kind, iface, promiscuous, snaplen, exporters, netflowListen, netflowMode, goflow2Path, recordsFile, udpListen, tcpListen, sendersText, cidrsText, filesText, readFromStart, channels, security, backfill]);

  const problems: string[][] = [
    [
      ...(NAME.test(name) ? [] : [t("Name: 2–63 lowercase letters, digits or hyphens, starting with a letter or digit.")]),
      ...(cidrs.every(item => CIDR.test(item)) ? [] : [t("Every network must be a CIDR such as 192.168.1.0/24.")]),
      ...(note.trim().length >= 10 ? [] : [t("Describe the authorization (at least 10 characters).")]),
      ...(authorized ? [] : [t("Confirm that you are authorized to monitor these networks.")]),
    ],
    kind ? [] : [t("Choose a telemetry source.")],
    (() => {
      switch (kind) {
        case "live_capture": return [...(iface ? [] : [t("Choose the interface to capture on.")]), ...(promiscuous && !cidrs.length ? [t("Promiscuous capture needs the monitored networks listed in step 1.")] : [])];
        case "netflow": return [...(exporters.some(item => item.id && item.address) ? [] : [t("Add at least one exporter (name and address).")]), ...(LISTEN.test(netflowListen) ? [] : [t("Listen address must be IP:port.")]), ...((netflowMode === "goflow2" ? goflow2Path : recordsFile).trim() ? [] : [t("Give the GoFlow2 path or the records file.")])];
        case "syslog": return [...(udpListen || tcpListen ? [] : [t("Listen on UDP, TCP or both.")]), ...([udpListen, tcpListen].filter(Boolean).every(value => LISTEN.test(value)) ? [] : [t("Listen address must be IP:port.")]), ...(lines(sendersText || cidrsText).length ? [] : [t("List the allowed senders (CIDR).")])];
        case "pcap": case "log_files": return lines(filesText).length ? [] : [t("List at least one file path.")];
        case "windows_logs": return channels.length || security ? [] : [t("Choose at least one channel or the Security log.")];
        default: return [];
      }
    })(),
    [],
  ];

  const create = useMutation({
    mutationFn: () => api<NetworkProfile>("/networks", { method: "POST", body: { name, description, source_kind: kind, cidrs, settings, deployment, authorization_note: note.trim(), authorized } }),
    retry: false,
    onSuccess: async profile => {
      await queryClient.invalidateQueries({ queryKey: ["networks"] });
      await queryClient.invalidateQueries({ queryKey: ["workspaces"] });
      let jobId: string | null = null;
      if (deployment === "this_host" && startNow) {
        const job = await createJob.mutateAsync({ kind: "start_sensor", params: { network_id: profile.id }, reason: `Connect network ${profile.name}: ${note.trim()}`.slice(0, 1000) }).catch(() => undefined);
        jobId = job?.id ?? null;
      }
      onDone(profile, jobId);
    },
  });

  const steps = [t("Network & authorization"), t("Telemetry source"), t("Source settings"), t("Review & connect")];
  const field = (label: string, control: ReactNode, hint?: string) => <label className="form-field">{label}{control}{hint && <small className="subtle-note">{hint}</small>}</label>;

  return <Panel title={initial ? t("Connect another source") : t("Connect a network")} className="wizard">
    {!initial && <ol className="stepper">{steps.map((label, index) => <li key={label} className={index === step ? "current" : index < step ? "done" : ""}><span>{index < step ? <Check size={13} /> : index + 1}</span>{label}</li>)}</ol>}

    {step === 0 && <div className="form-grid">
      {field(t("Network name"), <input value={name} onChange={event => setName(event.target.value.toLowerCase())} placeholder="office-lan" />, t("Also the sensor's agent name; lowercase letters, digits and hyphens."))}
      {field(t("Description"), <input value={description} maxLength={500} onChange={event => setDescription(event.target.value)} placeholder={t("Head office LAN, 2nd floor")} />)}
      {field(t("Monitored networks (CIDR, one per line)"), <textarea rows={3} value={cidrsText} onChange={event => setCidrsText(event.target.value)} placeholder={"192.168.1.0/24\n10.20.0.0/16"} />, t("Flows outside these networks are not captured in promiscuous mode; syslog senders default to them."))}
      {field(t("Authorization"), <textarea rows={3} maxLength={1000} value={note} onChange={event => setNote(event.target.value)} placeholder={t("Who owns this network and who approved monitoring it (recorded in the audit log)")} />)}
      <label className="check-field span-2"><input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)} /> <span>{t("I confirm the organization owns these networks or is explicitly authorized to monitor them. ADIS only observes; it never changes the network from this step.")}</span></label>
    </div>}

    {step === 1 && <div className="source-grid">{SOURCES.map(source => {
      const Icon = source.icon;
      const unavailable = source.kind === "live_capture" && deployment === "this_host" && !captureAvailable;
      return <button type="button" key={source.kind} className={`source-card ${kind === source.kind ? "selected" : ""}`} onClick={() => setKind(source.kind)} aria-pressed={kind === source.kind}>
        <span className="source-icon"><Icon size={20} /></span>
        <strong>{t(source.title)}</strong>
        <span>{t(source.body)}</span>
        <small><b>{t("Produces")}:</b> {t(source.gives)}</small>
        <small><b>{t("Requires")}:</b> {t(source.needs)}</small>
        {unavailable && <small className="badge severity-medium">{t("Capture not available on this host yet")}</small>}
      </button>;
    })}
      <div className="span-all deployment-choice">
        <p className="eyebrow">{t("WHERE DOES THE SENSOR RUN?")}</p>
        <div className="segmented" role="radiogroup" aria-label={t("Sensor location")}>
          <button type="button" role="radio" aria-checked={deployment === "this_host"} className={deployment === "this_host" ? "active" : ""} onClick={() => setDeployment("this_host")}>{t("On the ADIS host (managed)")}</button>
          <button type="button" role="radio" aria-checked={deployment === "remote_host"} className={deployment === "remote_host" ? "active" : ""} onClick={() => setDeployment("remote_host")}>{t("On another host (download config)")}</button>
        </div>
        <p className="subtle-note">{deployment === "this_host" ? t("The control worker starts and supervises the sensor; you can start and stop it here.") : t("You download a ready .env and run the ADIS agent on that host; its events appear here once it registers.")}</p>
      </div>
    </div>}

    {step === 2 && <div className="form-grid">
      {kind === "live_capture" && <>
        {deployment === "this_host" && !captureAvailable && <p className="notice warn span-2">{t("Packet capture is not available on the ADIS host. Install Npcap (Windows, with WinPcap compatibility) or libpcap (Linux), then the worker reports it within a few minutes.")}</p>}
        {field(t("Interface"), deployment === "this_host" && interfaces.length ? <select value={iface} onChange={event => setIface(event.target.value)}><option value="">{t("Choose an interface")}</option>{interfaces.map(item => <option key={item.name} value={item.name}>{item.name}{item.addresses.length ? ` — ${item.addresses.join(", ")}` : ` — ${t("no address")}`}</option>)}</select> : <input value={iface} onChange={event => setIface(event.target.value)} placeholder="Ethernet / eth0" />, t("Interfaces reported by the control worker, with their addresses."))}
        {field(t("Snapshot length (bytes per packet)"), <input type="number" min={96} max={65535} value={snaplen} onChange={event => setSnaplen(Number(event.target.value))} />, t("Headers only: 160 bytes is enough for flows and keeps payloads out."))}
        <label className="check-field span-2"><input type="checkbox" checked={promiscuous} onChange={event => setPromiscuous(event.target.checked)} /> <span>{t("Promiscuous mode: also see traffic between other hosts on a mirrored/SPAN port (limited to the listed networks).")}</span></label>
      </>}
      {kind === "netflow" && <>
        <div className="span-2"><p className="eyebrow">{t("EXPORTERS")}</p>{exporters.map((item, index) => <div className="row-inputs" key={index}><input aria-label={t("Exporter name")} placeholder="edge-router" value={item.id} onChange={event => setExporters(exporters.map((row, rowIndex) => rowIndex === index ? { ...row, id: event.target.value.toLowerCase() } : row))} /><input aria-label={t("Exporter address")} placeholder="192.168.1.1" value={item.address} onChange={event => setExporters(exporters.map((row, rowIndex) => rowIndex === index ? { ...row, address: event.target.value } : row))} /><button type="button" className="button secondary" disabled={exporters.length === 1} onClick={() => setExporters(exporters.filter((_, rowIndex) => rowIndex !== index))}>{t("Remove")}</button></div>)}<button type="button" className="button secondary" onClick={() => setExporters([...exporters, { id: "", address: "" }])}>{t("Add exporter")}</button><small className="subtle-note block">{t("Only these exporters are accepted; the exporter name becomes the flow's host.")}</small></div>
        {field(t("Listen address"), <input value={netflowListen} onChange={event => setNetflowListen(event.target.value)} />, t("Use this host's interface address (not 0.0.0.0) so routers can reach it."))}
        {field(t("Input"), <select value={netflowMode} onChange={event => setNetflowMode(event.target.value as "goflow2" | "records")}><option value="goflow2">{t("Run GoFlow2 (path to the binary)")}</option><option value="records">{t("Read GoFlow2 JSON output (file)")}</option></select>)}
        {field(netflowMode === "goflow2" ? t("GoFlow2 path") : t("Records file"), <input value={netflowMode === "goflow2" ? goflow2Path : recordsFile} onChange={event => (netflowMode === "goflow2" ? setGoflow2Path : setRecordsFile)(event.target.value)} placeholder={netflowMode === "goflow2" ? "C:/tools/goflow2.exe" : "C:/flows/goflow2.json"} />)}
      </>}
      {kind === "syslog" && <>
        {field(t("UDP listen address"), <input value={udpListen} onChange={event => setUdpListen(event.target.value)} placeholder="192.168.1.10:5514" />, t("Empty to disable UDP."))}
        {field(t("TCP listen address"), <input value={tcpListen} onChange={event => setTcpListen(event.target.value)} placeholder="192.168.1.10:5514" />, t("Empty to disable TCP."))}
        {field(t("Allowed senders (CIDR)"), <textarea rows={3} value={sendersText} onChange={event => setSendersText(event.target.value)} placeholder={cidrsText || "192.168.1.0/24"} />, t("Defaults to the monitored networks. Other senders are dropped."))}
      </>}
      {(kind === "pcap" || kind === "log_files") && <>
        {field(t("Files (one path per line)"), <textarea rows={4} value={filesText} onChange={event => setFilesText(event.target.value)} placeholder={kind === "pcap" ? "D:/captures/office.pcapng" : "C:/logs/app.log"} />, t("Paths on the sensor host."))}
        {kind === "log_files" && <label className="check-field span-2"><input type="checkbox" checked={readFromStart} onChange={event => setReadFromStart(event.target.checked)} /> <span>{t("Read existing content from the start (otherwise only new lines).")}</span></label>}
      </>}
      {kind === "windows_logs" && <>
        <div className="span-2"><p className="eyebrow">{t("CHANNELS")}</p><div className="chips">{WINDOWS_CHANNELS.map(channel => <label key={channel} className="chip check-chip"><input type="checkbox" checked={channels.includes(channel)} onChange={event => setChannels(event.target.checked ? [...channels, channel] : channels.filter(item => item !== channel))} /> {channel}</label>)}</div></div>
        <label className="check-field span-2"><input type="checkbox" checked={security} onChange={event => setSecurity(event.target.checked)} /> <span>{t("Security log: logons, logoffs, privileges and session vectors (needs Event Log Readers or an elevated agent).")}</span></label>
        {field(t("Backfill (minutes of history on first start)"), <input type="number" min={0} max={10080} value={backfill} onChange={event => setBackfill(Number(event.target.value))} />)}
      </>}
    </div>}

    {step === 3 && <div className="review">
      <div className="kv-list">
        <div><span>{t("Network name")}</span><strong className="mono">{name}</strong></div>
        <div><span>{t("Monitored networks")}</span><span className="chips">{cidrs.length ? cidrs.map(item => <span className="chip mono" key={item}>{item}</span>) : <span className="muted">{t("None listed")}</span>}</span></div>
        <div><span>{t("Telemetry source")}</span><strong>{t(SOURCES.find(source => source.kind === kind)?.title ?? "")}</strong></div>
        <div><span>{t("Sensor location")}</span><strong>{deployment === "this_host" ? t("On the ADIS host (managed)") : t("On another host (download config)")}</strong></div>
        <div><span>{t("Authorization")}</span><span>{note}</span></div>
        <div><span>{t("Collector settings")}</span><pre className="code-block small">{JSON.stringify(settings, null, 2)}</pre></div>
      </div>
      {deployment === "this_host" && <label className="check-field"><input type="checkbox" checked={startNow} onChange={event => setStartNow(event.target.checked)} /> <span>{t("Start the sensor right after registering (a control job, audited).")}</span></label>}
      {create.error && <p role="alert" className="notice error">{create.error.message}</p>}
    </div>}

    {problems[step].length > 0 && <ul className="notice warn problem-list">{problems[step].map(problem => <li key={problem}>{problem}</li>)}</ul>}
    <div className="wizard-actions">
      <button type="button" className="button secondary" onClick={step === first ? onCancel : () => setStep((step - 1) as Step)}>{step === 0 ? t("Cancel") : <><ChevronLeft size={15} className="flip-rtl" /> {t("Back")}</>}</button>
      {step < 3 ? <button type="button" className="button primary" disabled={problems[step].length > 0} onClick={() => setStep((step + 1) as Step)}>{t("Next")} <ChevronRight size={15} className="flip-rtl" /></button>
        : <button type="button" className="button primary" disabled={create.isPending} onClick={() => create.mutate()}>{create.isPending ? t("Registering…") : deployment === "this_host" && startNow ? t("Register and start sensor") : t("Register network")}</button>}
    </div>
  </Panel>;
}
