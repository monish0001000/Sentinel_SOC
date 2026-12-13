import { useEffect, useMemo, useRef, useState } from "react";
import {
  Network,
  Filter,
  Ban,
  Cpu,
  Globe,
  Info,
  Circle,
  Pause,
  Play,
  Square,
  Download,
  ChevronRight,
  ChevronDown,
  Layers,
  FileCode2,
  X,
  HardDrive,
  Search,
  ShieldCheck,
  Send,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Lock,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  AutoCaptureConfigRecord,
  CapturedPacketRecord,
  CaptureSessionMetadataRecord,
  createSafeFirewallPolicy,
  EvidenceExportRecord,
  PacketStreamSnapshot,
  saveAutoCaptureConfig,
  saveCaptureSessionMetadata,
  subscribeAutoCaptureConfig,
  subscribeCaptureSessions,
  subscribeEndpointPacketStream,
  subscribeEvidenceExports,
} from "@/lib/sentinelFirebaseRepo";
import {
  appendPacketsToIndexedDb,
  buildPcapngBlobFromPackets,
  decodeBase64ToBytes,
  downloadBlobToComputer,
  exportSessionAsPcapngBlob,
} from "@/lib/pcapngRecorder";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { useToast } from "@/hooks/use-toast";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

const PROTOCOL_COLORS: Record<string, string> = {
  TLS: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  HTTPS: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  HTTP: "bg-sky-500/15 text-sky-400 border-sky-500/30",
  DNS: "bg-violet-500/15 text-violet-400 border-violet-500/30",
  QUIC: "bg-cyan-500/15 text-cyan-400 border-cyan-500/30",
  SSH: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  RDP: "bg-rose-500/15 text-rose-400 border-rose-500/30",
  TCP: "bg-slate-500/15 text-slate-300 border-slate-500/30",
  UDP: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",
  ICMP: "bg-orange-500/15 text-orange-300 border-orange-500/30",
};

function formatHexAsciiLines(b64: string): { offset: string; hex: string; ascii: string }[] {
  if (!b64) return [];
  const bytes = decodeBase64ToBytes(b64);
  const lines: { offset: string; hex: string; ascii: string }[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const slice = bytes.slice(i, i + 16);
    const hexParts: string[] = [];
    let ascii = "";
    for (let j = 0; j < 16; j++) {
      if (j < slice.length) {
        const b = slice[j];
        hexParts.push(b.toString(16).padStart(2, "0"));
        ascii += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      } else {
        hexParts.push("  ");
        ascii += " ";
      }
      if (j === 7) hexParts.push("");
    }
    lines.push({
      offset: i.toString(16).padStart(4, "0"),
      hex: hexParts.join(" "),
      ascii,
    });
  }
  return lines;
}

function matchesDisplayFilter(pkt: CapturedPacketRecord, expr: string): boolean {
  const q = expr.trim().toLowerCase();
  if (!q) return true;

  // Support Wireshark-style clauses separated by spaces or &&
  const clauses = q.split(/\s+&&\s+|\s+/).filter(Boolean);
  return clauses.every((clause) => {
    if (clause.includes("==")) {
      const [k, v] = clause.split("==").map((s) => s.trim());
      if (!v) return true;
      if (k === "ip" || k === "ip.addr") return pkt.srcIp.toLowerCase().includes(v) || pkt.dstIp.toLowerCase().includes(v);
      if (k === "ip.src" || k === "src") return pkt.srcIp.toLowerCase().includes(v);
      if (k === "ip.dst" || k === "dst") return pkt.dstIp.toLowerCase().includes(v);
      if (k === "port") return String(pkt.srcPort) === v || String(pkt.dstPort) === v;
      if (k === "app" || k === "proc") return pkt.processName.toLowerCase().includes(v);
      if (k === "url") return pkt.browserUrl.toLowerCase().includes(v) || pkt.browserDomain.toLowerCase().includes(v);
      if (k === "proto") return pkt.protocol.toLowerCase() === v || pkt.transportLayer.toLowerCase() === v;
    }
    return (
      pkt.protocol.toLowerCase().includes(clause) ||
      pkt.transportLayer.toLowerCase().includes(clause) ||
      pkt.srcIp.toLowerCase().includes(clause) ||
      pkt.dstIp.toLowerCase().includes(clause) ||
      String(pkt.srcPort).includes(clause) ||
      String(pkt.dstPort).includes(clause) ||
      pkt.processName.toLowerCase().includes(clause) ||
      pkt.browserDomain.toLowerCase().includes(clause) ||
      pkt.browserUrl.toLowerCase().includes(clause) ||
      pkt.dnsQuery.toLowerCase().includes(clause) ||
      pkt.tlsSni.toLowerCase().includes(clause) ||
      pkt.tcpFlags.toLowerCase().includes(clause)
    );
  });
}

const TrafficPage = () => {
  const { user } = useAuth();
  const { toast } = useToast();
  const { selectedEndpoint } = useSelectedEndpoint();

  const [streamSnap, setStreamSnap] = useState<PacketStreamSnapshot | null>(null);
  const [packetHistory, setPacketHistory] = useState<CapturedPacketRecord[]>([]);
  const [sessions, setSessions] = useState<CaptureSessionMetadataRecord[]>([]);
  const [autoCfg, setAutoCfg] = useState<AutoCaptureConfigRecord>({
    enabled: true,
    segmentMaxMb: 10,
    scheduledExportMinutes: 15,
    maxLocalStorageMb: 200,
    relayUrl: "http://127.0.0.1:8787/api/v1/evidence/pcapng",
  });
  const [savingAutoCfg, setSavingAutoCfg] = useState(false);
  const [evidenceExports, setEvidenceExports] = useState<EvidenceExportRecord[]>([]);
  const [relayStatus, setRelayStatus] = useState<{ reachable: boolean; configured: boolean; chatIdMasked?: string }>({
    reachable: false,
    configured: false,
  });
  const [selectedPacket, setSelectedPacket] = useState<CapturedPacketRecord | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [followStreamPkt, setFollowStreamPkt] = useState<CapturedPacketRecord | null>(null);

  // Filters
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [captureFilter, setCaptureFilter] = useState("ALL");
  const [displayFilter, setDisplayFilter] = useState("");
  const [ipFilter, setIpFilter] = useState("");
  const [portFilter, setPortFilter] = useState("");
  const [appFilter, setAppFilter] = useState("");
  const [showFilters, setShowFilters] = useState(true);
  const [blockingIp, setBlockingIp] = useState(false);

  // Expandable tree sections
  const [openLayers, setOpenLayers] = useState<Record<string, boolean>>({
    frame: true,
    ip: true,
    transport: true,
    app: true,
    payload: true,
  });

  // Recording state
  const [recState, setRecState] = useState<"idle" | "recording" | "paused" | "stopped">("idle");
  const [recSessionId, setRecSessionId] = useState<string | null>(null);
  const [recStartedAt, setRecStartedAt] = useState<Date | null>(null);
  const [recPacketCount, setRecPacketCount] = useState(0);
  const [recBytes, setRecBytes] = useState(0);
  const [recSkippedNoRaw, setRecSkippedNoRaw] = useState(0);
  const [maxSizeMb, setMaxSizeMb] = useState("50");
  const [maxDurationSec, setMaxDurationSec] = useState("300");
  const [elapsedSec, setElapsedSec] = useState(0);

  const seenPacketKeysRef = useRef<Set<string>>(new Set());
  const recordedKeysRef = useRef<Set<string>>(new Set());

  const ownerUid = user?.uid;
  const endpointId = selectedEndpoint?.endpointId;

  useEffect(() => {
    setPacketHistory([]);
    setSelectedPacket(null);
    setSelectedIds(new Set());
    seenPacketKeysRef.current.clear();
  }, [endpointId]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid || !endpointId) {
      setStreamSnap(null);
      setSessions([]);
      return;
    }
    const u1 = subscribeEndpointPacketStream(ownerUid, endpointId, (snap) => {
      setStreamSnap(snap);
      if (!snap || snap.packets.length === 0) return;
      setPacketHistory((prev) => {
        const next = [...prev];
        for (const pkt of snap.packets) {
          const key = `${pkt.packetNo}-${pkt.srcIp}:${pkt.srcPort}-${pkt.dstIp}:${pkt.dstPort}`;
          if (!seenPacketKeysRef.current.has(key)) {
            seenPacketKeysRef.current.add(key);
            next.push(pkt);
          }
        }
        return next.slice(-500);
      });
    });
    const u2 = subscribeCaptureSessions(ownerUid, endpointId, setSessions);
    const u3 = subscribeAutoCaptureConfig(ownerUid, endpointId, setAutoCfg);
    const u4 = subscribeEvidenceExports(ownerUid, endpointId, setEvidenceExports);
    return () => {
      u1();
      u2();
      u3();
      u4();
    };
  }, [ownerUid, endpointId]);

  useEffect(() => {
    const rawUrl = autoCfg.relayUrl?.trim();
    if (!rawUrl) {
      setRelayStatus({ reachable: false, configured: false });
      return;
    }
    let cancelled = false;
    try {
      const origin = new URL(rawUrl).origin;
      fetch(`${origin}/api/v1/telegram/status`)
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (!cancelled && d) {
            setRelayStatus({
              reachable: true,
              configured: Boolean(d.configured),
              chatIdMasked: d.chatIdMasked || "",
            });
          }
        })
        .catch(() => {
          if (!cancelled) setRelayStatus({ reachable: false, configured: false });
        });
    } catch {
      setRelayStatus({ reachable: false, configured: false });
    }
    return () => {
      cancelled = true;
    };
  }, [autoCfg.relayUrl]);

  // Fallback synthesized view ONLY from real activeConnections if packetStream hasn't arrived yet
  const effectivePackets: CapturedPacketRecord[] = useMemo(() => {
    if (packetHistory.length > 0) return packetHistory;
    if (!selectedEndpoint?.activeConnections?.length) return [];
    return selectedEndpoint.activeConnections.map((c, idx) => ({
      packetNo: idx + 1,
      capturedAt: selectedEndpoint.lastSeenAt instanceof Date ? selectedEndpoint.lastSeenAt : new Date(),
      srcIp: c.localAddress,
      dstIp: c.remoteAddress,
      srcPort: c.localPort,
      dstPort: c.remotePort,
      protocol: c.remotePort === 443 ? "TLS" : c.remotePort === 53 ? "DNS" : c.remotePort === 80 ? "HTTP" : c.protocol,
      transportLayer: c.protocol || "TCP",
      lengthBytes: 0,
      processId: c.processId || 0,
      processName: c.processName || "",
      interfaceName: "socket_table",
      tcpFlags: c.state,
      connectionState: c.state,
      seqNum: 0,
      ackNum: 0,
      ttl: 64,
      dnsQuery: "",
      dnsAnswers: "",
      tlsSni: c.remoteHost || "",
      tlsVersion: "",
      browserUrl: c.browserUrl || "UNKNOWN",
      browserDomain: c.browserDomain || c.remoteHost || "",
      urlSource: c.urlSource || "unavailable",
      payloadPreview: "",
      rawFrameBase64: "",
    }));
  }, [packetHistory, selectedEndpoint]);

  // Recording ingestion into IndexedDB
  useEffect(() => {
    if (recState !== "recording" || !recSessionId) return;
    const newOnes = effectivePackets.filter((p) => {
      if (captureFilter !== "ALL" && p.protocol !== captureFilter && p.transportLayer !== captureFilter) {
        return false;
      }
      const key = `${p.packetNo}-${p.srcIp}:${p.srcPort}-${p.dstIp}:${p.dstPort}`;
      if (recordedKeysRef.current.has(key)) return false;
      recordedKeysRef.current.add(key);
      return true;
    });
    if (newOnes.length === 0) return;

    appendPacketsToIndexedDb(
      recSessionId,
      newOnes.map((p) => ({
        packetNo: p.packetNo,
        capturedAt: p.capturedAt,
        rawFrameBase64: p.rawFrameBase64,
      }))
    )
      .then(({ addedCount, addedBytes, skippedNoRaw }) => {
        setRecPacketCount((c) => c + addedCount);
        setRecBytes((b) => b + addedBytes);
        if (skippedNoRaw > 0) setRecSkippedNoRaw((s) => s + skippedNoRaw);
      })
      .catch(() => {
        // Ignore transient IndexedDB error
      });
  }, [effectivePackets, recState, recSessionId, captureFilter]);

  // Recording duration timer + limit guard
  useEffect(() => {
    if (recState !== "recording" || !recStartedAt) return;
    const timer = setInterval(() => {
      const sec = Math.floor((Date.now() - recStartedAt.getTime()) / 1000);
      setElapsedSec(sec);
      const maxDur = Math.max(10, Number(maxDurationSec) || 300);
      const maxBytes = Math.max(1, Number(maxSizeMb) || 50) * 1024 * 1024;
      if (sec >= maxDur || recBytes >= maxBytes) {
        void handleStopRecording("completed");
      }
    }, 1000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recState, recStartedAt, maxDurationSec, maxSizeMb, recBytes]);

  const handleStartRecording = () => {
    if (!selectedEndpoint) {
      toast({ title: "Select an endpoint first", variant: "destructive" });
      return;
    }
    const sid = `cap_${selectedEndpoint.endpointId}_${Date.now()}`;
    recordedKeysRef.current.clear();
    setRecSessionId(sid);
    setRecStartedAt(new Date());
    setRecPacketCount(0);
    setRecBytes(0);
    setRecSkippedNoRaw(0);
    setElapsedSec(0);
    setRecState("recording");
    toast({ title: "Packet Recording Started", description: "Buffering real captured frames locally in IndexedDB." });
  };

  const handleStopRecording = async (status: "completed" | "interrupted" = "completed") => {
    setRecState("stopped");
    if (!recSessionId || !selectedEndpoint || !ownerUid || !recStartedAt) return;
    const stoppedAt = new Date();
    const durationSec = Math.max(1, Math.floor((stoppedAt.getTime() - recStartedAt.getTime()) / 1000));
    try {
      await saveCaptureSessionMetadata(ownerUid, {
        sessionId: recSessionId,
        endpointId: selectedEndpoint.endpointId,
        endpointHostname: selectedEndpoint.hostname,
        startedAt: recStartedAt,
        stoppedAt,
        durationSec,
        packetCount: recPacketCount,
        fileSizeBytes: recBytes,
        status,
      });
      toast({
        title: "Capture Finalized",
        description: `${recPacketCount} packet(s) (${(recBytes / 1024).toFixed(1)} KB) ready for PCAPNG download.`,
      });
    } catch {
      // Metadata save is non-fatal for local download
    }
  };

  const handleDownloadPcapng = async (targetSessionId?: string) => {
    const sid = targetSessionId || recSessionId;
    if (!sid) return;
    const { blob, packetCount } = await exportSessionAsPcapngBlob(sid);
    if (packetCount === 0) {
      toast({
        title: "No Raw Packet Bytes Recorded",
        description: "PCAPNG requires raw Ethernet/IPv4 frames from an elevated Windows raw-socket capture.",
        variant: "destructive",
      });
      return;
    }
    await downloadBlobToComputer(blob, `${sid}.pcapng`);
    toast({ title: "PCAPNG Downloaded", description: `Saved ${packetCount} packets as ${sid}.pcapng (Wireshark-ready).` });
  };

  const handleExportSelected = async () => {
    const chosen = filteredPackets.filter((p) =>
      selectedIds.has(`${p.packetNo}-${p.srcIp}:${p.srcPort}-${p.dstIp}:${p.dstPort}`)
    );
    if (chosen.length === 0) {
      toast({ title: "No packets selected", variant: "destructive" });
      return;
    }
    const { blob, packetCount } = buildPcapngBlobFromPackets(
      chosen.map((p) => ({ packetNo: p.packetNo, capturedAt: p.capturedAt, rawFrameBase64: p.rawFrameBase64 }))
    );
    if (packetCount > 0) {
      await downloadBlobToComputer(blob, `sentinel_selected_${Date.now()}.pcapng`);
      toast({ title: "Selected Packets Exported", description: `${packetCount} packets exported to PCAPNG.` });
    } else {
      const jsonBlob = new Blob([JSON.stringify(chosen, null, 2)], { type: "application/json" });
      await downloadBlobToComputer(jsonBlob, `sentinel_selected_flows_${Date.now()}.json`);
      toast({ title: "Selected Flows Exported", description: "Exported as JSON (no raw frame bytes on non-root flow)." });
    }
  };

  const filteredPackets = useMemo(() => {
    return effectivePackets.filter((p) => {
      if (protocolFilter !== "ALL" && p.protocol !== protocolFilter && p.transportLayer !== protocolFilter) return false;
      if (ipFilter.trim()) {
        const q = ipFilter.trim().toLowerCase();
        if (!p.srcIp.toLowerCase().includes(q) && !p.dstIp.toLowerCase().includes(q)) return false;
      }
      if (portFilter.trim()) {
        const q = portFilter.trim();
        if (String(p.srcPort) !== q && String(p.dstPort) !== q) return false;
      }
      if (appFilter.trim()) {
        const q = appFilter.trim().toLowerCase();
        if (!p.processName.toLowerCase().includes(q) && !p.browserUrl.toLowerCase().includes(q)) return false;
      }
      if (displayFilter.trim() && !matchesDisplayFilter(p, displayFilter)) return false;
      return true;
    });
  }, [effectivePackets, protocolFilter, ipFilter, portFilter, appFilter, displayFilter]);

  const followStreamPackets = useMemo(() => {
    if (!followStreamPkt) return [];
    const aIp = followStreamPkt.srcIp;
    const aPort = followStreamPkt.srcPort;
    const bIp = followStreamPkt.dstIp;
    const bPort = followStreamPkt.dstPort;
    return effectivePackets.filter(
      (p) =>
        (p.srcIp === aIp && p.srcPort === aPort && p.dstIp === bIp && p.dstPort === bPort) ||
        (p.srcIp === bIp && p.srcPort === bPort && p.dstIp === aIp && p.dstPort === aPort)
    );
  }, [followStreamPkt, effectivePackets]);

  const hexLines = useMemo(
    () => (selectedPacket ? formatHexAsciiLines(selectedPacket.rawFrameBase64) : []),
    [selectedPacket]
  );

  const handleBlockDestinationIp = async (ip: string) => {
    if (!selectedEndpoint || !user?.uid || !ip) return;
    setBlockingIp(true);
    try {
      await createSafeFirewallPolicy({
        ownerUid: user.uid,
        endpointId: selectedEndpoint.endpointId,
        action: "block_ip",
        targetIp: ip,
        direction: "Outbound",
        reason: "Blocked from Wireshark Packet Inspector",
      });
      toast({ title: "Block IP Queued", description: `Outbound block for ${ip} queued.` });
    } catch (err) {
      toast({ title: "Policy Failed", description: err instanceof Error ? err.message : "Error", variant: "destructive" });
    } finally {
      setBlockingIp(false);
    }
  };

  const protocols = ["ALL", "TLS", "DNS", "HTTP", "QUIC", "TCP", "UDP", "ICMP"];

  return (
    <div className="space-y-4">
      <EndpointSelectorBar />

      {/* Header + Local PCAPNG Recording Controls */}
      <div className="glass-card rounded-xl border border-border/60 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold flex items-center gap-2">
              <Network className="w-5 h-5 text-primary" />
              Network Packet Inspector
            </h1>
            <p className="text-xs text-muted-foreground font-mono mt-0.5">
              Mode: <span className="text-foreground font-semibold">{streamSnap?.captureMode || "awaiting_stream"}</span>
              {streamSnap?.interfaceName ? ` · NIC: ${streamSnap.interfaceName}` : ""}
              {` · Buffered: ${effectivePackets.length} pkts`}
              {streamSnap?.totalCapturedCount ? ` · Total: ${streamSnap.totalCapturedCount}` : ""}
              {(streamSnap?.droppedCount ?? 0) > 0 ? (
                <span className="text-amber-500"> · Dropped (ring): {streamSnap?.droppedCount}</span>
              ) : null}
            </p>
          </div>

          {/* Recording Controls */}
          <div className="flex flex-wrap items-center gap-2">
            {recState === "idle" || recState === "stopped" ? (
              <Button size="sm" onClick={handleStartRecording} className="gap-1.5 bg-rose-600 hover:bg-rose-700 text-white">
                <Circle className="w-3.5 h-3.5 fill-current" />
                RECORD
              </Button>
            ) : recState === "recording" ? (
              <>
                <Button size="sm" variant="outline" onClick={() => setRecState("paused")} className="gap-1.5">
                  <Pause className="w-3.5 h-3.5" />
                  PAUSE
                </Button>
                <Button size="sm" variant="destructive" onClick={() => void handleStopRecording("completed")} className="gap-1.5">
                  <Square className="w-3.5 h-3.5" />
                  STOP
                </Button>
              </>
            ) : (
              <>
                <Button size="sm" onClick={() => setRecState("recording")} className="gap-1.5 bg-emerald-600 hover:bg-emerald-700 text-white">
                  <Play className="w-3.5 h-3.5" />
                  RESUME
                </Button>
                <Button size="sm" variant="destructive" onClick={() => void handleStopRecording("completed")} className="gap-1.5">
                  <Square className="w-3.5 h-3.5" />
                  STOP
                </Button>
              </>
            )}

            <Button
              size="sm"
              variant="outline"
              disabled={!recSessionId || recPacketCount === 0}
              onClick={() => void handleDownloadPcapng()}
              className="gap-1.5"
            >
              <Download className="w-3.5 h-3.5" />
              DOWNLOAD PCAPNG
            </Button>

            <Button size="sm" variant="outline" onClick={() => void handleExportSelected()} disabled={selectedIds.size === 0} className="gap-1.5">
              <FileCode2 className="w-3.5 h-3.5" />
              Export Selected ({selectedIds.size})
            </Button>

            <Button size="sm" variant="ghost" onClick={() => setShowFilters((s) => !s)} className="gap-1.5">
              <Filter className="w-3.5 h-3.5" />
              Filters
            </Button>
          </div>
        </div>

        {/* Recording Status & Limits Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-border/40 text-xs">
          <div className="flex flex-wrap items-center gap-4 font-mono">
            <span className="flex items-center gap-1.5">
              <HardDrive className="w-3.5 h-3.5 text-primary" />
              IndexedDB Buffer:{" "}
              <strong>
                {recPacketCount} pkts · {(recBytes / 1024).toFixed(1)} KB
              </strong>
              {recSkippedNoRaw > 0 && (
                <span className="text-amber-500">({recSkippedNoRaw} non-raw flows skipped)</span>
              )}
            </span>
            {recState !== "idle" && (
              <span>
                Status: <strong className="uppercase text-primary">{recState}</strong> · {elapsedSec}s
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="text-muted-foreground">Capture Filter:</label>
            <select
              value={captureFilter}
              onChange={(e) => setCaptureFilter(e.target.value)}
              className="h-7 rounded border border-border bg-background px-2 text-xs font-mono"
            >
              <option value="ALL">All Traffic</option>
              <option value="TLS">TLS Only</option>
              <option value="DNS">DNS Only</option>
              <option value="HTTP">HTTP Only</option>
              <option value="TCP">TCP Only</option>
              <option value="UDP">UDP Only</option>
            </select>
            <label className="text-muted-foreground ml-2">Max MB:</label>
            <Input value={maxSizeMb} onChange={(e) => setMaxSizeMb(e.target.value)} className="h-7 w-16 text-xs font-mono" />
            <label className="text-muted-foreground">Max Sec:</label>
            <Input value={maxDurationSec} onChange={(e) => setMaxDurationSec(e.target.value)} className="h-7 w-16 text-xs font-mono" />
          </div>
        </div>

        {/* Wireshark Display Filter Bar */}
        {showFilters && (
          <div className="space-y-2 pt-2 border-t border-border/40">
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[240px]">
                <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-2.5 top-2.5" />
                <Input
                  value={displayFilter}
                  onChange={(e) => setDisplayFilter(e.target.value)}
                  placeholder="Display filter (e.g. tls, dns, ip == 142.250, port == 443, app == chrome, url == youtube)"
                  className="h-8 pl-8 text-xs font-mono"
                />
              </div>
              <Input value={ipFilter} onChange={(e) => setIpFilter(e.target.value)} placeholder="Src/Dst IP" className="h-8 w-32 text-xs font-mono" />
              <Input value={portFilter} onChange={(e) => setPortFilter(e.target.value)} placeholder="Port" className="h-8 w-20 text-xs font-mono" />
              <Input value={appFilter} onChange={(e) => setAppFilter(e.target.value)} placeholder="App / URL" className="h-8 w-32 text-xs font-mono" />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {protocols.map((p) => (
                <button
                  key={p}
                  onClick={() => setProtocolFilter(p)}
                  className={cn(
                    "px-2.5 py-0.5 rounded text-[11px] font-mono border transition",
                    protocolFilter === p
                      ? "bg-primary text-primary-foreground border-primary"
                      : "bg-background/60 text-muted-foreground border-border/60 hover:text-foreground"
                  )}
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Main Split: Packet Table + Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className={cn("glass-card rounded-xl border border-border/60 overflow-hidden", selectedPacket ? "xl:col-span-7" : "xl:col-span-12")}>
          <div className="overflow-x-auto max-h-[540px] overflow-y-auto">
            <table className="w-full text-xs">
              <thead className="sticky top-0 bg-card/95 backdrop-blur border-b border-border/60 text-muted-foreground font-mono text-[11px]">
                <tr>
                  <th className="p-2 text-left w-7">
                    <input
                      type="checkbox"
                      aria-label="Select all packets"
                      checked={filteredPackets.length > 0 && selectedIds.size === filteredPackets.length}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedIds(new Set(filteredPackets.map((p) => `${p.packetNo}-${p.srcIp}:${p.srcPort}-${p.dstIp}:${p.dstPort}`)));
                        } else {
                          setSelectedIds(new Set());
                        }
                      }}
                    />
                  </th>
                  <th className="p-2 text-left">No.</th>
                  <th className="p-2 text-left">Time</th>
                  <th className="p-2 text-left">Source</th>
                  <th className="p-2 text-left">Destination</th>
                  <th className="p-2 text-left">Proto</th>
                  <th className="p-2 text-right">Len</th>
                  <th className="p-2 text-left">App / Process</th>
                  <th className="p-2 text-left">Info (DNS / SNI / URL)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/30 font-mono text-[11px]">
                {filteredPackets.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="p-10 text-center text-muted-foreground font-sans">
                      {selectedEndpoint
                        ? "Waiting for live packets from endpoint..."
                        : "Select an endpoint above to inspect live packets."}
                    </td>
                  </tr>
                ) : (
                  filteredPackets.map((pkt, idx) => {
                    const key = `${pkt.packetNo}-${pkt.srcIp}:${pkt.srcPort}-${pkt.dstIp}:${pkt.dstPort}`;
                    const isSel = selectedPacket?.packetNo === pkt.packetNo && selectedPacket?.srcPort === pkt.srcPort;
                    const infoText =
                      pkt.browserUrl !== "UNKNOWN"
                        ? pkt.browserUrl
                        : pkt.dnsQuery
                          ? `DNS ${pkt.dnsQuery}${pkt.dnsAnswers ? ` -> ${pkt.dnsAnswers}` : ""}`
                          : pkt.tlsSni || pkt.browserDomain || pkt.tcpFlags || "UNKNOWN";

                    return (
                      <tr
                        key={`${key}-${idx}`}
                        onClick={() => setSelectedPacket(pkt)}
                        className={cn(
                          "cursor-pointer hover:bg-primary/5 transition-colors",
                          isSel && "bg-primary/15"
                        )}
                      >
                        <td className="p-2" onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            checked={selectedIds.has(key)}
                            onChange={(e) => {
                              setSelectedIds((prev) => {
                                const next = new Set(prev);
                                if (e.target.checked) next.add(key);
                                else next.delete(key);
                                return next;
                              });
                            }}
                          />
                        </td>
                        <td className="p-2 text-muted-foreground">{pkt.packetNo}</td>
                        <td className="p-2 whitespace-nowrap">{pkt.capturedAt.toLocaleTimeString()}</td>
                        <td className="p-2 whitespace-nowrap">{pkt.srcIp}:{pkt.srcPort}</td>
                        <td className="p-2 whitespace-nowrap">{pkt.dstIp}:{pkt.dstPort}</td>
                        <td className="p-2">
                          <span className={cn("px-1.5 py-0.5 rounded border text-[10px] font-bold", PROTOCOL_COLORS[pkt.protocol] || PROTOCOL_COLORS.TCP)}>
                            {pkt.protocol}
                          </span>
                        </td>
                        <td className="p-2 text-right">{pkt.lengthBytes || "-"}</td>
                        <td className="p-2 max-w-[140px] truncate">{pkt.processName || "-"}</td>
                        <td className="p-2 max-w-[260px] truncate text-foreground/90" title={infoText}>
                          {pkt.urlSource === "confirmed_http" && (
                            <span className="mr-1.5 px-1 py-0.5 rounded bg-emerald-500/15 text-emerald-400 text-[9px] font-bold">HTTP</span>
                          )}
                          {(pkt.urlSource === "historical_browser_url" || pkt.urlSource.endsWith("_history")) && (
                            <span className="mr-1.5 px-1 py-0.5 rounded bg-amber-500/15 text-amber-400 text-[9px] font-bold" title="Correlated Browser History (not decrypted from HTTPS)">HIST</span>
                          )}
                          {pkt.urlSource === "domain_only" && (
                            <span className="mr-1.5 px-1 py-0.5 rounded bg-sky-500/15 text-sky-400 text-[9px] font-bold">DOM</span>
                          )}
                          {infoText}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Detailed Packet Inspection Panel */}
        {selectedPacket && (
          <div className="xl:col-span-5 glass-card rounded-xl border border-border/60 p-4 space-y-3 max-h-[540px] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-border/50 pb-2">
              <div className="flex items-center gap-2 text-xs font-bold">
                <Layers className="w-4 h-4 text-primary" />
                Packet #{selectedPacket.packetNo} Inspection
              </div>
              <div className="flex items-center gap-1.5">
                <Button size="sm" variant="outline" className="h-7 text-[11px]" onClick={() => setFollowStreamPkt(selectedPacket)}>
                  Follow Stream
                </Button>
                <Button
                  size="sm"
                  variant="destructive"
                  className="h-7 text-[11px] gap-1"
                  disabled={blockingIp || !selectedPacket.dstIp}
                  onClick={() => void handleBlockDestinationIp(selectedPacket.dstIp)}
                >
                  <Ban className="w-3 h-3" />
                  Block IP
                </Button>
                <Button size="icon" variant="ghost" className="h-7 w-7" onClick={() => setSelectedPacket(null)}>
                  <X className="w-3.5 h-3.5" />
                </Button>
              </div>
            </div>

            {/* Expandable Protocol Tree */}
            {[
              {
                id: "frame",
                title: `Link Layer: Raw IPv4 (LINKTYPE_IPV4 = 228) · Frame ${selectedPacket.packetNo}: ${selectedPacket.lengthBytes} bytes`,
                rows: [
                  ["Timestamp", selectedPacket.capturedAt instanceof Date ? selectedPacket.capturedAt.toISOString() : "—"],
                  ["Interface", selectedPacket.interfaceName || "Unknown"],
                  ["Link Type", "Raw IPv4 (LINKTYPE_IPV4 / 228 — no fabricated MAC headers)"],
                  ["Length", `${selectedPacket.lengthBytes} bytes`],
                ],
              },
              {
                id: "ip",
                title: `Internet Protocol Version 4, Src: ${selectedPacket.srcIp}, Dst: ${selectedPacket.dstIp}`,
                rows: [
                  ["Source IP", selectedPacket.srcIp],
                  ["Destination IP", selectedPacket.dstIp],
                  ["TTL", String(selectedPacket.ttl)],
                  ["Protocol", selectedPacket.transportLayer],
                ],
              },
              {
                id: "transport",
                title: `${selectedPacket.transportLayer}, Src Port: ${selectedPacket.srcPort}, Dst Port: ${selectedPacket.dstPort}`,
                rows: [
                  ["Source Port", String(selectedPacket.srcPort)],
                  ["Destination Port", String(selectedPacket.dstPort)],
                  ["Flags / State", selectedPacket.tcpFlags || selectedPacket.connectionState || "-"],
                  ["Sequence Number", String(selectedPacket.seqNum)],
                  ["Acknowledgement Number", String(selectedPacket.ackNum)],
                ],
              },
              {
                id: "app",
                title: `Application & Browser Attribution: ${selectedPacket.processName || "Unknown"} (PID ${selectedPacket.processId || 0})`,
                rows: [
                  ["Application / Process", `${selectedPacket.processName || "Unknown"} (PID ${selectedPacket.processId || 0})`],
                  ["Browser URL", selectedPacket.browserUrl],
                  ["Domain", selectedPacket.browserDomain || "UNKNOWN"],
                  ["Attribution Source", selectedPacket.urlSource],
                ],
              },
              {
                id: "payload",
                title: `Decoded Metadata (DNS / TLS / Payload)`,
                rows: [
                  ["DNS Query", selectedPacket.dnsQuery || "-"],
                  ["DNS Answers", selectedPacket.dnsAnswers || "-"],
                  ["TLS Version", selectedPacket.tlsVersion || "-"],
                  ["TLS SNI", selectedPacket.tlsSni || "-"],
                  ["Payload Preview", selectedPacket.payloadPreview || "(encrypted or empty)"],
                ],
              },
            ].map((sec) => {
              const isOpen = openLayers[sec.id] !== false;
              return (
                <div key={sec.id} className="rounded-lg border border-border/50 bg-background/40 overflow-hidden text-xs">
                  <button
                    onClick={() => setOpenLayers((prev) => ({ ...prev, [sec.id]: !isOpen }))}
                    className="w-full flex items-center gap-1.5 px-2.5 py-1.5 font-semibold text-left hover:bg-muted/40"
                  >
                    {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                    <span className="truncate">{sec.title}</span>
                  </button>
                  {isOpen && (
                    <div className="px-3 pb-2 pt-1 space-y-1 border-t border-border/40 font-mono text-[11px]">
                      {sec.rows.map(([k, v]) => (
                        <div key={k} className="flex justify-between gap-2">
                          <span className="text-muted-foreground shrink-0">{k}:</span>
                          <span className="text-right break-all">{v}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}

            {/* Raw Hex + ASCII View */}
            <div className="rounded-lg border border-border/50 bg-[#0B1120] p-2.5 space-y-1">
              <div className="text-[11px] font-bold text-slate-300 flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-sky-400" />
                Raw Packet Bytes (Hex &amp; ASCII)
              </div>
              {hexLines.length === 0 ? (
                <div className="text-[11px] text-slate-400 font-mono py-2">
                  Raw frame bytes unavailable for this flow (socket-table attribution only).
                </div>
              ) : (
                <pre className="text-[10px] leading-4 font-mono text-slate-200 overflow-x-auto max-h-44">
                  {hexLines.map((l) => `${l.offset}  ${l.hex}  |${l.ascii}|`).join("\n")}
                </pre>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Capture Sessions Metadata History */}
      {/* Automated PCAPNG Capture, Quota Protection & Server-Side Telegram Delivery */}
      <div className="glass-card rounded-xl border border-border/60 p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-primary" />
              Automated PCAPNG Capture &amp; Server-Side Telegram Delivery
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              {(selectedEndpoint?.osVersion || "").toLowerCase().includes("android")
                ? "Android Endpoint: App/socket-level network telemetry only (non-root Android does not provide raw PCAPNG capture)."
                : "Windows Endpoint: Raw IPv4 capture (LINKTYPE_IPV4 / 228), DPAPI-encrypted local queue, SHA-256 verification, <= 25 MB rotation. Raw packets are NEVER stored in Firestore."}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="px-2.5 py-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 flex items-center gap-1">
              <Lock className="w-3 h-3" />
              Firebase Quota Guard: Active (Metadata Only)
            </span>
            <span
              className={cn(
                "px-2.5 py-1 rounded-full border flex items-center gap-1",
                relayStatus.reachable && relayStatus.configured
                  ? "border-primary/40 bg-primary/10 text-primary"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-400"
              )}
            >
              <Send className="w-3 h-3" />
              {relayStatus.reachable
                ? relayStatus.configured
                  ? `Relay Ready (${relayStatus.chatIdMasked || "Chat Configured"})`
                  : "Relay Online (Server Token Unset)"
                : "Relay Offline (Local Encrypted Queue Active)"}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-5 gap-3 text-xs items-end">
          <label className="flex items-center gap-2 p-2.5 rounded-lg border border-border/50 bg-background/40 cursor-pointer">
            <input
              type="checkbox"
              checked={autoCfg.enabled}
              onChange={(e) => setAutoCfg((c) => ({ ...c, enabled: e.target.checked }))}
              className="rounded"
            />
            <span className="font-semibold">Automatic Capture</span>
          </label>
          <div className="space-y-1">
            <span className="text-muted-foreground">Segment Threshold (1–25 MB)</span>
            <Input
              type="number"
              min={1}
              max={25}
              value={autoCfg.segmentMaxMb}
              onChange={(e) =>
                setAutoCfg((c) => ({ ...c, segmentMaxMb: Math.min(25, Math.max(1, Number(e.target.value) || 10)) }))
              }
              className="h-9 font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <span className="text-muted-foreground">Scheduled Export (min)</span>
            <Input
              type="number"
              min={1}
              max={1440}
              value={autoCfg.scheduledExportMinutes}
              onChange={(e) =>
                setAutoCfg((c) => ({
                  ...c,
                  scheduledExportMinutes: Math.min(1440, Math.max(1, Number(e.target.value) || 15)),
                }))
              }
              className="h-9 font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <span className="text-muted-foreground">Server-Side Relay URL (No Secrets)</span>
            <Input
              value={autoCfg.relayUrl}
              onChange={(e) => setAutoCfg((c) => ({ ...c, relayUrl: e.target.value }))}
              placeholder="http://127.0.0.1:8787/api/v1/evidence/pcapng"
              className="h-9 font-mono text-xs"
            />
          </div>
          <Button
            size="sm"
            disabled={!ownerUid || !endpointId || savingAutoCfg}
            onClick={async () => {
              if (!ownerUid || !endpointId) return;
              setSavingAutoCfg(true);
              try {
                await saveAutoCaptureConfig(ownerUid, endpointId, autoCfg);
                toast({
                  title: "Automation Policy Saved",
                  description: `Auto-PCAPNG ${autoCfg.enabled ? "enabled" : "paused"} (${autoCfg.segmentMaxMb} MB / ${autoCfg.scheduledExportMinutes}m).`,
                });
              } catch (err) {
                toast({
                  title: "Failed to save policy",
                  description: err instanceof Error ? err.message : "Error",
                  variant: "destructive",
                });
              } finally {
                setSavingAutoCfg(false);
              }
            }}
          >
            {savingAutoCfg ? "Saving..." : "Save Automation Policy"}
          </Button>
        </div>

        {evidenceExports.length > 0 && (
          <div className="overflow-x-auto border border-border/50 rounded-lg">
            <table className="w-full text-xs">
              <thead className="bg-muted/50 text-muted-foreground">
                <tr>
                  <th className="text-left p-2 font-semibold">Capture ID</th>
                  <th className="text-left p-2 font-semibold">Packets / Dropped</th>
                  <th className="text-left p-2 font-semibold">Size / Duration</th>
                  <th className="text-left p-2 font-semibold">SHA-256</th>
                  <th className="text-left p-2 font-semibold">Telegram Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40 font-mono">
                {evidenceExports.map((ex) => (
                  <tr key={ex.id} className="hover:bg-muted/30">
                    <td className="p-2">{ex.captureId}</td>
                    <td className="p-2">
                      {ex.packetCount} pkts · {ex.droppedCount} dropped
                    </td>
                    <td className="p-2">
                      {(ex.fileSizeBytes / 1024).toFixed(1)} KB · {ex.durationSec}s
                    </td>
                    <td className="p-2 text-[11px] text-muted-foreground" title={ex.sha256}>
                      {ex.sha256 ? `${ex.sha256.slice(0, 16)}…` : "—"}
                    </td>
                    <td className="p-2">
                      <span
                        className={cn(
                          "inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold uppercase",
                          ex.deliveryStatus === "Delivered"
                            ? "bg-emerald-500/15 text-emerald-400"
                            : ex.deliveryStatus === "Failed"
                            ? "bg-destructive/15 text-destructive"
                            : "bg-amber-500/15 text-amber-400"
                        )}
                      >
                        {ex.deliveryStatus === "Delivered" ? (
                          <CheckCircle2 className="w-3 h-3" />
                        ) : ex.deliveryStatus === "Failed" ? (
                          <AlertTriangle className="w-3 h-3" />
                        ) : (
                          <Clock className="w-3 h-3" />
                        )}
                        {ex.deliveryStatus}
                        {ex.telegramMessageId ? ` (#${ex.telegramMessageId})` : ""}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {sessions.length > 0 && (
        <div className="glass-card rounded-xl border border-border/60 p-4 space-y-2">
          <h2 className="text-xs font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
            <Globe className="w-4 h-4 text-primary" />
            Capture Session Metadata (Local PCAPNG Files Stored on Admin Computer)
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs font-mono">
            {sessions.slice(0, 6).map((s) => (
              <div key={s.id} className="p-2.5 rounded-lg border border-border/50 bg-background/40 flex items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-foreground">{s.sessionId}</div>
                  <div className="text-[10px] text-muted-foreground">
                    {s.packetCount} pkts · {(s.fileSizeBytes / 1024).toFixed(1)} KB · {s.durationSec}s · {s.status}
                  </div>
                </div>
                <Button size="sm" variant="outline" className="h-7 text-[11px]" onClick={() => void handleDownloadPcapng(s.sessionId)}>
                  <Download className="w-3 h-3" />
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Follow TCP Stream Modal */}
      {followStreamPkt && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-card border border-border rounded-xl max-w-3xl w-full p-5 space-y-3 max-h-[80vh] flex flex-col">
            <div className="flex items-center justify-between">
              <div className="text-sm font-bold flex items-center gap-2">
                <Info className="w-4 h-4 text-primary" />
                Follow Stream: {followStreamPkt.srcIp}:{followStreamPkt.srcPort} ↔ {followStreamPkt.dstIp}:{followStreamPkt.dstPort}
              </div>
              <Button size="icon" variant="ghost" onClick={() => setFollowStreamPkt(null)}>
                <X className="w-4 h-4" />
              </Button>
            </div>
            <div className="text-xs font-mono text-muted-foreground">
              {followStreamPackets.length} packet(s) in captured window
            </div>
            <div className="flex-1 overflow-y-auto rounded-lg bg-[#0B1120] p-3 font-mono text-xs text-slate-200 space-y-2">
              {followStreamPackets.map((p, idx) => (
                <div key={idx} className="border-b border-slate-800 pb-1.5">
                  <div className="text-[10px] text-sky-400">
                    #{p.packetNo} {p.srcIp}:{p.srcPort} → {p.dstIp}:{p.dstPort} [{p.tcpFlags || p.protocol}] ({p.lengthBytes} B)
                  </div>
                  <div className="text-slate-300 break-all">{p.payloadPreview || p.tlsSni || p.dnsQuery || "(no readable ASCII payload)"}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default TrafficPage;
