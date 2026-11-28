import { useEffect, useMemo, useState } from "react";
import { motion } from "framer-motion";
import { Radio, Shield, AlertTriangle, Activity, Zap } from "lucide-react";
import { LiveLogViewer } from "@/components/dashboard/LiveLogViewer";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { useWebSocket } from "@/hooks/useWebSocket";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  AuditLogRecord,
  EndpointAlertRecord,
  subscribeEndpointAlerts,
  subscribeUserAuditLogs,
} from "@/lib/sentinelFirebaseRepo";
import { useToast } from "@/hooks/use-toast";
import { LogEntry } from "@/data/mockData";
import { AnimatedCounter } from "@/components/dashboard/AnimatedCounter";

const LogsPage = () => {
  const { logs: wsLogs, stats: wsStats, connectionStatus } = useWebSocket();
  const { user } = useAuth();
  const { toast } = useToast();
  const { selectedEndpoint } = useSelectedEndpoint();

  const [alerts, setAlerts] = useState<EndpointAlertRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid) {
      setAuditLogs([]);
      return;
    }
    return subscribeUserAuditLogs(user.uid, setAuditLogs);
  }, [user?.uid]);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid || !selectedEndpoint) {
      setAlerts([]);
      return;
    }
    return subscribeEndpointAlerts(user.uid, selectedEndpoint.endpointId, setAlerts);
  }, [user?.uid, selectedEndpoint]);

  const scopedAuditLogs = useMemo(() => {
    if (!selectedEndpoint) return [];
    return auditLogs.filter(
      (a) => !a.targetEndpointId || a.targetEndpointId === selectedEndpoint.endpointId
    );
  }, [auditLogs, selectedEndpoint]);

  const firestoreLogs: LogEntry[] = useMemo(() => {
    if (!selectedEndpoint) return [];
    const entries: { sortMs: number; entry: LogEntry }[] = [];

    if (selectedEndpoint.lastSeenAt) {
      const s = selectedEndpoint.deviceSensors;
      const sensorPart = s
        ? ` | Bat ${s.batteryPercent ?? "AC"}% · Cam ${s.cameraInUse ? "ON" : "OFF"} · Mic ${s.microphoneInUse ? "ON" : "OFF"}`
        : "";
      entries.push({
        sortMs: selectedEndpoint.lastSeenAt.getTime(),
        entry: {
          id: `hb-${selectedEndpoint.endpointId}-${selectedEndpoint.lastSeenAt.getTime()}`,
          timestamp: selectedEndpoint.lastSeenAt.toLocaleTimeString(),
          level: selectedEndpoint.computedStatus === "error" ? "error" : "info",
          source: selectedEndpoint.hostname,
          status: selectedEndpoint.computedStatus === "online" ? "observed" : "suspicious",
          message: `Heartbeat ${selectedEndpoint.computedStatus.toUpperCase()} — CPU ${selectedEndpoint.latestMetrics?.cpuPercent?.toFixed(1) ?? "—"}%, RAM ${selectedEndpoint.latestMetrics?.memoryPercent?.toFixed(1) ?? "—"}%, FW ${selectedEndpoint.firewallEnabled ? "ON" : "OFF"}, ${(selectedEndpoint.activeConnections || []).length} TCP sockets${sensorPart}`,
        },
      });
    }

    (selectedEndpoint.activeConnections || []).slice(0, 20).forEach((conn, idx) => {
      entries.push({
        sortMs: (selectedEndpoint.lastSeenAt?.getTime() || Date.now()) - idx,
        entry: {
          id: `conn-${selectedEndpoint.endpointId}-${idx}-${conn.remoteAddress}-${conn.remotePort}`,
          timestamp: selectedEndpoint.lastSeenAt ? selectedEndpoint.lastSeenAt.toLocaleTimeString() : "Recent",
          level: "info",
          source: conn.processName || selectedEndpoint.hostname,
          protocol: conn.protocol,
          port: conn.remotePort,
          ip: conn.remoteAddress,
          status: "observed",
          message: `${conn.processName || "Process"} -> ${conn.remoteHost || conn.remoteAddress}:${conn.remotePort} (${conn.state})`,
        },
      });
    });

    alerts.forEach((al) => {
      entries.push({
        sortMs: al.eventTime.getTime(),
        entry: {
          id: `al-${al.id}`,
          timestamp: al.eventTime.toLocaleTimeString(),
          level:
            al.severity === "critical"
              ? "critical"
              : al.severity === "high"
                ? "error"
                : "warning",
          source: al.ruleId,
          status: al.enforced ? "blocked" : "suspicious",
          message: al.reason,
        },
      });
    });

    scopedAuditLogs.forEach((au) => {
      entries.push({
        sortMs: au.createdAt.getTime(),
        entry: {
          id: `aud-${au.id}`,
          timestamp: au.createdAt.toLocaleTimeString(),
          level: au.action.includes("block") || au.action.includes("isolate") ? "warning" : "info",
          source: "Audit",
          ip: au.targetIp || undefined,
          status: au.action.includes("block") ? "blocked" : "observed",
          message: `${au.action}: ${au.reason}`,
        },
      });
    });

    return entries
      .sort((a, b) => b.sortMs - a.sortMs)
      .map((x) => x.entry)
      .slice(0, 100);
  }, [selectedEndpoint, alerts, scopedAuditLogs]);

  const logs = isFirebaseConfigured ? firestoreLogs : wsLogs;
  const isLive = isFirebaseConfigured
    ? selectedEndpoint?.computedStatus === "online"
    : connectionStatus === "connected";
  const tcpCount = selectedEndpoint?.activeConnections?.length || 0;

  const handleLogClick = (log: LogEntry) => {
    toast({
      title: `${log.level.toUpperCase()}: ${log.source}`,
      description: log.message,
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold text-foreground">Endpoint Event &amp; Telemetry Stream</h1>
            <div
              className={`flex items-center gap-2 px-2.5 py-1 rounded-full border ${
                isLive ? "bg-success/10 border-success/20" : "bg-muted/30 border-border"
              }`}
            >
              <Radio
                className={`w-3 h-3 ${isLive ? "text-success live-pulse" : "text-muted-foreground"}`}
              />
              <span
                className={`text-[10px] font-mono font-medium ${
                  isLive ? "text-success" : "text-muted-foreground"
                }`}
              >
                {isLive ? "FIRESTORE LIVE" : selectedEndpoint ? selectedEndpoint.computedStatus.toUpperCase() : "NO ENDPOINTS"}
              </span>
            </div>
          </div>
          <p className="text-muted-foreground text-sm mt-1">
            Live heartbeats, socket events, alerts, and actions strictly for{" "}
            <strong className="text-foreground">{selectedEndpoint?.hostname || "selected endpoint"}</strong>
          </p>
        </div>

        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-muted/40 border border-border/60 self-start">
          <Zap className={isLive ? "w-4 h-4 text-success live-pulse" : "w-4 h-4 text-muted-foreground"} />
          <span className="text-xs font-mono text-muted-foreground">
            {isFirebaseConfigured ? (selectedEndpoint?.hostname || "UNSELECTED") : "OFFLINE"}
          </span>
        </div>
      </div>

      <EndpointSelectorBar contextLabel="Live Logs" />

      <motion.div
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        className="grid grid-cols-2 md:grid-cols-4 gap-3"
      >
        <div className="glass-card rounded-lg p-3 border border-border/50">
          <div className="flex items-center gap-2 mb-1">
            <Activity className="w-3.5 h-3.5 text-primary" />
            <span className="text-[10px] text-muted-foreground font-medium uppercase">Stream Entries</span>
          </div>
          <AnimatedCounter
            value={isFirebaseConfigured ? logs.length : wsStats.totalPackets}
            className="text-lg font-bold font-mono text-foreground"
          />
        </div>

        <div className="glass-card rounded-lg p-3 border border-destructive/20">
          <div className="flex items-center gap-2 mb-1">
            <Shield className="w-3.5 h-3.5 text-destructive" />
            <span className="text-[10px] text-muted-foreground font-medium uppercase">Audit Actions</span>
          </div>
          <AnimatedCounter
            value={isFirebaseConfigured ? scopedAuditLogs.length : wsStats.threatsBlocked}
            className="text-lg font-bold font-mono text-destructive"
          />
        </div>

        <div className="glass-card rounded-lg p-3 border border-warning/20">
          <div className="flex items-center gap-2 mb-1">
            <AlertTriangle className="w-3.5 h-3.5 text-warning" />
            <span className="text-[10px] text-muted-foreground font-medium uppercase">Security Alerts</span>
          </div>
          <AnimatedCounter
            value={isFirebaseConfigured ? alerts.length : wsStats.suspicious}
            className="text-lg font-bold font-mono text-warning"
          />
        </div>

        <div className="glass-card rounded-lg p-3 border border-success/20">
          <div className="flex items-center gap-2 mb-1">
            <Activity className="w-3.5 h-3.5 text-success" />
            <span className="text-[10px] text-muted-foreground font-medium uppercase">Observed Sockets</span>
          </div>
          <AnimatedCounter
            value={isFirebaseConfigured ? tcpCount : wsStats.allowed}
            className="text-lg font-bold font-mono text-success"
          />
        </div>
      </motion.div>

      <LiveLogViewer logs={logs} onLogClick={handleLogClick} />
    </div>
  );
};

export default LogsPage;
