import { useEffect, useMemo, useState } from "react";
import { ScrollText, Search, Download, DatabaseZap } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { useWebSocket } from "@/hooks/useWebSocket";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  AuditLogRecord,
  FirewallPolicyAck,
  subscribePolicyAcks,
  subscribeUserAuditLogs,
  subscribeEndpointTelemetry,
  TelemetrySampleRecord,
} from "@/lib/sentinelFirebaseRepo";

const ForensicsPage = () => {
  const { logs: wsLogs } = useWebSocket();
  const { user } = useAuth();
  const { selectedEndpoint } = useSelectedEndpoint();

  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [telemetrySamples, setTelemetrySamples] = useState<TelemetrySampleRecord[]>([]);
  const [policyAcks, setPolicyAcks] = useState<FirewallPolicyAck[]>([]);
  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid) {
      setAuditLogs([]);
      return;
    }
    return subscribeUserAuditLogs(user.uid, setAuditLogs);
  }, [user?.uid]);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid || !selectedEndpoint) {
      setTelemetrySamples([]);
      setPolicyAcks([]);
      return;
    }
    const unsubTel = subscribeEndpointTelemetry(
      user.uid,
      selectedEndpoint.endpointId,
      setTelemetrySamples
    );
    const unsubAck = subscribePolicyAcks(user.uid, selectedEndpoint.endpointId, setPolicyAcks);
    return () => {
      unsubTel();
      unsubAck();
    };
  }, [user?.uid, selectedEndpoint]);

  const combinedRows = useMemo(() => {
    if (isFirebaseConfigured) {
      if (!selectedEndpoint) return [];

      const rows: {
        id: string;
        sortMs: number;
        timestamp: string;
        level: string;
        source: string;
        ip: string;
        message: string;
      }[] = [];

      auditLogs
        .filter((a) => !a.targetEndpointId || a.targetEndpointId === selectedEndpoint.endpointId)
        .forEach((a) => {
          rows.push({
            id: `aud-${a.id}`,
            sortMs: a.createdAt.getTime(),
            timestamp: a.createdAt.toLocaleString(),
            level: a.action.includes("block") || a.action.includes("isolate") ? "WARNING" : "INFO",
            source: a.targetEndpointId ? selectedEndpoint.hostname : "Console",
            ip: a.targetIp || "—",
            message: `${a.action}${a.reason ? ` — ${a.reason}` : ""}`,
          });
        });

      policyAcks.forEach((ack) => {
        rows.push({
          id: `ack-${ack.id}`,
          sortMs: ack.acknowledgedAt.getTime(),
          timestamp: ack.acknowledgedAt.toLocaleString(),
          level: ack.state === "applied" ? "INFO" : ack.state === "failed" ? "ERROR" : "WARNING",
          source: `${selectedEndpoint.hostname} ACK`,
          ip: "—",
          message: `[${ack.state.toUpperCase()}] ${ack.policyId}: ${ack.message}`,
        });
      });

      telemetrySamples.forEach((sample) => {
        rows.push({
          id: `tel-${sample.id}`,
          sortMs: sample.capturedAt.getTime(),
          timestamp: sample.capturedAt.toLocaleString(),
          level: "INFO",
          source: `${selectedEndpoint.hostname} Snapshot`,
          ip: "—",
          message: `Historical sample — CPU ${sample.cpuPercent.toFixed(1)}%, RAM ${sample.memoryPercent.toFixed(1)}%${sample.diskPercent !== undefined ? `, Disk ${sample.diskPercent.toFixed(1)}%` : ""}`,
        });
      });

      return rows.sort((a, b) => b.sortMs - a.sortMs);
    }

    return wsLogs.map((l) => ({
      id: l.id,
      sortMs: 0,
      timestamp: l.timestamp,
      level: l.level.toUpperCase(),
      source: l.source,
      ip: l.ip || "—",
      message: l.message,
    }));
  }, [auditLogs, policyAcks, telemetrySamples, selectedEndpoint, wsLogs]);

  const filteredLogs = useMemo(() => {
    return combinedRows.filter((row) => {
      const matchesSearch =
        row.message.toLowerCase().includes(searchTerm.toLowerCase()) ||
        row.ip.includes(searchTerm) ||
        row.source.toLowerCase().includes(searchTerm.toLowerCase());

      const matchesSeverity =
        severityFilter === "ALL" || row.level === severityFilter;

      return matchesSearch && matchesSeverity;
    });
  }, [combinedRows, searchTerm, severityFilter]);

  const exportCSV = () => {
    if (filteredLogs.length === 0) return;
    const headers = "ID,Timestamp,Level,Source,IP,Message\n";
    const rows = filteredLogs
      .map(
        (l) =>
          `"${l.id}","${l.timestamp}","${l.level}","${l.source}","${l.ip}","${l.message.replace(/"/g, '""')}"`
      )
      .join("\n");
    const blob = new Blob([headers + rows], { type: "text/csv" });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel_forensics_${selectedEndpoint?.hostname || "host"}_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap justify-between items-center gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <ScrollText className="w-6 h-6 text-primary" />
            Forensics &amp; Audit History {selectedEndpoint ? `— ${selectedEndpoint.hostname}` : ""}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {isFirebaseConfigured
              ? `Audit trail, policy execution ACKs, and historical snapshots scoped to ${selectedEndpoint?.hostname || "selected endpoint"}`
              : "Session log search and export"}
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={exportCSV}
          disabled={filteredLogs.length === 0}
          className="gap-2"
        >
          <Download className="w-4 h-4" />
          Export CSV
        </Button>
      </div>

      <EndpointSelectorBar contextLabel="Forensics" />

      <div className="glass-card p-4 rounded-xl flex flex-wrap gap-3 items-center border border-border/60">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <Input
            placeholder="Filter audit, ack, and snapshot records..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="pl-9"
          />
        </div>

        <div className="flex flex-wrap gap-1.5">
          {["ALL", "INFO", "WARNING", "ERROR", "CRITICAL"].map((sev) => (
            <Button
              key={sev}
              size="sm"
              variant={severityFilter === sev ? "default" : "outline"}
              onClick={() => setSeverityFilter(sev)}
              className="text-xs font-mono"
            >
              {sev}
            </Button>
          ))}
        </div>
      </div>

      {filteredLogs.length === 0 ? (
        <div className="glass-card rounded-xl p-10 text-center border border-border/60 space-y-2">
          <DatabaseZap className="w-10 h-10 text-muted-foreground mx-auto opacity-50" />
          <h2 className="text-base font-semibold text-foreground">
            {isFirebaseConfigured ? "No Forensic Records for This Endpoint" : "Historical SIEM Archive Not Connected"}
          </h2>
          <p className="text-sm text-muted-foreground max-w-lg mx-auto">
            {isFirebaseConfigured
              ? `Actions, policy acknowledgements, and historical snapshots for ${selectedEndpoint?.hostname || "this endpoint"} will appear here.`
              : "Legacy local FastAPI archive (/logs) is disabled in hosted builds."}
          </p>
        </div>
      ) : (
        <div className="glass-card rounded-xl overflow-hidden border border-border/60">
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead className="bg-muted/40 text-muted-foreground uppercase border-b border-border/60">
                <tr>
                  <th className="p-3">Time</th>
                  <th className="p-3">Level</th>
                  <th className="p-3">Source</th>
                  <th className="p-3">IP</th>
                  <th className="p-3">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/40">
                {filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-accent/30 transition-colors">
                    <td className="p-3 text-muted-foreground whitespace-nowrap">{log.timestamp}</td>
                    <td className="p-3 font-bold uppercase">{log.level}</td>
                    <td className="p-3 text-primary">{log.source}</td>
                    <td className="p-3 text-muted-foreground">{log.ip}</td>
                    <td className="p-3 text-foreground">{log.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default ForensicsPage;
