import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  GitBranch,
  Cpu,
  UserCheck,
  FileCheck2,
  AlertTriangle,
  Search,
  ChevronRight,
  ChevronDown,
  RefreshCw,
  FolderPlus,
  ShieldAlert,
  Terminal,
  ArrowUpRight,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  AuditLogRecord,
  correlateOpenAlertsToIncident,
  createSafeFirewallPolicy,
  EndpointAlertRecord,
  ProcessNodeRecord,
  promoteAlertToIncident,
  subscribeEndpointAlerts,
  subscribeUserAuditLogs,
} from "@/lib/sentinelFirebaseRepo";
import {
  correlateSoftwareVulnerabilities,
  mapAlertToMitre,
} from "@/lib/enterpriseSecurityEngine";
import { NexInstalledAppRecord, subscribeEndpointInventory } from "@/lib/sentinelNexRepo";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";

type IntelligenceTab = "processes" | "logins" | "fim" | "vulnerabilities" | "hunting" | "mitre" | "audit";

interface TreeNode {
  proc: ProcessNodeRecord;
  children: TreeNode[];
}

const buildProcessHierarchy = (processes: ProcessNodeRecord[]): TreeNode[] => {
  const byPid = new Map<number, ProcessNodeRecord>();
  const childrenMap = new Map<number, ProcessNodeRecord[]>();

  processes.forEach((p) => {
    byPid.set(p.pid, p);
  });

  processes.forEach((p) => {
    const parentExists = p.parentPid > 0 && p.parentPid !== p.pid && byPid.has(p.parentPid);
    const parentKey = parentExists ? p.parentPid : 0;
    const arr = childrenMap.get(parentKey) || [];
    arr.push(p);
    childrenMap.set(parentKey, arr);
  });

  const buildBranch = (proc: ProcessNodeRecord, visited: Set<number>): TreeNode => {
    const nextVisited = new Set(visited);
    nextVisited.add(proc.pid);
    const kids = (childrenMap.get(proc.pid) || [])
      .filter((k) => !nextVisited.has(k.pid))
      .sort((a, b) => {
        const ra = a.riskLevel === "clean" ? 0 : 1;
        const rb = b.riskLevel === "clean" ? 0 : 1;
        if (ra !== rb) return rb - ra;
        return (b.memoryMb || 0) - (a.memoryMb || 0);
      });
    return {
      proc,
      children: kids.map((k) => buildBranch(k, nextVisited)),
    };
  };

  const roots = (childrenMap.get(0) || []).sort((a, b) => {
    const ra = a.riskLevel === "clean" ? 0 : 1;
    const rb = b.riskLevel === "clean" ? 0 : 1;
    if (ra !== rb) return rb - ra;
    return a.pid - b.pid;
  });

  return roots.map((r) => buildBranch(r, new Set()));
};

const ProcessBranchRow = ({
  node,
  depth,
  expanded,
  onToggle,
}: {
  node: TreeNode;
  depth: number;
  expanded: Set<number>;
  onToggle: (pid: number) => void;
}) => {
  const hasKids = node.children.length > 0;
  const isOpen = expanded.has(node.proc.pid) || depth < 2;
  const risk = node.proc.riskLevel || "clean";

  return (
    <div>
      <div
        className={cn(
          "flex flex-wrap items-start justify-between gap-2 py-2 px-3 rounded-lg border text-xs transition-colors",
          risk === "high"
            ? "bg-destructive/10 border-destructive/40"
            : risk === "suspicious"
              ? "bg-warning/10 border-warning/40"
              : "bg-card/60 border-border/50 hover:bg-muted/40"
        )}
        style={{ marginLeft: `${Math.min(depth, 6) * 18}px` }}
      >
        <div className="flex items-start gap-2 min-w-0 flex-1">
          {hasKids ? (
            <button
              type="button"
              onClick={() => onToggle(node.proc.pid)}
              className="mt-0.5 p-0.5 rounded hover:bg-muted text-muted-foreground shrink-0"
              aria-label={`Toggle children of ${node.proc.name}`}
            >
              {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            </button>
          ) : (
            <span className="w-4 shrink-0 text-center text-muted-foreground">•</span>
          )}

          <div className="min-w-0 space-y-0.5 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-foreground">{node.proc.name}</span>
              <span className="font-mono text-[11px] text-muted-foreground">
                PID {node.proc.pid} · PPID {node.proc.parentPid}
                {node.proc.parentName ? ` (${node.proc.parentName})` : ""}
              </span>
              {node.proc.memoryMb !== undefined && node.proc.memoryMb > 0 && (
                <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                  {node.proc.memoryMb} MB
                </span>
              )}
              {risk !== "clean" && (
                <span
                  className={cn(
                    "px-1.5 py-0.5 rounded text-[10px] font-bold uppercase",
                    risk === "high"
                      ? "bg-destructive text-destructive-foreground"
                      : "bg-warning/20 text-warning border border-warning/40"
                  )}
                >
                  {risk === "high" ? "HIGH RISK" : "SUSPICIOUS"}
                </span>
              )}
            </div>

            {node.proc.executablePath && (
              <p className="font-mono text-[11px] text-muted-foreground truncate" title={node.proc.executablePath}>
                {node.proc.executablePath}
              </p>
            )}
            {node.proc.commandLine && (
              <p
                className="font-mono text-[11px] text-foreground/80 bg-muted/40 px-2 py-0.5 rounded break-all"
                title={node.proc.commandLine}
              >
                {node.proc.commandLine}
              </p>
            )}
            {node.proc.riskReason && (
              <p className="text-[11px] font-medium text-destructive">{node.proc.riskReason}</p>
            )}
          </div>
        </div>
      </div>

      {hasKids && isOpen && (
        <div className="mt-1 space-y-1">
          {node.children.map((child) => (
            <ProcessBranchRow
              key={`${node.proc.pid}-${child.proc.pid}`}
              node={child}
              depth={depth + 1}
              expanded={expanded}
              onToggle={onToggle}
            />
          ))}
        </div>
      )}
    </div>
  );
};

const DetectionIntelligencePage = () => {
  const { user } = useAuth();
  const { toast } = useToast();
  const { selectedEndpoint } = useSelectedEndpoint();

  const [tab, setTab] = useState<IntelligenceTab>("processes");
  const [alerts, setAlerts] = useState<EndpointAlertRecord[]>([]);
  const [installedApps, setInstalledApps] = useState<NexInstalledAppRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [huntQuery, setHuntQuery] = useState("");
  const [searchTerm, setSearchTerm] = useState("");
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [expandedPids, setExpandedPids] = useState<Set<number>>(new Set());
  const [newFimPath, setNewFimPath] = useState("");
  const [busyAction, setBusyAction] = useState<string | null>(null);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid || !selectedEndpoint) {
      setAlerts([]);
      setInstalledApps([]);
      return;
    }
    const u1 = subscribeEndpointAlerts(user.uid, selectedEndpoint.endpointId, setAlerts);
    const u2 = subscribeEndpointInventory(user.uid, selectedEndpoint.endpointId, (inv) => setInstalledApps(inv?.apps || []));
    return () => {
      u1();
      u2();
    };
  }, [user?.uid, selectedEndpoint]);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid) {
      setAuditLogs([]);
      return;
    }
    return subscribeUserAuditLogs(user.uid, setAuditLogs, 80);
  }, [user?.uid]);

  const vulns = useMemo(() => correlateSoftwareVulnerabilities(installedApps), [installedApps]);

  const processes = useMemo(() => selectedEndpoint?.processTree || [], [selectedEndpoint]);
  const loginEvents = useMemo(() => selectedEndpoint?.loginEvents || [], [selectedEndpoint]);
  const fimSummary = selectedEndpoint?.fimSummary;

  const flaggedProcessCount = useMemo(
    () => processes.filter((p) => p.riskLevel && p.riskLevel !== "clean").length,
    [processes]
  );

  const loginAnomaliesCount = useMemo(
    () =>
      loginEvents.filter((l) => Boolean(l.anomalyRule) || l.status === "Failed").length +
      alerts.filter((a) => a.ruleId.startsWith("AUTH") || a.ruleId.includes("4625")).length,
    [loginEvents, alerts]
  );

  const filteredProcesses = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return processes.filter((p) => {
      if (flaggedOnly && p.riskLevel === "clean") return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        String(p.pid).includes(q) ||
        (p.parentName || "").toLowerCase().includes(q) ||
        (p.executablePath || "").toLowerCase().includes(q) ||
        (p.commandLine || "").toLowerCase().includes(q)
      );
    });
  }, [processes, searchTerm, flaggedOnly]);

  const treeRoots = useMemo(() => buildProcessHierarchy(filteredProcesses), [filteredProcesses]);

  const fimAlerts = useMemo(
    () => alerts.filter((a) => a.ruleId.startsWith("FIM")),
    [alerts]
  );

  const loginAlerts = useMemo(
    () => alerts.filter((a) => a.ruleId.startsWith("AUTH") || a.ruleId.includes("4625") || a.ruleId.includes("1102")),
    [alerts]
  );

  const togglePid = (pid: number) => {
    setExpandedPids((prev) => {
      const next = new Set(prev);
      if (next.has(pid)) next.delete(pid);
      else next.add(pid);
      return next;
    });
  };

  const handleRunFimScan = async () => {
    if (!user?.uid || !selectedEndpoint) return;
    setBusyAction("run_fim_scan");
    try {
      const pol = await createSafeFirewallPolicy({
        ownerUid: user.uid,
        endpointId: selectedEndpoint.endpointId,
        action: "run_fim_scan",
        reason: "Manual File Integrity scan triggered from Detection & FIM console",
        ttlMinutes: 15,
      });
      toast({
        title: "FIM Scan Queued",
        description: `Command ${pol.slice(0, 12)} queued for ${selectedEndpoint.hostname}.`,
      });
    } catch (err: unknown) {
      toast({
        title: "Scan failed",
        description: err instanceof Error ? err.message : "Error queueing FIM scan",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddFimPath = async () => {
    if (!user?.uid || !selectedEndpoint) return;
    const clean = newFimPath.trim();
    if (!clean) return;
    const existing = fimSummary?.monitoredDirectories || [];
    const updatedPaths = Array.from(new Set([...existing, clean])).slice(0, 20);
    setBusyAction("update_fim_paths");
    try {
      await createSafeFirewallPolicy({
        ownerUid: user.uid,
        endpointId: selectedEndpoint.endpointId,
        action: "update_fim_paths",
        targetPaths: updatedPaths,
        reason: `Added monitored FIM directory: ${clean}`,
        ttlMinutes: 30,
      });
      setNewFimPath("");
      toast({
        title: "FIM Path Policy Queued",
        description: `Queued ${updatedPaths.length} monitored directory(ies) for ${selectedEndpoint.hostname}.`,
      });
    } catch (err: unknown) {
      toast({
        title: "Failed to update paths",
        description: err instanceof Error ? err.message : "Error updating FIM directories",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePromote = async (al: EndpointAlertRecord) => {
    if (!user?.uid) return;
    try {
      const incId = await promoteAlertToIncident(user.uid, selectedEndpoint, al, user.email || undefined);
      toast({
        title: "Promoted to Security Incident",
        description: `Incident ${incId.slice(0, 14)} opened in Incidents workspace.`,
      });
    } catch (err: unknown) {
      toast({
        title: "Promotion failed",
        description: err instanceof Error ? err.message : "Error promoting alert",
        variant: "destructive",
      });
    }
  };

  return (
    <div className="space-y-6 pb-10">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <GitBranch className="w-6 h-6 text-primary" />
            Detection Intelligence (v1.3)
          </h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            Real process trees, command-line detection rules, Windows logon anomaly correlation, and SHA-256 File Integrity Monitoring.
          </p>
        </div>
        <Button size="sm" variant="outline" asChild className="gap-1.5">
          <Link to="/dashboard/incidents">
            <ShieldAlert className="w-4 h-4 text-primary" />
            Open Security Incidents
            <ArrowUpRight className="w-3.5 h-3.5" />
          </Link>
        </Button>
      </div>

      <EndpointSelectorBar contextLabel="Detection Intelligence" />

      {/* Summary KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card rounded-xl border p-4 space-y-1">
          <p className="text-xs text-muted-foreground flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-primary" /> Visible Process Tree
          </p>
          <p className="text-2xl font-bold">{processes.length}</p>
          <p className="text-[11px] text-muted-foreground">
            {flaggedProcessCount} flagged by LOTL / obfuscation rules
          </p>
        </div>
        <div className="glass-card rounded-xl border p-4 space-y-1">
          <p className="text-xs text-muted-foreground flex items-center gap-1.5">
            <UserCheck className="w-3.5 h-3.5 text-warning" /> Login Activity &amp; Anomalies
          </p>
          <p className="text-2xl font-bold">{loginEvents.length}</p>
          <p className="text-[11px] text-muted-foreground">
            {loginAnomaliesCount} anomaly / failed signals
          </p>
        </div>
        <div className="glass-card rounded-xl border p-4 space-y-1">
          <p className="text-xs text-muted-foreground flex items-center gap-1.5">
            <FileCheck2 className="w-3.5 h-3.5 text-success" /> FIM Baseline Files
          </p>
          <p className="text-2xl font-bold">{fimSummary?.trackedFileCount ?? 0}</p>
          <p className="text-[11px] text-muted-foreground">
            {fimSummary?.monitoredDirectories?.length ?? 0} watched path(s) · {fimSummary?.driftCount ?? 0} drift
          </p>
        </div>
        <div className="glass-card rounded-xl border p-4 space-y-1">
          <p className="text-xs text-muted-foreground flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5 text-destructive" /> Active Alerts (Endpoint)
          </p>
          <p className="text-2xl font-bold">{alerts.filter((a) => a.status === "open").length}</p>
          <p className="text-[11px] text-muted-foreground">{alerts.length} total recorded</p>
        </div>
      </div>

      {/* Mode Switcher */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-3">
        <Button
          size="sm"
          variant={tab === "processes" ? "default" : "outline"}
          onClick={() => setTab("processes")}
          className="gap-1.5"
        >
          <GitBranch className="w-4 h-4" />
          Process Monitor &amp; Tree ({processes.length})
        </Button>
        <Button
          size="sm"
          variant={tab === "logins" ? "default" : "outline"}
          onClick={() => setTab("logins")}
          className="gap-1.5"
        >
          <UserCheck className="w-4 h-4" />
          Login Anomaly Detection ({loginEvents.length + loginAlerts.length})
        </Button>
        <Button
          size="sm"
          variant={tab === "fim" ? "default" : "outline"}
          onClick={() => setTab("fim")}
          className="gap-1.5"
        >
          <FileCheck2 className="w-4 h-4" />
          File Integrity Monitoring ({fimSummary?.trackedFileCount ?? 0})
        </Button>
        <Button
          size="sm"
          variant={tab === "vulnerabilities" ? "default" : "outline"}
          onClick={() => setTab("vulnerabilities")}
          className="gap-1.5"
        >
          <ShieldAlert className="w-4 h-4" />
          CVE Vulnerabilities ({vulns.length})
        </Button>
        <Button
          size="sm"
          variant={tab === "hunting" ? "default" : "outline"}
          onClick={() => setTab("hunting")}
          className="gap-1.5"
        >
          <Search className="w-4 h-4" />
          Threat Hunting
        </Button>
        <Button
          size="sm"
          variant={tab === "mitre" ? "default" : "outline"}
          onClick={() => setTab("mitre")}
          className="gap-1.5"
        >
          <AlertTriangle className="w-4 h-4" />
          MITRE / XDR / SOAR
        </Button>
        <Button
          size="sm"
          variant={tab === "audit" ? "default" : "outline"}
          onClick={() => setTab("audit")}
          className="gap-1.5"
        >
          <Terminal className="w-4 h-4" />
          Audit &amp; Compliance ({auditLogs.length})
        </Button>
      </div>

      {/* TAB 1: PROCESS TREE & DETECTIONS */}
      {tab === "processes" && (
        <div className="glass-card rounded-xl border p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[220px] max-w-md">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Filter by process name, PID, parent, path, or command line..."
                className="pl-9 h-9 text-xs"
              />
            </div>
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer select-none">
              <input
                type="checkbox"
                checked={flaggedOnly}
                onChange={(e) => setFlaggedOnly(e.target.checked)}
                className="rounded border-border"
              />
              Flagged / Suspicious Only ({flaggedProcessCount})
            </label>
          </div>

          {!selectedEndpoint ? (
            <p className="text-sm text-muted-foreground py-8 text-center">
              Select an enrolled endpoint above to inspect its live Process Tree.
            </p>
          ) : treeRoots.length === 0 ? (
            <div className="py-10 text-center space-y-2 border border-dashed rounded-xl">
              <Terminal className="w-8 h-8 text-muted-foreground mx-auto opacity-40" />
              <p className="text-sm font-medium text-foreground">
                {processes.length === 0
                  ? `Awaiting process tree telemetry from ${selectedEndpoint.hostname} (requires agent v1.3.0+)`
                  : "No processes match the current search/filter."}
              </p>
            </div>
          ) : (
            <div className="space-y-1.5 max-h-[580px] overflow-y-auto pr-1">
              {treeRoots.map((root) => (
                <ProcessBranchRow
                  key={root.proc.pid}
                  node={root}
                  depth={0}
                  expanded={expandedPids}
                  onToggle={togglePid}
                />
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: LOGIN ANOMALY DETECTION */}
      {tab === "logins" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="glass-card rounded-xl border p-5 space-y-3">
            <h2 className="text-sm font-bold uppercase tracking-wider">
              Correlated Login Anomaly Alerts ({loginAlerts.length})
            </h2>
            {loginAlerts.length === 0 ? (
              <p className="text-xs text-muted-foreground py-6 text-center italic">
                No brute-force, external RDP, off-hours, or audit-clear anomalies reported on {selectedEndpoint?.hostname || "this host"}.
              </p>
            ) : (
              <div className="space-y-2 max-h-96 overflow-y-auto">
                {loginAlerts.map((al) => (
                  <div key={al.id} className="p-3 rounded-lg bg-muted/40 border border-border/60 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2 font-semibold">
                      <span className="text-destructive">[{al.severity.toUpperCase()}] {al.ruleId}</span>
                      <span className="text-muted-foreground">{al.eventTime.toLocaleString()}</span>
                    </div>
                    <p>{al.reason}</p>
                    <div className="flex justify-end">
                      <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => handlePromote(al)}>
                        Promote to Incident
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="glass-card rounded-xl border p-5 space-y-3">
            <h2 className="text-sm font-bold uppercase tracking-wider">
              Observed Security Logon Feed ({loginEvents.length})
            </h2>
            {loginEvents.length === 0 ? (
              <p className="text-xs text-muted-foreground py-6 text-center italic">
                Awaiting real Windows Security 4624/4625/4648 events (reported by agent v1.3.0+).
              </p>
            ) : (
              <div className="overflow-x-auto max-h-96 overflow-y-auto border border-border/50 rounded-lg">
                <table className="w-full text-xs">
                  <thead className="bg-muted/50 text-muted-foreground sticky top-0">
                    <tr>
                      <th className="text-left p-2 font-semibold">Account</th>
                      <th className="text-left p-2 font-semibold">Type / IP</th>
                      <th className="text-left p-2 font-semibold">Outcome</th>
                      <th className="text-left p-2 font-semibold">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/40 font-mono">
                    {loginEvents.map((le, i) => (
                      <tr key={`${le.eventId}-${i}`} className="hover:bg-muted/30">
                        <td className="p-2 font-sans font-medium">{le.username}</td>
                        <td className="p-2 text-[11px]">
                          {le.logonTypeLabel} · {le.sourceIp}
                        </td>
                        <td className="p-2">
                          <span
                            className={cn(
                              "px-1.5 py-0.5 rounded text-[10px] font-bold uppercase",
                              le.anomalyRule
                                ? "bg-destructive/15 text-destructive"
                                : le.status === "Failed"
                                  ? "bg-warning/15 text-warning"
                                  : "bg-success/15 text-success"
                            )}
                          >
                            {le.anomalyRule || le.status}
                          </span>
                        </td>
                        <td className="p-2 text-muted-foreground text-[11px]">
                          {le.eventTime.toLocaleTimeString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: FILE INTEGRITY MONITORING */}
      {tab === "fim" && (
        <div className="space-y-6">
          <div className="glass-card rounded-xl border p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold uppercase tracking-wider">
                  FIM Configuration &amp; Baseline ({selectedEndpoint?.hostname || "No Endpoint"})
                </h2>
                <p className="text-xs text-muted-foreground mt-0.5">
                  Tracked Files: <strong>{fimSummary?.trackedFileCount ?? 0}</strong> · Last Scan:{" "}
                  {fimSummary?.lastScanAt ? fimSummary.lastScanAt.toLocaleString() : "Awaiting agent v1.3.0+"}
                </p>
              </div>
              <Button
                size="sm"
                variant="outline"
                onClick={handleRunFimScan}
                disabled={!selectedEndpoint || Boolean(selectedEndpoint.revoked) || Boolean(busyAction)}
                className="gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Run FIM Scan Now
              </Button>
            </div>

            <div className="flex flex-wrap gap-2">
              {(fimSummary?.monitoredDirectories || []).length === 0 ? (
                <span className="text-xs text-muted-foreground italic">
                  No FIM baseline reported yet from {selectedEndpoint?.hostname || "endpoint"}.
                </span>
              ) : (
                fimSummary!.monitoredDirectories.map((dir) => (
                  <span key={dir} className="px-2.5 py-1 rounded-md bg-muted font-mono text-xs border border-border/60">
                    {dir}
                  </span>
                ))
              )}
            </div>

            {selectedEndpoint && (
              <div className="flex flex-wrap gap-2 pt-2 border-t border-border/50">
                <Input
                  value={newFimPath}
                  onChange={(e) => setNewFimPath(e.target.value)}
                  placeholder="Add monitored Windows directory (e.g. C:\inetpub\wwwroot)"
                  className="max-w-md h-9 text-xs font-mono"
                />
                <Button
                  size="sm"
                  onClick={handleAddFimPath}
                  disabled={!newFimPath.trim() || Boolean(selectedEndpoint.revoked) || Boolean(busyAction)}
                  className="gap-1.5"
                >
                  <FolderPlus className="w-3.5 h-3.5" />
                  Add Directory
                </Button>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="glass-card rounded-xl border p-5 space-y-3">
              <h2 className="text-sm font-bold uppercase tracking-wider">
                Recent Cryptographic File Changes ({fimSummary?.recentChanges?.length ?? 0})
              </h2>
              {!fimSummary?.recentChanges?.length ? (
                <p className="text-xs text-muted-foreground italic py-6 text-center">
                  No file modifications, unexpected creations, or deletions recorded.
                </p>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {fimSummary.recentChanges.map((fc, idx) => (
                    <div key={`${fc.filePath}-${idx}`} className="p-3 rounded-lg bg-muted/40 border border-border/60 text-xs space-y-1 font-mono">
                      <div className="flex justify-between font-sans font-semibold">
                        <span className="uppercase text-warning">{fc.changeType}</span>
                        <span className="text-muted-foreground">{fc.detectedAt.toLocaleString()}</span>
                      </div>
                      <p className="break-all text-foreground">{fc.filePath}</p>
                      {fc.previousSha256 && <p className="text-[10px] text-muted-foreground truncate">Prev: {fc.previousSha256}</p>}
                      {fc.currentSha256 && <p className="text-[10px] text-muted-foreground truncate">Curr: {fc.currentSha256}</p>}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="glass-card rounded-xl border p-5 space-y-3">
              <h2 className="text-sm font-bold uppercase tracking-wider">
                FIM Security Alerts ({fimAlerts.length})
              </h2>
              {fimAlerts.length === 0 ? (
                <p className="text-xs text-muted-foreground italic py-6 text-center">
                  No FIM alerts reported for {selectedEndpoint?.hostname || "endpoint"}.
                </p>
              ) : (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {fimAlerts.map((al) => (
                    <div key={al.id} className="p-3 rounded-lg bg-muted/40 border border-border/60 text-xs space-y-1.5">
                      <div className="flex justify-between font-semibold">
                        <span>[{al.severity.toUpperCase()}] {al.ruleId}</span>
                        <span className="text-muted-foreground">{al.eventTime.toLocaleString()}</span>
                      </div>
                      <p>{al.reason}</p>
                      <div className="flex justify-end">
                        <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => handlePromote(al)}>
                          Promote to Incident
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: VULNERABILITY MANAGEMENT (CVE / CVSS / KEV) */}
      {tab === "vulnerabilities" && (
        <div className="glass-card rounded-xl border p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold">Software Inventory CVE Correlation ({installedApps.length} apps scanned)</h2>
              <p className="text-xs text-muted-foreground">
                Matches actual installed application versions against known CVEs &amp; CISA KEV advisories.
              </p>
            </div>
          </div>
          {vulns.length === 0 ? (
            <p className="text-xs text-muted-foreground py-8 text-center">
              No matched CVEs found in the current software inventory ({installedApps.length} applications inspected).
            </p>
          ) : (
            <div className="space-y-2.5">
              {vulns.map((v) => (
                <div key={`${v.cveId}-${v.packageName}`} className="p-3.5 rounded-lg border border-border/60 bg-background/40 text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold font-mono text-destructive">
                      {v.cveId} · CVSS {v.cvssScore} ({v.severity.toUpperCase()})
                      {v.knownExploited ? " · CISA KEV" : ""}
                    </span>
                    <span className="font-mono text-muted-foreground">
                      {v.packageName} ({v.installedVersion} → fix ≥ {v.fixedVersion})
                    </span>
                  </div>
                  <p>{v.summary}</p>
                  <p className="text-emerald-400 font-medium">Remediation: {v.remediation}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 5: THREAT HUNTING */}
      {tab === "hunting" && (
        <div className="glass-card rounded-xl border p-5 space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative flex-1 min-w-[240px]">
              <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={huntQuery}
                onChange={(e) => setHuntQuery(e.target.value)}
                placeholder="Hunt processes, command lines, remote IPs, domains, file paths, or alerts..."
                className="pl-9 text-xs font-mono"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
            <div className="space-y-2">
              <h3 className="font-bold uppercase text-muted-foreground">Matching Processes &amp; Connections</h3>
              <div className="max-h-72 overflow-y-auto space-y-1.5 font-mono">
                {processes
                  .filter((p) => {
                    const q = huntQuery.trim().toLowerCase();
                    if (!q) return p.riskLevel !== "clean";
                    return `${p.name} ${p.executablePath} ${p.commandLine}`.toLowerCase().includes(q);
                  })
                  .slice(0, 25)
                  .map((p) => (
                    <div key={p.pid} className="p-2 rounded border border-border/50 bg-background/40">
                      <div className="font-semibold">{p.name} (PID {p.pid}) [{p.riskLevel}]</div>
                      <div className="text-[10px] text-muted-foreground truncate">{p.commandLine || p.executablePath}</div>
                    </div>
                  ))}
                {(selectedEndpoint?.activeConnections || [])
                  .filter((c) => {
                    const q = huntQuery.trim().toLowerCase();
                    if (!q) return false;
                    return `${c.remoteAddress} ${c.remoteHost || ""} ${c.processName || ""} ${c.browserUrl || ""}`.toLowerCase().includes(q);
                  })
                  .slice(0, 20)
                  .map((c, idx) => (
                    <div key={idx} className="p-2 rounded border border-border/50 bg-background/40">
                      <div className="font-semibold">{c.processName || "socket"} → {c.remoteAddress}:{c.remotePort}</div>
                      <div className="text-[10px] text-muted-foreground">{c.browserUrl || c.remoteHost || c.state}</div>
                    </div>
                  ))}
              </div>
            </div>
            <div className="space-y-2">
              <h3 className="font-bold uppercase text-muted-foreground">Matching FIM Changes &amp; Alerts</h3>
              <div className="max-h-72 overflow-y-auto space-y-1.5 font-mono">
                {(fimSummary?.recentChanges || [])
                  .filter((f) => !huntQuery.trim() || f.filePath.toLowerCase().includes(huntQuery.trim().toLowerCase()))
                  .slice(0, 20)
                  .map((f, idx) => (
                    <div key={idx} className="p-2 rounded border border-border/50 bg-background/40">
                      <div className="font-semibold">[{f.changeType.toUpperCase()}] {f.filePath}</div>
                      <div className="text-[10px] text-muted-foreground">SHA256: {f.currentSha256 || f.previousSha256 || "-"}</div>
                    </div>
                  ))}
                {alerts
                  .filter((a) => !huntQuery.trim() || `${a.ruleId} ${a.reason}`.toLowerCase().includes(huntQuery.trim().toLowerCase()))
                  .slice(0, 15)
                  .map((a) => (
                    <div key={a.id} className="p-2 rounded border border-border/50 bg-background/40">
                      <div className="font-semibold">[{a.severity.toUpperCase()}] {a.ruleId}</div>
                      <div className="text-[10px] text-muted-foreground">{a.reason}</div>
                    </div>
                  ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 6: MITRE ATT&CK + XDR CORRELATION + SOAR */}
      {tab === "mitre" && (
        <div className="glass-card rounded-xl border p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold">XDR Multi-Signal Correlation &amp; MITRE ATT&amp;CK Mapping</h2>
              <p className="text-xs text-muted-foreground">
                Maps real detections to MITRE ATT&amp;CK tactics/techniques and provides controlled SOAR response actions.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={Boolean(busyAction) || !selectedEndpoint || alerts.filter((a) => a.status === "open").length === 0}
                onClick={async () => {
                  if (!user?.uid || !selectedEndpoint) return;
                  setBusyAction("xdr_correlate");
                  try {
                    const open = alerts.filter((a) => a.status === "open");
                    const id = await correlateOpenAlertsToIncident(user.uid, selectedEndpoint, open, user.email || undefined);
                    toast({ title: "XDR Incident Correlated", description: `Created incident ${id} from ${open.length} alert(s).` });
                  } finally {
                    setBusyAction(null);
                  }
                }}
              >
                Correlate Open Alerts ({alerts.filter((a) => a.status === "open").length})
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={Boolean(busyAction) || !selectedEndpoint}
                onClick={async () => {
                  if (!user?.uid || !selectedEndpoint) return;
                  if (!window.confirm(`Authorize SOAR Host Isolation on '${selectedEndpoint.hostname}'? Ordinary internet and LAN access will be blocked while preserving Sentinel SOC control.`)) {
                    return;
                  }
                  setBusyAction("soar_isolate");
                  try {
                    await createSafeFirewallPolicy({
                      ownerUid: user.uid,
                      endpointId: selectedEndpoint.endpointId,
                      action: "isolate_host",
                      reason: "SOAR automated containment from XDR Intelligence",
                    });
                    toast({ title: "SOAR Isolation Queued", description: `Host isolation queued for ${selectedEndpoint.hostname}.` });
                  } finally {
                    setBusyAction(null);
                  }
                }}
              >
                SOAR: Isolate Host
              </Button>
            </div>
          </div>

          <div className="space-y-2 max-h-96 overflow-y-auto text-xs">
            {alerts.length === 0 ? (
              <p className="text-muted-foreground text-center py-8">No alerts to map for this endpoint.</p>
            ) : (
              alerts.map((al) => {
                const m = mapAlertToMitre(al.ruleId, al.reason);
                return (
                  <div key={al.id} className="p-3 rounded-lg border border-border/60 bg-background/40 flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="font-bold font-mono">
                        {m.techniqueId} · {m.tactic} — {m.techniqueName}
                      </div>
                      <div className="text-muted-foreground">[{al.severity.toUpperCase()}] {al.ruleId}: {al.reason}</div>
                    </div>
                    <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => handlePromote(al)}>
                      Promote Case
                    </Button>
                  </div>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* TAB 7: IMMUTABLE AUDIT & COMPLIANCE LOG */}
      {tab === "audit" && (
        <div className="glass-card rounded-xl border p-5 space-y-3">
          <div>
            <h2 className="text-sm font-bold">Immutable Audit &amp; Compliance Trail</h2>
            <p className="text-xs text-muted-foreground">
              Protected by Firestore rules (`allow update, delete: if false`) — records all administrative commands, isolation events, NEX mode transitions, and incidents.
            </p>
          </div>
          <div className="space-y-1.5 max-h-96 overflow-y-auto font-mono text-xs">
            {auditLogs.length === 0 ? (
              <p className="text-muted-foreground text-center py-8 font-sans">No audit records yet.</p>
            ) : (
              auditLogs.map((log) => (
                <div key={log.id} className="p-2.5 rounded-lg border border-border/50 bg-background/40 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="font-bold text-primary">{log.action}</span>
                    {log.targetEndpointId ? <span className="text-muted-foreground"> · {log.targetEndpointId}</span> : null}
                    <div className="text-[11px] text-muted-foreground font-sans">{log.detail}</div>
                  </div>
                  <div className="text-[10px] text-muted-foreground text-right">
                    <div>{log.actorEmail || log.actorUid}</div>
                    <div>{log.createdAt.toLocaleString()}</div>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default DetectionIntelligencePage;
