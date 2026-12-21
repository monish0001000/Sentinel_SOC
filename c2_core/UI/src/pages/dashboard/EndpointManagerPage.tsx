import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Laptop,
  Smartphone,
  ShieldCheck,
  ShieldAlert,
  RefreshCw,
  Lock,
  PauseCircle,
  PlayCircle,
  Trash2,
  Unplug,
  Send,
  ExternalLink,
  Camera,
  Mic,
  Battery,
  MapPin,
  Cpu,
  Activity,
  HardDrive,
  Network,
  Terminal,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Server,
  KeyRound,
  SlidersHorizontal,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { isFirebaseConfigured } from "@/lib/firebase";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { AdminBroadcastCard } from "@/components/dashboard/AdminBroadcastCard";
import {
  acknowledgeEndpointAlert,
  createSafeFirewallPolicy,
  dispatchRemoteScreenLock,
  EndpointAlertRecord,
  EndpointComputedStatus,
  FirewallPolicyAck,
  OwnerTelegramSettingsRecord,
  promoteAlertToIncident,
  removeEndpointCompletely,
  SENTINEL_TELEGRAM_CHAT_URL,
  setEndpointRevoked,
  subscribeEndpointAlerts,
  subscribeEndpointTelemetry,
  subscribeOwnerTelegramSettings,
  subscribePolicyAcks,
  TelemetrySampleRecord,
} from "@/lib/sentinelFirebaseRepo";
import {
  computeEndpointRiskScore,
  correlateSoftwareVulnerabilities,
} from "@/lib/enterpriseSecurityEngine";
import { NexInstalledAppRecord, subscribeEndpointInventory } from "@/lib/sentinelNexRepo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";

const STATUS_BADGE: Record<EndpointComputedStatus, { label: string; cls: string }> = {
  enrolled: { label: "ENROLLED", cls: "bg-primary/15 text-primary border-primary/30" },
  online: { label: "ONLINE", cls: "bg-success/15 text-success border-success/30" },
  stale: { label: "STALE", cls: "bg-warning/15 text-warning border-warning/30" },
  offline: { label: "OFFLINE", cls: "bg-muted text-muted-foreground border-border" },
  revoked: { label: "PAUSED / REVOKED", cls: "bg-warning/15 text-warning border-warning/40" },
  error: { label: "ERROR", cls: "bg-destructive/15 text-destructive border-destructive/30" },
};

const formatUptime = (seconds?: number) => {
  if (!seconds || seconds <= 0) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
};

const EndpointManagerPage = () => {
  const { endpointId } = useParams<{ endpointId: string }>();
  const navigate = useNavigate();
  const { user } = useAuth();
  const { toast } = useToast();
  const { endpoints, selectEndpoint } = useSelectedEndpoint();

  const endpoint = useMemo(
    () => endpoints.find((e) => e.endpointId === endpointId) || null,
    [endpoints, endpointId]
  );

  const [alerts, setAlerts] = useState<EndpointAlertRecord[]>([]);
  const [acks, setAcks] = useState<FirewallPolicyAck[]>([]);
  const [samples, setSamples] = useState<TelemetrySampleRecord[]>([]);
  const [installedApps, setInstalledApps] = useState<NexInstalledAppRecord[]>([]);

  // Centralized Telegram integration (configured once in Settings -> Integrations -> Telegram)
  const [savedTg, setSavedTg] = useState<OwnerTelegramSettingsRecord | null>(null);

  // Quick firewall control form
  const [blockIp, setBlockIp] = useState("");
  const [blockPort, setBlockPort] = useState("");
  const [blockReason, setBlockReason] = useState("");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState(false);

  const ownerUid = user?.uid;

  const detectedVulns = useMemo(
    () => correlateSoftwareVulnerabilities(installedApps),
    [installedApps]
  );

  const riskAssessment = useMemo(
    () => (endpoint ? computeEndpointRiskScore(endpoint, alerts, detectedVulns) : null),
    [endpoint, alerts, detectedVulns]
  );

  useEffect(() => {
    if (endpointId) {
      selectEndpoint(endpointId);
    }
  }, [endpointId, selectEndpoint]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid) return;
    return subscribeOwnerTelegramSettings(ownerUid, setSavedTg);
  }, [ownerUid]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid || !endpointId) {
      setAlerts([]);
      setAcks([]);
      setSamples([]);
      return;
    }
    const unsubAlerts = subscribeEndpointAlerts(ownerUid, endpointId, setAlerts);
    const unsubAcks = subscribePolicyAcks(ownerUid, endpointId, setAcks);
    const unsubSamples = subscribeEndpointTelemetry(ownerUid, endpointId, setSamples);
    const unsubInv = subscribeEndpointInventory(ownerUid, endpointId, (inv) => setInstalledApps(inv?.apps || []));
    return () => {
      unsubAlerts();
      unsubAcks();
      unsubSamples();
      unsubInv();
    };
  }, [ownerUid, endpointId]);

  const handleLockWithCapture = async () => {
    if (!ownerUid || !endpoint) return;
    setBusyAction("lock_screen");
    try {
      const { policyId, unlockCaptureArmed } = await dispatchRemoteScreenLock({
        ownerUid,
        endpointId: endpoint.endpointId,
        reason: "Remote screen lock with post-unlock 3-photo Telegram capture",
        telegramOverride: savedTg,
      });

      toast({
        title: "Remote Screen Lock Queued",
        description: unlockCaptureArmed
          ? `Command ${policyId.slice(0, 12)} queued. Upon unlock, 3 camera photos will be sent to Telegram.`
          : `Command ${policyId.slice(0, 12)} queued. Save your Telegram Bot Token & Chat ID below to arm 3-photo unlock capture.`,
      });
    } catch (err: unknown) {
      toast({
        title: "Lock command failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const queueSimpleAction = async (
    action: "sync_now" | "query_status" | "isolate_host" | "unisolate_host" | "unenroll_agent",
    reason: string
  ) => {
    if (!ownerUid || !endpoint) return;
    setBusyAction(action);
    try {
      const policyId = await createSafeFirewallPolicy({
        ownerUid,
        endpointId: endpoint.endpointId,
        action,
        reason,
        ttlMinutes: 15,
      });
      toast({
        title: "Command Queued",
        description: `${action} (${policyId.slice(0, 12)}) queued for ${endpoint.hostname}.`,
      });
    } catch (err: unknown) {
      toast({
        title: "Command failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleRevoke = async () => {
    if (!ownerUid || !endpoint) return;
    setBusyAction("revoke");
    try {
      const nextRevoked = !endpoint.revoked;
      await setEndpointRevoked(ownerUid, endpoint.endpointId, nextRevoked);
      toast({
        title: nextRevoked ? "Endpoint paused" : "Endpoint resumed",
        description: nextRevoked
          ? `${endpoint.hostname} is paused from syncing until resumed.`
          : `${endpoint.hostname} resumed.`,
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteRecord = async () => {
    if (!ownerUid || !endpoint) return;
    setBusyAction("remove");
    try {
      await removeEndpointCompletely(ownerUid, endpoint.endpointId, endpoint.hostname);
      toast({ title: "Endpoint removed", description: `${endpoint.hostname} deleted.` });
      navigate("/dashboard/nodes");
    } catch (err: unknown) {
      toast({
        title: "Removal failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
      setBusyAction(null);
    }
  };

  const handleQuickIpAction = async (action: "block_ip" | "unblock_ip") => {
    if (!ownerUid || !endpoint) return;
    if (!blockIp.trim() || !blockReason.trim()) {
      toast({
        title: "Validation error",
        description: "IP/CIDR and reason are required.",
        variant: "destructive",
      });
      return;
    }
    setBusyAction(action);
    try {
      const id = await createSafeFirewallPolicy({
        ownerUid,
        endpointId: endpoint.endpointId,
        action,
        targetIp: blockIp.trim(),
        direction: "Outbound",
        reason: blockReason.trim(),
      });
      toast({ title: `${action} queued`, description: `Policy ${id} created.` });
      setBlockIp("");
      setBlockReason("");
    } catch (err: unknown) {
      toast({
        title: "Policy failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleQuickPortAction = async (action: "block_port" | "unblock_port") => {
    if (!ownerUid || !endpoint) return;
    const p = Number(blockPort.trim());
    if (!Number.isInteger(p) || p < 1 || p > 65535 || !blockReason.trim()) {
      toast({
        title: "Validation error",
        description: "Valid port (1-65535) and reason are required.",
        variant: "destructive",
      });
      return;
    }
    setBusyAction(action);
    try {
      const id = await createSafeFirewallPolicy({
        ownerUid,
        endpointId: endpoint.endpointId,
        action,
        targetPort: p,
        protocol: "TCP",
        direction: "Outbound",
        reason: blockReason.trim(),
      });
      toast({ title: `${action} queued`, description: `Policy ${id} for TCP/${p}.` });
      setBlockPort("");
      setBlockReason("");
    } catch (err: unknown) {
      toast({
        title: "Policy failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleAckAlert = async (alertId: string) => {
    if (!ownerUid || !endpointId) return;
    await acknowledgeEndpointAlert(ownerUid, endpointId, alertId);
    toast({ title: "Alert acknowledged" });
  };

  if (!endpoint) {
    return (
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <Button variant="outline" size="sm" asChild className="gap-1.5">
            <Link to="/dashboard/nodes">
              <ArrowLeft className="w-4 h-4" />
              Back to Endpoints
            </Link>
          </Button>
          <Button variant="outline" size="sm" asChild className="gap-1.5">
            <a href={SENTINEL_TELEGRAM_CHAT_URL} target="_blank" rel="noopener noreferrer">
              <Send className="w-4 h-4 text-primary" />
              Open @monish_srm_bot
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </Button>
        </div>

        <div className="glass-card rounded-xl border p-10 text-center space-y-3">
          <Server className="w-10 h-10 text-muted-foreground mx-auto opacity-40" />
          <h2 className="text-lg font-bold">Endpoint Not Found or Still Loading</h2>
          <p className="text-sm text-muted-foreground">
            {endpoints.length > 0
              ? "Choose an active enrolled endpoint below to open its Endpoint Manager."
              : "No enrolled endpoints are currently registered in your workspace."}
          </p>
          {endpoints.length > 0 && (
            <div className="flex flex-wrap justify-center gap-2 pt-2">
              {endpoints.map((ep) => (
                <Button
                  key={ep.endpointId}
                  size="sm"
                  variant="outline"
                  onClick={() => navigate(`/dashboard/endpoints/${ep.endpointId}`)}
                >
                  {ep.hostname || ep.endpointId} ({(ep.computedStatus || "offline").toUpperCase()})
                </Button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  const badge = STATUS_BADGE[endpoint.computedStatus] || STATUS_BADGE.offline;
  const isAndroid = (endpoint.osVersion || "").toLowerCase().includes("android");
  const s = endpoint.deviceSensors;
  const conns = endpoint.activeConnections || [];
  const hasTelegramConfigured = Boolean(
    savedTg?.botToken?.trim() && savedTg?.chatId?.trim()
  );

  return (
    <div className="space-y-6 pb-10 text-foreground">
      {/* Top Navigation & Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" asChild className="gap-1.5">
            <Link to="/dashboard/nodes">
              <ArrowLeft className="w-4 h-4" />
              All Endpoints
            </Link>
          </Button>
          {endpoints.length > 1 && (
            <div className="flex flex-wrap items-center gap-1.5">
              {endpoints.map((ep) => (
                <button
                  key={ep.endpointId}
                  type="button"
                  onClick={() => navigate(`/dashboard/endpoints/${ep.endpointId}`)}
                  className={cn(
                    "px-2.5 py-1 rounded-full text-xs font-medium border transition-colors",
                    ep.endpointId === endpoint.endpointId
                      ? "bg-primary/10 text-primary border-primary/40 font-semibold"
                      : "bg-background border-border text-muted-foreground hover:text-foreground"
                  )}
                >
                  {ep.hostname}
                </button>
              ))}
            </div>
          )}
        </div>

        <Button size="sm" variant="outline" asChild className="gap-1.5 border-primary/30 text-primary hover:bg-primary/5">
          <a href={SENTINEL_TELEGRAM_CHAT_URL} target="_blank" rel="noopener noreferrer">
            <Send className="w-3.5 h-3.5" />
            Telegram Alert Chat (@monish_srm_bot)
            <ExternalLink className="w-3 h-3" />
          </a>
        </Button>
      </div>

      {/* Endpoint Manager Header Card */}
      <div className="glass-card rounded-2xl border border-border/70 p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-4 min-w-0">
            <div className="p-3 rounded-xl bg-primary/10 border border-primary/20 shrink-0">
              {isAndroid ? (
                <Smartphone className="w-7 h-7 text-primary" />
              ) : (
                <Laptop className="w-7 h-7 text-primary" />
              )}
            </div>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-2xl font-bold tracking-tight">{endpoint.hostname}</h1>
                <span className={cn("px-2.5 py-0.5 rounded text-[11px] font-bold border uppercase", badge.cls)}>
                  {badge.label}
                </span>
                <span
                  className={cn(
                    "px-2.5 py-0.5 rounded text-[11px] font-bold border uppercase",
                    endpoint.nexState?.mode === "protected"
                      ? "bg-amber-500/15 text-amber-500 border-amber-500/35"
                      : "bg-emerald-500/15 text-emerald-500 border-emerald-500/35"
                  )}
                >
                  {endpoint.nexState?.mode === "protected" ? "PROTECTED" : "UNPROTECTED"}
                </span>
                <span className="text-[11px] font-mono text-muted-foreground bg-muted px-2 py-0.5 rounded">
                  Endpoint Manager
                </span>
              </div>
              <p className="text-xs text-muted-foreground font-mono break-all">
                ID: {endpoint.endpointId} · OS: {endpoint.osVersion} {endpoint.osBuild ? `(${endpoint.osBuild})` : ""} · Agent v{endpoint.agentVersion}
              </p>
              <p className="text-xs text-muted-foreground">
                Last Seen: {endpoint.lastSeenAt instanceof Date && !Number.isNaN(endpoint.lastSeenAt.getTime()) ? endpoint.lastSeenAt.toLocaleString() : "Never"} · Uptime:{" "}
                {formatUptime(endpoint.uptimeSeconds)} · Queue Pending: {endpoint.pendingQueueCount ?? 0}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button asChild size="sm" className="gap-1.5 font-bold tracking-wide shadow-sm">
              <Link to={`/dashboard/endpoints/${endpoint.endpointId}/control`}>
                <SlidersHorizontal className="w-3.5 h-3.5" />
                CONTROL THIS DEVICE
              </Link>
            </Button>
            <Button asChild size="sm" variant="secondary" className="gap-1.5 font-bold tracking-wide">
              <Link to={`/dashboard/endpoints/${endpoint.endpointId}/monitor`}>
                <Activity className="w-3.5 h-3.5" />
                MONITOR
              </Link>
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
              onClick={() => queueSimpleAction("sync_now", "Endpoint Manager manual sync")}
              className="gap-1.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Sync Now
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
              onClick={handleLockWithCapture}
              className="gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" />
              Lock &amp; Arm Unlock Capture
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={Boolean(busyAction)}
              onClick={handleToggleRevoke}
              className="gap-1.5"
            >
              {endpoint.revoked ? (
                <>
                  <PlayCircle className="w-3.5 h-3.5 text-success" />
                  Resume
                </>
              ) : (
                <>
                  <PauseCircle className="w-3.5 h-3.5 text-warning" />
                  Pause
                </>
              )}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="gap-1.5 text-destructive hover:text-destructive"
              onClick={() => setConfirmRemove(!confirmRemove)}
            >
              <Trash2 className="w-3.5 h-3.5" />
              Remove
            </Button>
          </div>
        </div>

        {confirmRemove && (
          <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/30 flex flex-wrap items-center justify-between gap-3 text-xs">
            <span className="font-medium flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-destructive" />
              Unenroll {endpoint.hostname} remotely or delete its record immediately?
            </span>
            <div className="flex flex-wrap gap-2">
              {!endpoint.revoked && (
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs gap-1"
                  onClick={() =>
                    queueSimpleAction("unenroll_agent", "Owner unenrolled endpoint from Endpoint Manager")
                  }
                >
                  <Unplug className="w-3 h-3" />
                  Unenroll Agent
                </Button>
              )}
              <Button size="sm" variant="destructive" className="h-7 text-xs gap-1" onClick={handleDeleteRecord}>
                <Trash2 className="w-3 h-3" />
                Delete Record Now
              </Button>
              <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setConfirmRemove(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}

        {/* Enterprise Endpoint Risk Score (0-100) */}
        {riskAssessment && (
          <div className="p-4 rounded-xl border border-border/60 bg-background/50 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <div
                  className={cn(
                    "w-12 h-12 rounded-xl flex flex-col items-center justify-center font-mono font-bold border",
                    riskAssessment.category === "critical"
                      ? "bg-destructive/15 text-destructive border-destructive/40"
                      : riskAssessment.category === "high"
                        ? "bg-orange-500/15 text-orange-400 border-orange-500/40"
                        : riskAssessment.category === "medium"
                          ? "bg-warning/15 text-warning border-warning/40"
                          : "bg-success/15 text-success border-success/40"
                  )}
                >
                  <span className="text-lg leading-none">{riskAssessment.score}</span>
                  <span className="text-[9px] uppercase">/100</span>
                </div>
                <div>
                  <div className="text-xs font-bold uppercase tracking-wider flex items-center gap-2">
                    Enterprise Risk Posture:{" "}
                    <span className="text-primary">{riskAssessment.category.toUpperCase()}</span>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    {riskAssessment.reasons.length === 0
                      ? "No active risk factors detected from alerts, CVEs, firewall, processes, or FIM."
                      : `${riskAssessment.reasons.length} active signal(s) · ${detectedVulns.length} software CVE(s) correlated`}
                  </div>
                </div>
              </div>
              <Button asChild size="sm" variant="outline" className="h-7 text-xs">
                <Link to="/dashboard/intelligence">Open Security Intelligence →</Link>
              </Button>
            </div>
            {riskAssessment.reasons.length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                {riskAssessment.reasons.map((r) => (
                  <div key={r.id} className="p-2 rounded-lg border border-border/40 bg-card/50 flex items-center justify-between gap-2">
                    <span className="truncate">{r.label}</span>
                    <span className="font-mono font-bold text-warning shrink-0">+{r.points}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Primary Telemetry Metrics Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
          <div className="p-3 rounded-xl bg-muted/40 border border-border/50">
            <p className="text-xs text-muted-foreground flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-primary" /> CPU Load
            </p>
            <p className="text-xl font-bold mt-1">
              {endpoint.latestMetrics ? `${Number(endpoint.latestMetrics.cpuPercent ?? 0).toFixed(1)}%` : "—"}
            </p>
            <p className="text-[11px] text-muted-foreground">
              {endpoint.latestMetrics?.processCount ?? 0} processes
            </p>
          </div>
          <div className="p-3 rounded-xl bg-muted/40 border border-border/50">
            <p className="text-xs text-muted-foreground flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-primary" /> Memory Usage
            </p>
            <p className="text-xl font-bold mt-1">
              {endpoint.latestMetrics ? `${Number(endpoint.latestMetrics.memoryPercent ?? 0).toFixed(1)}%` : "—"}
            </p>
            <p className="text-[11px] text-muted-foreground">
              {endpoint.latestMetrics
                ? `${endpoint.latestMetrics.memoryUsedMb} / ${endpoint.latestMetrics.memoryTotalMb} MB`
                : "No metrics yet"}
            </p>
          </div>
          <div className="p-3 rounded-xl bg-muted/40 border border-border/50">
            <p className="text-xs text-muted-foreground flex items-center gap-1.5">
              <HardDrive className="w-3.5 h-3.5 text-warning" /> Disk Usage
            </p>
            <p className="text-xl font-bold mt-1">
              {endpoint.latestMetrics ? `${Number(endpoint.latestMetrics.diskPercent ?? 0).toFixed(1)}%` : "—"}
            </p>
            <p className="text-[11px] text-muted-foreground">
              {endpoint.latestMetrics
                ? `${endpoint.latestMetrics.diskFreeGb} GB free / ${endpoint.latestMetrics.diskTotalGb} GB`
                : "No metrics yet"}
            </p>
          </div>
          <div className="p-3 rounded-xl bg-muted/40 border border-border/50">
            <p className="text-xs text-muted-foreground flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-primary" /> Network Activity
            </p>
            <p className="text-xl font-bold mt-1">{conns.length} sockets</p>
            <p className="text-[11px] text-muted-foreground">
              {endpoint.latestMetrics
                ? `TX ${Math.round(Number(endpoint.latestMetrics.networkTxBytesPerSec ?? 0) / 1024)} KB/s · RX ${Math.round(
                    Number(endpoint.latestMetrics.networkRxBytesPerSec ?? 0) / 1024
                  )} KB/s`
                : "No throughput yet"}
            </p>
          </div>
        </div>
      </div>

      {/* Hardware Sensors + Telegram Post-Unlock 3-Photo Security */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card rounded-xl border border-border/60 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold uppercase tracking-wider">Live Hardware Sensors</h2>
            <span className="text-[11px] font-mono text-muted-foreground">
              {s?.firewallProfilesSummary || (endpoint.firewallEnabled ? "Firewall Active" : "Firewall Disabled")}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-muted/40 border border-border/50 space-y-1">
              <p className="text-muted-foreground flex items-center gap-1.5">
                <Battery className="w-3.5 h-3.5 text-success" /> Battery / Power
              </p>
              <p className="font-semibold">
                {s?.batteryPercent != null
                  ? `${s.batteryPercent}% (${s.isCharging ? "Charging" : "On Battery"})`
                  : s?.powerSource || "Awaiting agent v1.1.0+"}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-muted/40 border border-border/50 space-y-1">
              <p className="text-muted-foreground flex items-center gap-1.5">
                <MapPin className="w-3.5 h-3.5 text-primary" /> Location
              </p>
              <p className="font-semibold break-words">
                {s?.locationStatus || "Awaiting agent v1.1.0+"}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-muted/40 border border-border/50 space-y-1">
              <p className="text-muted-foreground flex items-center gap-1.5">
                <Camera className="w-3.5 h-3.5 text-warning" /> Camera Sensor
              </p>
              <p className="font-semibold">
                {s ? (s.cameraInUse ? `ACTIVE (${s.cameraApp || "App"})` : "Idle / Off") : "Awaiting agent v1.1.0+"}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-muted/40 border border-border/50 space-y-1">
              <p className="text-muted-foreground flex items-center gap-1.5">
                <Mic className="w-3.5 h-3.5 text-warning" /> Microphone Sensor
              </p>
              <p className="font-semibold">
                {s ? (s.microphoneInUse ? `ACTIVE (${s.microphoneApp || "App"})` : "Idle / Off") : "Awaiting agent v1.1.0+"}
              </p>
            </div>
          </div>

          <div className="p-3 rounded-lg bg-muted/30 border border-border/50 text-xs flex flex-wrap items-center justify-between gap-2">
            <span className="flex items-center gap-2 font-medium">
              {endpoint.firewallEnabled ? (
                <ShieldCheck className="w-4 h-4 text-success" />
              ) : (
                <ShieldAlert className="w-4 h-4 text-warning" />
              )}
              Host Isolation: {s?.hostIsolated ? "ISOLATED" : "Normal Network"}
            </span>
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs"
                disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
                onClick={() =>
                  queueSimpleAction(
                    s?.hostIsolated ? "unisolate_host" : "isolate_host",
                    s?.hostIsolated ? "Restore normal connectivity" : "Emergency host isolation"
                  )
                }
              >
                {s?.hostIsolated ? "Release Isolation" : "Isolate Host"}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-7 text-xs gap-1"
                disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
                onClick={() => queueSimpleAction("query_status", "Query host posture and firewall rules")}
              >
                <Terminal className="w-3 h-3" />
                Query Posture
              </Button>
            </div>
          </div>
        </div>

        {/* Centralized Telegram Integration Status Card */}
        <div className="glass-card rounded-xl border border-primary/30 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2">
                <Camera className="w-4 h-4 text-primary" />
                Telegram Integration (Configured Once)
              </h2>
              <p className="text-xs text-muted-foreground mt-1">
                Post-lock unlock camera alerts and live Screen Monitoring screenshots automatically use your centralized Telegram Bot configuration.
              </p>
            </div>
            <span
              className={cn(
                "px-2.5 py-0.5 rounded-full text-[11px] font-bold border",
                hasTelegramConfigured
                  ? "bg-success/15 text-success border-success/30"
                  : "bg-warning/15 text-warning border-warning/30"
              )}
            >
              {hasTelegramConfigured
                ? `Connected (Chat ••••${savedTg?.chatId.slice(-4)})`
                : "Not Configured"}
            </span>
          </div>

          <div className="p-3 rounded-lg bg-muted/40 border border-border/50 text-xs text-muted-foreground">
            {hasTelegramConfigured ? (
              <span>
                Centralized Telegram bot is active for this endpoint. Click{" "}
                <strong>Lock &amp; Arm Unlock Capture</strong> above or open{" "}
                <strong>MONITOR</strong> to start live screen monitoring &amp; screenshot delivery.
              </span>
            ) : (
              <span>
                Telegram credentials are not configured yet. Configure your Bot Token and Chat ID once in{" "}
                <strong>Settings → Integrations · Telegram</strong>.
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button asChild size="sm" variant="outline" className="gap-1.5">
              <Link to="/dashboard/settings#telegram">
                <KeyRound className="w-3.5 h-3.5" />
                Configure in Settings → Integrations
              </Link>
            </Button>
            <Button asChild size="sm" className="gap-1.5">
              <Link to={`/dashboard/endpoints/${endpoint.endpointId}/monitor`}>
                <Activity className="w-3.5 h-3.5" />
                Open Screen Monitor
              </Link>
            </Button>
          </div>
        </div>
      </div>

      {/* Live Network Connections + Quick Firewall Rules */}
      <AdminBroadcastCard
        ownerUid={ownerUid}
        endpointId={endpoint.endpointId}
        hostname={endpoint.hostname || endpoint.endpointId}
        disabled={Boolean(endpoint.revoked)}
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 glass-card rounded-xl border border-border/60 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold uppercase tracking-wider">
              Live Network Connections ({conns.length})
            </h2>
            <Link to="/dashboard/traffic" className="text-xs text-primary hover:underline">
              Open Full Packet/Flow View →
            </Link>
          </div>
          {conns.length === 0 ? (
            <p className="text-xs text-muted-foreground italic py-6 text-center">
              No active connections cached for {endpoint.hostname}.
            </p>
          ) : (
            <div className="overflow-x-auto max-h-80 overflow-y-auto border border-border/50 rounded-lg">
              <table className="w-full text-xs">
                <thead className="bg-muted/50 text-muted-foreground sticky top-0">
                  <tr>
                    <th className="text-left p-2.5 font-semibold">Process</th>
                    <th className="text-left p-2.5 font-semibold">Remote Destination</th>
                    <th className="text-left p-2.5 font-semibold">Local</th>
                    <th className="text-left p-2.5 font-semibold">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/40 font-mono">
                  {conns.slice(0, 60).map((c, idx) => (
                    <tr key={`${c.remoteAddress}-${c.remotePort}-${idx}`} className="hover:bg-muted/30">
                      <td className="p-2.5 font-sans font-medium text-foreground">
                        {c.processName || "system"} {c.processId ? `(${c.processId})` : ""}
                      </td>
                      <td className="p-2.5">
                        {c.remoteHost ? `${c.remoteHost} (${c.remoteAddress}:${c.remotePort})` : `${c.remoteAddress}:${c.remotePort}`}
                      </td>
                      <td className="p-2.5 text-muted-foreground">:{c.localPort}</td>
                      <td className="p-2.5">{c.state || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Quick Enterprise Firewall */}
        <div className="glass-card rounded-xl border border-border/60 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold uppercase tracking-wider">Firewall Controls</h2>
            <Link to="/dashboard/firewall" className="text-xs text-primary hover:underline">
              Full Firewall →
            </Link>
          </div>
          <div className="space-y-2 text-xs">
            <Input
              value={blockIp}
              onChange={(e) => setBlockIp(e.target.value)}
              placeholder="Target IP or CIDR (e.g. 203.0.113.50)"
              className="h-9 font-mono text-xs"
            />
            <Input
              value={blockPort}
              onChange={(e) => setBlockPort(e.target.value)}
              placeholder="Or TCP Port (e.g. 4444)"
              className="h-9 font-mono text-xs"
            />
            <Input
              value={blockReason}
              onChange={(e) => setBlockReason(e.target.value)}
              placeholder="Justification reason"
              className="h-9 text-xs"
            />
            <div className="grid grid-cols-2 gap-2 pt-1">
              <Button
                size="sm"
                variant="destructive"
                disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
                onClick={() => handleQuickIpAction("block_ip")}
              >
                Block IP
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
                onClick={() => handleQuickIpAction("unblock_ip")}
              >
                Unblock IP
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
                onClick={() => handleQuickPortAction("block_port")}
              >
                Block Port
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={Boolean(busyAction) || Boolean(endpoint.revoked)}
                onClick={() => handleQuickPortAction("unblock_port")}
              >
                Unblock Port
              </Button>
            </div>
          </div>

          {endpoint.networkInterfaces && endpoint.networkInterfaces.length > 0 && (
            <div className="pt-3 border-t border-border/50 space-y-1.5">
              <p className="text-xs font-semibold">Network Interfaces</p>
              <div className="space-y-1 max-h-32 overflow-y-auto text-[11px] font-mono">
                {endpoint.networkInterfaces.map((nic, idx) => (
                  <div key={`${nic.name}-${idx}`} className="flex justify-between gap-2 bg-muted/40 px-2 py-1 rounded">
                    <span className="truncate">{nic.name}</span>
                    <span className="text-muted-foreground shrink-0">{nic.status}</span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Security Alerts, Policy Acknowledgements, and Recent Samples */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card rounded-xl border border-border/60 p-5 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-bold uppercase tracking-wider">
              Security Alerts ({alerts.length})
            </h2>
            <Link to="/dashboard/intelligence" className="text-xs text-primary hover:underline">
              Process Tree &amp; FIM →
            </Link>
          </div>
          {alerts.length === 0 ? (
            <p className="text-xs text-muted-foreground italic">No alerts reported by {endpoint.hostname}.</p>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto">
              {alerts.map((al) => (
                <div key={al.id} className="p-3 rounded-lg bg-muted/40 border border-border/60 text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span>[{(al.severity || "info").toUpperCase()}] {al.ruleId}</span>
                    <span className="text-muted-foreground text-[11px]">
                      {al.eventTime instanceof Date && !Number.isNaN(al.eventTime.getTime())
                        ? al.eventTime.toLocaleTimeString()
                        : "—"}
                    </span>
                  </div>
                  <p className="text-muted-foreground">{al.reason}</p>
                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="text-[10px] font-mono uppercase text-muted-foreground">{al.status}</span>
                    <div className="flex gap-1.5">
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-6 text-[11px]"
                        onClick={async () => {
                          if (!ownerUid) return;
                          const incId = await promoteAlertToIncident(ownerUid, endpoint, al, user?.email || undefined);
                          toast({ title: "Incident Opened", description: `Case ${incId.slice(0, 12)} created.` });
                        }}
                      >
                        Incident
                      </Button>
                      {al.status === "open" && (
                        <Button size="sm" variant="outline" className="h-6 text-[11px]" onClick={() => handleAckAlert(al.id)}>
                          Acknowledge
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="glass-card rounded-xl border border-border/60 p-5 space-y-3">
          <h2 className="text-sm font-bold uppercase tracking-wider">
            Command Acknowledgements ({acks.length})
          </h2>
          {acks.length === 0 ? (
            <p className="text-xs text-muted-foreground italic">No policy acknowledgements yet.</p>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto">
              {acks.map((ack) => (
                <div key={ack.id} className="p-3 rounded-lg bg-muted/40 border border-border/60 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span className="flex items-center gap-1.5">
                      {ack.state === "applied" ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-success" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-warning" />
                      )}
                      {(ack.state || "pending").toUpperCase()}
                    </span>
                    <span className="text-muted-foreground text-[11px]">
                      {ack.acknowledgedAt instanceof Date && !Number.isNaN(ack.acknowledgedAt.getTime())
                        ? ack.acknowledgedAt.toLocaleTimeString()
                        : "—"}
                    </span>
                  </div>
                  <p className="text-muted-foreground whitespace-pre-wrap">{ack.message}</p>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="glass-card rounded-xl border border-border/60 p-5 space-y-3">
          <h2 className="text-sm font-bold uppercase tracking-wider">
            Recent Telemetry Samples ({samples.length})
          </h2>
          {samples.length === 0 ? (
            <p className="text-xs text-muted-foreground italic">No historical samples recorded yet.</p>
          ) : (
            <div className="space-y-1.5 max-h-80 overflow-y-auto text-xs font-mono">
              {[...samples].reverse().map((sm) => (
                <div key={sm.id} className="p-2 rounded bg-muted/40 border border-border/50 flex justify-between gap-2">
                  <span className="text-muted-foreground">
                    {sm.capturedAt instanceof Date && !Number.isNaN(sm.capturedAt.getTime())
                      ? sm.capturedAt.toLocaleTimeString()
                      : "—"}
                  </span>
                  <span>
                    CPU {Number(sm.cpuPercent ?? 0).toFixed(1)}% · RAM {Number(sm.memoryPercent ?? 0).toFixed(1)}%
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default EndpointManagerPage;
