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
  Eye,
  EyeOff,
  Server,
  KeyRound,
  SlidersHorizontal,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { isFirebaseConfigured } from "@/lib/firebase";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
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
  saveOwnerTelegramSettings,
  SENTINEL_TELEGRAM_CHAT_URL,
  setEndpointRevoked,
  subscribeEndpointAlerts,
  subscribeEndpointTelemetry,
  subscribeOwnerTelegramSettings,
  subscribePolicyAcks,
  TelemetrySampleRecord,
} from "@/lib/sentinelFirebaseRepo";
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

  // Telegram unlock camera settings (owner-only Firestore settings/telegram)
  const [savedTg, setSavedTg] = useState<OwnerTelegramSettingsRecord | null>(null);
  const [botToken, setBotToken] = useState("");
  const [chatId, setChatId] = useState("");
  const [captureOnUnlock, setCaptureOnUnlock] = useState(true);
  const [showBotToken, setShowBotToken] = useState(false);
  const [savingTg, setSavingTg] = useState(false);
  const [testingTg, setTestingTg] = useState(false);
  const [tgTestResult, setTgTestResult] = useState<{ ok: boolean; msg: string } | null>(null);

  // Quick firewall control form
  const [blockIp, setBlockIp] = useState("");
  const [blockPort, setBlockPort] = useState("");
  const [blockReason, setBlockReason] = useState("");
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState(false);

  const ownerUid = user?.uid;

  useEffect(() => {
    if (endpointId) {
      selectEndpoint(endpointId);
    }
  }, [endpointId, selectEndpoint]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid) return;
    return subscribeOwnerTelegramSettings(ownerUid, (cfg) => {
      setSavedTg(cfg);
      if (cfg) {
        setBotToken(cfg.botToken);
        setChatId(cfg.chatId);
        setCaptureOnUnlock(cfg.captureOnUnlock);
      }
    });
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
    return () => {
      unsubAlerts();
      unsubAcks();
      unsubSamples();
    };
  }, [ownerUid, endpointId]);

  const handleSaveTelegram = async (syncToEndpoint: boolean) => {
    if (!ownerUid) return;
    const cleanToken = botToken.trim();
    const cleanChat = chatId.trim();
    if (!cleanToken || !cleanChat) {
      toast({
        title: "Telegram settings incomplete",
        description: "Enter both your Telegram Bot Token and Chat ID.",
        variant: "destructive",
      });
      return;
    }

    setSavingTg(true);
    try {
      await saveOwnerTelegramSettings(ownerUid, {
        botToken: cleanToken,
        chatId: cleanChat,
        captureOnUnlock,
        photoCount: 3,
      });

      if (syncToEndpoint && endpoint && !endpoint.revoked) {
        await createSafeFirewallPolicy({
          ownerUid,
          endpointId: endpoint.endpointId,
          action: "configure_telegram",
          reason: "Sync Telegram unlock alert settings to endpoint",
          ttlMinutes: 15,
          captureUnlockPhotos: captureOnUnlock,
          photoCount: 3,
          telegramBotToken: cleanToken,
          telegramChatId: cleanChat,
        });
      }

      toast({
        title: syncToEndpoint ? "Telegram Saved & Synced" : "Telegram Settings Saved",
        description: syncToEndpoint
          ? `Unlock photo capture (3 photos) configured for ${endpoint?.hostname}.`
          : "Stored privately in your owner settings.",
      });
    } catch (err: unknown) {
      toast({
        title: "Save failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "destructive",
      });
    } finally {
      setSavingTg(false);
    }
  };

  const handleTestTelegram = async () => {
    const cleanToken = botToken.trim();
    const cleanChat = chatId.trim();
    if (!cleanToken) {
      setTgTestResult({ ok: false, msg: "Enter your Telegram Bot Token first." });
      return;
    }
    setTestingTg(true);
    setTgTestResult(null);
    try {
      const meRes = await fetch(`https://api.telegram.org/bot${encodeURIComponent(cleanToken)}/getMe`);
      const meJson = await meRes.json();
      if (!meRes.ok || !meJson?.ok) {
        setTgTestResult({
          ok: false,
          msg: meJson?.description || `Telegram HTTP ${meRes.status}`,
        });
        return;
      }
      const botUser = meJson.result?.username ? `@${meJson.result.username}` : "Bot";

      if (cleanChat) {
        const msgRes = await fetch(
          `https://api.telegram.org/bot${encodeURIComponent(cleanToken)}/sendMessage`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              chat_id: cleanChat,
              text: `Sentinel SOC connected to ${botUser} for ${endpoint?.hostname || "endpoint"} unlock security alerts (3-photo capture armed).`,
            }),
          }
        );
        const msgJson = await msgRes.json();
        if (!msgRes.ok || !msgJson?.ok) {
          setTgTestResult({
            ok: false,
            msg: `${botUser} verified, but chat message failed: ${msgJson?.description || msgRes.status}`,
          });
          return;
        }
        setTgTestResult({
          ok: true,
          msg: `Verified ${botUser} and delivered a test alert to chat ${cleanChat}.`,
        });
      } else {
        setTgTestResult({ ok: true, msg: `Verified bot ${botUser} cleanly.` });
      }
    } catch (err: unknown) {
      setTgTestResult({
        ok: false,
        msg: err instanceof Error ? err.message : "Network error contacting Telegram Bot API",
      });
    } finally {
      setTestingTg(false);
    }
  };

  const handleClearTelegram = async () => {
    if (!ownerUid) return;
    setSavingTg(true);
    try {
      await saveOwnerTelegramSettings(ownerUid, null);
      setBotToken("");
      setChatId("");
      setTgTestResult(null);
      toast({ title: "Telegram token cleared", description: "Removed from your private settings." });
    } finally {
      setSavingTg(false);
    }
  };

  const handleLockWithCapture = async () => {
    if (!ownerUid || !endpoint) return;
    setBusyAction("lock_screen");
    try {
      const override: OwnerTelegramSettingsRecord | null =
        botToken.trim() && chatId.trim()
          ? {
              botToken: botToken.trim(),
              chatId: chatId.trim(),
              captureOnUnlock,
              photoCount: 3,
            }
          : savedTg;

      const { policyId, unlockCaptureArmed } = await dispatchRemoteScreenLock({
        ownerUid,
        endpointId: endpoint.endpointId,
        reason: "Remote screen lock with post-unlock 3-photo Telegram capture",
        telegramOverride: override,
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
                  {ep.hostname} ({ep.computedStatus.toUpperCase()})
                </Button>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  const badge = STATUS_BADGE[endpoint.computedStatus] || STATUS_BADGE.offline;
  const isAndroid = endpoint.osVersion.toLowerCase().includes("android");
  const s = endpoint.deviceSensors;
  const conns = endpoint.activeConnections || [];
  const hasTelegramConfigured = Boolean(
    (botToken.trim() || savedTg?.botToken?.trim()) && (chatId.trim() || savedTg?.chatId?.trim())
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
                Last Seen: {endpoint.lastSeenAt ? endpoint.lastSeenAt.toLocaleString() : "Never"} · Uptime:{" "}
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

        {/* Primary Telemetry Metrics Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
          <div className="p-3 rounded-xl bg-muted/40 border border-border/50">
            <p className="text-xs text-muted-foreground flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-primary" /> CPU Load
            </p>
            <p className="text-xl font-bold mt-1">
              {endpoint.latestMetrics ? `${endpoint.latestMetrics.cpuPercent.toFixed(1)}%` : "—"}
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
              {endpoint.latestMetrics ? `${endpoint.latestMetrics.memoryPercent.toFixed(1)}%` : "—"}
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
              {endpoint.latestMetrics ? `${endpoint.latestMetrics.diskPercent.toFixed(1)}%` : "—"}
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
                ? `TX ${Math.round(endpoint.latestMetrics.networkTxBytesPerSec / 1024)} KB/s · RX ${Math.round(
                    endpoint.latestMetrics.networkRxBytesPerSec / 1024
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

        {/* Telegram Unlock Camera Capture Settings Card */}
        <div className="glass-card rounded-xl border border-primary/30 p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold uppercase tracking-wider flex items-center gap-2">
                <Camera className="w-4 h-4 text-primary" />
                Post-Lock Unlock Camera Alert (3 Photos → Telegram)
              </h2>
              <p className="text-xs text-muted-foreground mt-1">
                When you click <strong>Lock</strong> and the user later unlocks this device (v1.2.0+), the agent captures 3 camera frames and sends them to your Telegram bot.
              </p>
            </div>
            <a
              href={SENTINEL_TELEGRAM_CHAT_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline shrink-0"
            >
              @monish_srm_bot <ExternalLink className="w-3 h-3" />
            </a>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor="tg-bot-token" className="text-xs">
                Telegram Bot Token (Stored privately in owner settings)
              </Label>
              <div className="relative">
                <KeyRound className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" />
                <Input
                  id="tg-bot-token"
                  type={showBotToken ? "text" : "password"}
                  value={botToken}
                  onChange={(e) => setBotToken(e.target.value)}
                  placeholder="123456:ABC-DEF..."
                  className="pl-8 pr-8 font-mono text-xs h-9"
                />
                <button
                  type="button"
                  onClick={() => setShowBotToken(!showBotToken)}
                  aria-label={showBotToken ? "Hide bot token" : "Show bot token"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  {showBotToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                </button>
              </div>
            </div>

            <div className="space-y-1">
              <Label htmlFor="tg-chat-id" className="text-xs">
                Telegram Chat ID
              </Label>
              <Input
                id="tg-chat-id"
                value={chatId}
                onChange={(e) => setChatId(e.target.value)}
                placeholder="Numeric Telegram Chat ID"
                className="font-mono text-xs h-9"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs cursor-pointer select-none">
            <input
              type="checkbox"
              checked={captureOnUnlock}
              onChange={(e) => setCaptureOnUnlock(e.target.checked)}
              className="rounded border-border"
            />
            Automatically capture 3 camera photos &amp; send to Telegram when unlocked after admin lock
          </label>

          {tgTestResult && (
            <div
              className={cn(
                "flex items-center gap-2 p-2.5 rounded-lg text-xs border",
                tgTestResult.ok
                  ? "bg-success/10 border-success/30 text-success"
                  : "bg-destructive/10 border-destructive/30 text-destructive"
              )}
            >
              {tgTestResult.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0" />
              )}
              <span className="break-words">{tgTestResult.msg}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onClick={handleTestTelegram} disabled={testingTg}>
              {testingTg ? "Testing..." : "Test Telegram Bot"}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => handleSaveTelegram(false)}
              disabled={savingTg}
            >
              Save Private Settings
            </Button>
            <Button
              size="sm"
              onClick={() => handleSaveTelegram(true)}
              disabled={savingTg || Boolean(endpoint.revoked)}
              className="gap-1.5"
            >
              <Send className="w-3.5 h-3.5" />
              Save &amp; Sync to Endpoint
            </Button>
            {savedTg?.botToken && (
              <Button
                size="sm"
                variant="ghost"
                onClick={handleClearTelegram}
                disabled={savingTg}
                className="text-destructive ml-auto"
              >
                Clear Token
              </Button>
            )}
          </div>

          <p className="text-[11px] text-muted-foreground">
            Status:{" "}
            {hasTelegramConfigured ? (
              <span className="text-success font-medium">
                Telegram alert destination configured (sent privately on remote lock / sync).
              </span>
            ) : (
              <span>Save your Telegram Bot Token and Chat ID once to enable unlock photo alerts across endpoints.</span>
            )}
          </p>
        </div>
      </div>

      {/* Live Network Connections + Quick Firewall Rules */}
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
                    <span>[{al.severity.toUpperCase()}] {al.ruleId}</span>
                    <span className="text-muted-foreground text-[11px]">{al.eventTime.toLocaleTimeString()}</span>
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
                      {ack.state.toUpperCase()}
                    </span>
                    <span className="text-muted-foreground text-[11px]">{ack.acknowledgedAt.toLocaleTimeString()}</span>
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
                  <span className="text-muted-foreground">{sm.capturedAt.toLocaleTimeString()}</span>
                  <span>CPU {sm.cpuPercent.toFixed(1)}% · RAM {sm.memoryPercent.toFixed(1)}%</span>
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
