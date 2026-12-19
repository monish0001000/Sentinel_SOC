import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Camera,
  CheckCircle2,
  Clock,
  Laptop,
  Monitor,
  Play,
  RefreshCw,
  Send,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Smartphone,
  Square,
  XCircle,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { isFirebaseConfigured } from "@/lib/firebase";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import {
  EndpointComputedStatus,
  OwnerTelegramSettingsRecord,
  subscribeOwnerTelegramSettings,
} from "@/lib/sentinelFirebaseRepo";
import {
  captureScreenshotNow,
  detectEndpointPlatform,
  ScreenCaptureRecord,
  ScreenStreamFrameRecord,
  startScreenMonitorSession,
  stopScreenMonitorSession,
  subscribeEndpointScreenCaptures,
  subscribeEndpointScreenStream,
} from "@/lib/sentinelNexRepo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";

const STATUS_BADGE: Record<EndpointComputedStatus, { label: string; cls: string }> = {
  enrolled: { label: "ENROLLED", cls: "bg-primary/15 text-primary border-primary/30" },
  online: { label: "ONLINE", cls: "bg-success/15 text-success border-success/30" },
  stale: { label: "STALE", cls: "bg-warning/15 text-warning border-warning/30" },
  offline: { label: "OFFLINE", cls: "bg-muted text-muted-foreground border-border" },
  revoked: { label: "PAUSED / REVOKED", cls: "bg-warning/15 text-warning border-warning/40" },
  error: { label: "ERROR", cls: "bg-destructive/15 text-destructive border-destructive/30" },
};

export const EndpointMonitorPage = () => {
  const { endpointId } = useParams<{ endpointId: string }>();
  const { user } = useAuth();
  const { toast } = useToast();
  const { endpoints, selectEndpoint } = useSelectedEndpoint();

  const endpoint = useMemo(
    () => endpoints.find((e) => e.endpointId === endpointId) || null,
    [endpoints, endpointId]
  );

  const [telegramCfg, setTelegramCfg] = useState<OwnerTelegramSettingsRecord | null>(null);
  const [liveFrame, setLiveFrame] = useState<ScreenStreamFrameRecord | null>(null);
  const [captures, setCaptures] = useState<ScreenCaptureRecord[]>([]);
  const [intervalSec, setIntervalSec] = useState("5");
  const [busy, setBusy] = useState<string | null>(null);

  const ownerUid = user?.uid;

  useEffect(() => {
    if (endpointId) selectEndpoint(endpointId);
  }, [endpointId, selectEndpoint]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid) return;
    return subscribeOwnerTelegramSettings(ownerUid, (cfg) => {
      setTelegramCfg(cfg);
      if (cfg?.screenshotIntervalSeconds) {
        setIntervalSec(String(cfg.screenshotIntervalSeconds));
      }
    });
  }, [ownerUid]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid || !endpointId) return;
    const u1 = subscribeEndpointScreenStream(ownerUid, endpointId, setLiveFrame);
    const u2 = subscribeEndpointScreenCaptures(ownerUid, endpointId, setCaptures);
    return () => {
      u1();
      u2();
    };
  }, [ownerUid, endpointId]);

  if (!endpoint) {
    return (
      <div className="space-y-4">
        <Button asChild variant="ghost" size="sm">
          <Link to="/dashboard/nodes" className="gap-1.5">
            <ArrowLeft className="w-4 h-4" />
            Back to Endpoints
          </Link>
        </Button>
        <div className="glass-card rounded-xl border border-border/60 p-10 text-center space-y-2">
          <ShieldAlert className="w-8 h-8 text-warning mx-auto" />
          <p className="text-sm font-semibold">Endpoint Not Found</p>
          <p className="text-xs text-muted-foreground font-mono">ID: {endpointId}</p>
        </div>
      </div>
    );
  }

  const plat = detectEndpointPlatform(endpoint);
  const isAndroid = plat === "android";
  const badge = STATUS_BADGE[endpoint.computedStatus] || STATUS_BADGE.offline;
  const monState = endpoint.screenMonitorState;
  const isMonitoring = Boolean(monState?.active);
  const hasTelegram = Boolean(telegramCfg?.botToken?.trim() && telegramCfg?.chatId?.trim());

  const handleStart = async () => {
    if (!ownerUid) return;
    setBusy("start");
    try {
      const sec = Math.max(3, Math.min(300, Number(intervalSec) || 5));
      await startScreenMonitorSession({
        ownerUid,
        endpointId: endpoint.endpointId,
        intervalSeconds: sec,
        telegramConfig: telegramCfg,
      });
      toast({
        title: "Monitoring Session Started",
        description: isAndroid
          ? `Sent consent-gated MediaProjection start request to ${endpoint.hostname} (interval ${sec}s).`
          : `Sent live screen monitoring start command to ${endpoint.hostname} (interval ${sec}s).`,
      });
    } catch (err) {
      toast({
        title: "Start Failed",
        description: err instanceof Error ? err.message : "Could not start screen monitoring.",
        variant: "destructive",
      });
    } finally {
      setBusy(null);
    }
  };

  const handleStop = async () => {
    if (!ownerUid) return;
    setBusy("stop");
    try {
      await stopScreenMonitorSession({ ownerUid, endpointId: endpoint.endpointId });
      toast({
        title: "Monitoring Session Stopped",
        description: `Sent stop command to ${endpoint.hostname}. Capture and Telegram delivery halted.`,
      });
    } catch (err) {
      toast({
        title: "Stop Failed",
        description: err instanceof Error ? err.message : "Could not stop monitoring.",
        variant: "destructive",
      });
    } finally {
      setBusy(null);
    }
  };

  const handleCaptureNow = async () => {
    if (!ownerUid) return;
    setBusy("capture");
    try {
      await captureScreenshotNow({
        ownerUid,
        endpointId: endpoint.endpointId,
        telegramConfig: telegramCfg,
      });
      toast({
        title: "On-Demand Screenshot Requested",
        description: `Capturing current screen from ${endpoint.hostname} for Telegram delivery.`,
      });
    } catch (err) {
      toast({
        title: "Capture Request Failed",
        description: err instanceof Error ? err.message : "Could not request screenshot.",
        variant: "destructive",
      });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Button asChild variant="outline" size="sm">
            <Link to={`/dashboard/endpoints/${endpoint.endpointId}`} className="gap-1.5">
              <ArrowLeft className="w-3.5 h-3.5" />
              Endpoint Details
            </Link>
          </Button>
          <Button asChild variant="ghost" size="sm">
            <Link to="/dashboard/nodes">All Endpoints</Link>
          </Button>
        </div>

        <Button asChild size="sm" variant="outline" className="gap-1.5">
          <Link to={`/dashboard/endpoints/${endpoint.endpointId}/control`}>
            <SlidersHorizontal className="w-3.5 h-3.5" />
            CONTROL THIS DEVICE
          </Link>
        </Button>
      </div>

      {/* Monitoring Header + Session Controls */}
      <div className="glass-card rounded-2xl border border-border/70 p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-4 min-w-0">
            <div className="p-3 rounded-xl bg-primary/10 border border-primary/25 shrink-0">
              {isAndroid ? (
                <Smartphone className="w-7 h-7 text-primary" />
              ) : (
                <Laptop className="w-7 h-7 text-primary" />
              )}
            </div>
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="px-2 py-0.5 rounded bg-primary/10 text-primary text-[10px] font-bold uppercase tracking-wider">
                  Live Screen Monitoring
                </span>
                <h1 className="text-2xl font-bold tracking-tight">{endpoint.hostname}</h1>
                <span className={cn("px-2 py-0.5 rounded text-[11px] font-bold border uppercase", badge.cls)}>
                  {badge.label}
                </span>
              </div>
              <p className="text-xs text-muted-foreground font-mono break-all">
                ID: {endpoint.endpointId} · OS: {endpoint.osVersion} · Agent v{endpoint.agentVersion}
              </p>
            </div>
          </div>

          <div
            className={cn(
              "px-4 py-2 rounded-xl border text-xs font-bold uppercase tracking-wider flex items-center gap-2",
              isMonitoring
                ? "bg-emerald-500/15 text-emerald-500 border-emerald-500/35"
                : "bg-muted text-muted-foreground border-border"
            )}
          >
            <Monitor className="w-4 h-4" />
            {isMonitoring ? "SESSION ACTIVE" : "MONITORING IDLE"}
          </div>
        </div>

        {/* Telegram Centralized Status (No per-endpoint prompt) */}
        <div
          className={cn(
            "p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs",
            hasTelegram
              ? "bg-emerald-500/5 border-emerald-500/25"
              : "bg-amber-500/10 border-amber-500/30"
          )}
        >
          <div className="flex items-center gap-2">
            <Send className={cn("w-4 h-4 shrink-0", hasTelegram ? "text-emerald-500" : "text-amber-500")} />
            {hasTelegram ? (
              <span>
                <strong>Telegram Integration Connected</strong> (Chat ••••{telegramCfg?.chatId.slice(-4)}). Periodic &amp; on-demand screenshots will deliver automatically while monitoring is active.
              </span>
            ) : (
              <span>
                <strong>Telegram Not Configured:</strong> Live Webapp screen streaming works independently, but Telegram screenshot delivery requires configuring Bot Token &amp; Chat ID once in Settings.
              </span>
            )}
          </div>
          <Button asChild size="sm" variant="outline" className="h-7 text-xs gap-1">
            <Link to="/dashboard/settings#telegram">
              <Settings className="w-3 h-3" />
              Settings → Telegram
            </Link>
          </Button>
        </div>

        {/* Controls Bar */}
        <div className="flex flex-wrap items-end justify-between gap-4 pt-1">
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1">
              <label htmlFor="mon-interval" className="text-xs font-medium text-muted-foreground">
                Telegram Screenshot Interval (sec)
              </label>
              <Input
                id="mon-interval"
                type="number"
                min={3}
                max={300}
                value={intervalSec}
                onChange={(e) => setIntervalSec(e.target.value)}
                className="h-9 w-36 font-mono text-xs"
              />
            </div>

            {!isMonitoring ? (
              <Button
                onClick={handleStart}
                disabled={busy !== null || Boolean(endpoint.revoked)}
                className="gap-1.5 bg-emerald-600 hover:bg-emerald-700 text-white"
              >
                <Play className="w-4 h-4" />
                START MONITORING
              </Button>
            ) : (
              <Button
                variant="destructive"
                onClick={handleStop}
                disabled={busy !== null}
                className="gap-1.5"
              >
                <Square className="w-4 h-4" />
                STOP MONITORING
              </Button>
            )}

            <Button
              variant="outline"
              onClick={handleCaptureNow}
              disabled={busy !== null || !isMonitoring || Boolean(endpoint.revoked)}
              className="gap-1.5"
            >
              <Camera className="w-4 h-4" />
              Capture Screenshot Now
            </Button>
          </div>

          <div className="text-xs font-mono text-muted-foreground space-y-0.5 text-right">
            <div>
              Telegram Status:{" "}
              <strong className="text-foreground uppercase">
                {monState?.telegramStatus || (hasTelegram ? "ready" : "unconfigured")}
              </strong>
            </div>
            <div>Delivered Count: {monState?.telegramDeliveredCount ?? 0}</div>
          </div>
        </div>

        {monState?.lastError && (
          <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/30 text-xs text-destructive flex items-center gap-2">
            <XCircle className="w-4 h-4 shrink-0" />
            <span>{monState.lastError}</span>
          </div>
        )}
      </div>

      {/* Live Stream + Telegram Capture Delivery Audit */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 glass-card rounded-2xl border border-border/70 p-5 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <h2 className="font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
              <Monitor className="w-4 h-4 text-primary" />
              Live Screen Stream
            </h2>
            {liveFrame && isMonitoring && (
              <span className="font-mono text-muted-foreground">
                {liveFrame.width}×{liveFrame.height} · Frame #{liveFrame.seq} ·{" "}
                {liveFrame.updatedAt.toLocaleTimeString()}
              </span>
            )}
          </div>

          <div className="rounded-xl bg-[#0B1120] border border-border/60 min-h-[380px] flex items-center justify-center overflow-hidden">
            {isMonitoring && liveFrame?.frameBase64 ? (
              <img
                src={`data:image/jpeg;base64,${liveFrame.frameBase64}`}
                alt={`Live screen of ${endpoint.hostname}`}
                className="max-h-[540px] w-auto object-contain"
              />
            ) : (
              <div className="text-center p-8 space-y-2 text-xs text-slate-400 max-w-md">
                {isMonitoring ? (
                  <>
                    <RefreshCw className="w-7 h-7 mx-auto animate-spin text-sky-400" />
                    <p className="font-semibold text-slate-200">
                      {isAndroid
                        ? "Waiting for user MediaProjection screen-sharing consent on Android..."
                        : "Starting interactive Windows desktop capture session..."}
                    </p>
                  </>
                ) : (
                  <>
                    <Monitor className="w-8 h-8 mx-auto opacity-40" />
                    <p className="font-semibold text-slate-200">Screen Monitoring Stopped</p>
                    <p>
                      Click <strong>START MONITORING</strong> above to view live frames and enable Telegram periodic/on-demand screenshots.
                    </p>
                  </>
                )}
              </div>
            )}
          </div>
        </div>

        <div className="lg:col-span-4 glass-card rounded-2xl border border-border/70 p-5 space-y-3">
          <h2 className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
            Telegram Screenshot Delivery ({captures.length})
          </h2>
          {captures.length === 0 ? (
            <div className="py-12 text-center text-xs text-muted-foreground">
              No screenshots captured in this session yet. Periodic &amp; on-demand captures appear here with real Telegram API confirmation.
            </div>
          ) : (
            <div className="space-y-2 max-h-[500px] overflow-y-auto pr-1">
              {captures.map((cap) => (
                <div
                  key={cap.id}
                  className="p-3 rounded-lg border border-border/50 bg-background/40 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold uppercase text-[11px]">
                      {cap.triggerType === "on_demand" ? "On-Demand" : "Periodic"}
                    </span>
                    <span
                      className={cn(
                        "px-2 py-0.5 rounded text-[10px] font-bold uppercase inline-flex items-center gap-1",
                        cap.telegramDeliveryState === "delivered"
                          ? "bg-success/15 text-success"
                          : cap.telegramDeliveryState === "retrying" ||
                              cap.telegramDeliveryState === "pending" ||
                              cap.telegramDeliveryState === "delivering"
                            ? "bg-amber-500/15 text-amber-500"
                            : "bg-destructive/15 text-destructive"
                      )}
                    >
                      {cap.telegramDeliveryState === "delivered" ? (
                        <CheckCircle2 className="w-3 h-3" />
                      ) : cap.telegramDeliveryState === "retrying" ||
                        cap.telegramDeliveryState === "pending" ? (
                        <Clock className="w-3 h-3" />
                      ) : (
                        <XCircle className="w-3 h-3" />
                      )}
                      {cap.telegramDeliveryState}
                    </span>
                  </div>
                  <div className="text-[10px] font-mono text-muted-foreground">
                    Captured: {cap.capturedAt.toLocaleTimeString()}
                    {cap.telegramMessageId ? ` · tg_msg=${cap.telegramMessageId}` : ""}
                    {cap.retryCount > 0 ? ` · retries=${cap.retryCount}` : ""}
                  </div>
                  {cap.errorMessage && (
                    <div className="text-[10px] text-destructive break-words">{cap.errorMessage}</div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default EndpointMonitorPage;
