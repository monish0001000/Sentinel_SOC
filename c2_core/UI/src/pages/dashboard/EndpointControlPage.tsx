import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Laptop,
  Smartphone,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  RefreshCw,
  CheckCircle2,
  XCircle,
  Clock,
  Search,
  Eye,
  EyeOff,
  Lock,
  Unlock,
  KeyRound,
  Info,
  Download,
  SlidersHorizontal,
  ChevronLeft,
  ChevronRight,
  Send,
  Monitor,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { isFirebaseConfigured } from "@/lib/firebase";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import {
  createSafeFirewallPolicy,
  EndpointComputedStatus,
  NexInstalledAppRecord,
} from "@/lib/sentinelFirebaseRepo";
import {
  AgentReleaseManifest,
  compareSemver,
  DEFAULT_NEX_RESTRICTIONS,
  deployNexPolicyToEndpoint,
  detectEndpointPlatform,
  EndpointInventorySnapshot,
  NexAppRuleRecord,
  NexComplianceAckRecord,
  NexDeploymentRecord,
  NexMode,
  OwnerNexSecurityConfig,
  sha256HexWeb,
  subscribeEndpointInventory,
  subscribeNexAcks,
  subscribeNexDeployments,
  subscribeOwnerNexConfig,
  subscribeReleaseManifests,
} from "@/lib/sentinelNexRepo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useToast } from "@/hooks/use-toast";

const STATUS_BADGE: Record<EndpointComputedStatus, { label: string; cls: string }> = {
  enrolled: { label: "ENROLLED", cls: "bg-primary/15 text-primary border-primary/30" },
  online: { label: "ONLINE", cls: "bg-success/15 text-success border-success/30" },
  stale: { label: "STALE", cls: "bg-warning/15 text-warning border-warning/30" },
  offline: { label: "OFFLINE", cls: "bg-muted text-muted-foreground border-border" },
  revoked: { label: "PAUSED / REVOKED", cls: "bg-warning/15 text-warning border-warning/40" },
  error: { label: "ERROR", cls: "bg-destructive/15 text-destructive border-destructive/30" },
};

interface AppVisibilitySelection {
  visible: boolean;
  allowed: boolean;
  blocked: boolean;
}

const PAGE_SIZE = 24;

export const EndpointControlPage = () => {
  const { endpointId } = useParams<{ endpointId: string }>();
  const { user } = useAuth();
  const { toast } = useToast();
  const { endpoints, selectEndpoint } = useSelectedEndpoint();

  const endpoint = useMemo(
    () => endpoints.find((e) => e.endpointId === endpointId) || null,
    [endpoints, endpointId]
  );

  const [inventory, setInventory] = useState<EndpointInventorySnapshot>({
    apps: [],
    inventoryHash: "",
    updatedAt: null,
  });
  const [deployments, setDeployments] = useState<NexDeploymentRecord[]>([]);
  const [acks, setAcks] = useState<NexComplianceAckRecord[]>([]);
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [releases, setReleases] = useState<{
    windows: AgentReleaseManifest | null;
    android: AgentReleaseManifest | null;
  }>({ windows: null, android: null });

  const [selections, setSelections] = useState<Record<string, AppVisibilitySelection>>({});
  const [searchQuery, setSearchQuery] = useState("");
  const [hideSystemApps, setHideSystemApps] = useState(true);
  const [onlyWorkspaceApps, setOnlyWorkspaceApps] = useState(false);
  const [page, setPage] = useState(1);
  const [recoveryPin, setRecoveryPin] = useState("");
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const ownerUid = user?.uid;

  useEffect(() => {
    if (endpointId) selectEndpoint(endpointId);
  }, [endpointId, selectEndpoint]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid || !endpointId) return;
    const u1 = subscribeEndpointInventory(ownerUid, endpointId, setInventory);
    const u2 = subscribeNexDeployments(ownerUid, endpointId, setDeployments);
    const u3 = subscribeNexAcks(ownerUid, endpointId, setAcks);
    const u4 = subscribeOwnerNexConfig(ownerUid, setNexConfig);
    const u5 = subscribeReleaseManifests(setReleases);
    return () => {
      u1();
      u2();
      u3();
      u4();
      u5();
    };
  }, [ownerUid, endpointId]);

  const discoveredApps: NexInstalledAppRecord[] = useMemo(() => {
    if (inventory.apps.length > 0) return inventory.apps;
    return endpoint?.installedApps || [];
  }, [inventory.apps, endpoint?.installedApps]);

  // Seed initial selections cleanly from the last applied Protected deployment if present
  const latestProtectedDeployment = useMemo(
    () => deployments.find((d) => d.mode === "protected") || null,
    [deployments]
  );

  const latestProtectedCanonical = latestProtectedDeployment?.canonicalPayload;
  useEffect(() => {
    if (!latestProtectedCanonical) return;
    try {
      const parsed = JSON.parse(latestProtectedCanonical) as {
        apps?: NexAppRuleRecord[];
      };
      if (Array.isArray(parsed.apps) && parsed.apps.length > 0) {
        const seeded: Record<string, AppVisibilitySelection> = {};
        parsed.apps.forEach((a) => {
          seeded[a.packageId] = {
            visible: Boolean(a.visible),
            allowed: Boolean(a.allowed) && !a.blocked,
            blocked: Boolean(a.blocked),
          };
        });
        setSelections((prev) => (Object.keys(prev).length === 0 ? seeded : prev));
      }
    } catch {
      // Ignore malformed JSON
    }
  }, [latestProtectedDeployment?.id, latestProtectedCanonical]);

  const platform = endpoint ? detectEndpointPlatform(endpoint) : "windows";
  const isAndroid = platform === "android";

  const getRule = useCallback(
    (app: NexInstalledAppRecord): AppVisibilitySelection => {
      if (selections[app.packageId]) return selections[app.packageId];
      return { visible: false, allowed: true, blocked: false };
    },
    [selections]
  );

  const setAppVisibility = (app: NexInstalledAppRecord, showInWorkspace: boolean) => {
    setSelections((prev) => {
      const cur = prev[app.packageId] || { visible: false, allowed: true, blocked: false };
      return {
        ...prev,
        [app.packageId]: {
          ...cur,
          visible: showInWorkspace,
          allowed: showInWorkspace ? true : cur.allowed,
          blocked: showInWorkspace ? false : cur.blocked,
        },
      };
    });
  };

  const toggleOsExecutionBlock = (app: NexInstalledAppRecord) => {
    setSelections((prev) => {
      const cur = prev[app.packageId] || { visible: false, allowed: true, blocked: false };
      const nextBlocked = !cur.blocked;
      return {
        ...prev,
        [app.packageId]: {
          visible: nextBlocked ? false : cur.visible,
          allowed: !nextBlocked,
          blocked: nextBlocked,
        },
      };
    });
  };

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return discoveredApps.filter((a) => {
      if (hideSystemApps && a.isSystemApp) return false;
      const r = getRule(a);
      if (onlyWorkspaceApps && !r.visible) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.packageId.toLowerCase().includes(q) ||
        a.category.toLowerCase().includes(q)
      );
    });
  }, [discoveredApps, hideSystemApps, onlyWorkspaceApps, searchQuery, getRule]);

  const totalPages = Math.max(1, Math.ceil(filteredApps.length / PAGE_SIZE));
  const clampedPage = Math.min(page, totalPages);
  const pagedApps = useMemo(
    () => filteredApps.slice((clampedPage - 1) * PAGE_SIZE, clampedPage * PAGE_SIZE),
    [filteredApps, clampedPage]
  );

  const visibleCount = useMemo(
    () => discoveredApps.filter((a) => getRule(a).visible).length,
    [discoveredApps, getRule]
  );

  const buildAppRulesPayload = (): NexAppRuleRecord[] => {
    return discoveredApps.map((app, idx) => {
      const sel = getRule(app);
      // In Protected Mode, anything hidden from Protected Workspace that isn't marked explicitly Allowed
      // or explicitly marked OS-Blocked follows the admin's strict selection.
      return {
        packageId: app.packageId,
        name: app.name,
        executablePath: app.executablePath,
        category: app.category,
        visible: sel.visible,
        allowed: sel.visible || (!sel.blocked && app.isSystemApp),
        blocked: sel.blocked || (!sel.visible && !app.isSystemApp && !isAndroid),
        order: idx,
        scheduleEnabled: false,
        scheduleDays: [0, 1, 2, 3, 4, 5, 6],
        scheduleStartHHmm: "00:00",
        scheduleEndHHmm: "23:59",
      };
    });
  };

  const handleModeSwitch = async (mode: NexMode) => {
    if (!ownerUid || !endpoint) return;
    if (mode === "protected" && discoveredApps.length > 0 && visibleCount === 0) {
      toast({
        title: "Select at least 1 Workspace Application",
        description:
          "Toggle 'Show in Protected' on one or more applications below before enabling Protected Mode.",
        variant: "destructive",
      });
      return;
    }

    setBusyAction(mode);
    try {
      const pinSha =
        recoveryPin.trim().length >= 4 ? await sha256HexWeb(recoveryPin.trim()) : "";
      const nextVer = Math.max(
        endpoint.nexState?.activePolicyVersion ?? 0,
        deployments[0]?.policyVersion ?? 0
      ) + 1;

      const depId = await deployNexPolicyToEndpoint({
        ownerUid,
        endpoint,
        policyId: `ctrl_${endpoint.endpointId.slice(0, 8)}_${mode}`,
        policyName:
          mode === "protected"
            ? `${endpoint.hostname} Protected Environment`
            : `${endpoint.hostname} Unprotected Environment`,
        policyVersion: nextVer,
        mode,
        apps: mode === "normal" ? [] : buildAppRulesPayload(),
        restrictions: {
          ...DEFAULT_NEX_RESTRICTIONS,
          kioskTitle: `Sentinel NEX · ${endpoint.hostname}`,
          bannerMessage:
            mode === "protected"
              ? `Controlled Protected Environment on ${endpoint.hostname}. Only approved applications are visible.`
              : "Unprotected normal environment restored.",
          allowLocalRecovery: true,
        },
        recoveryPinSha256: pinSha,
        expirationMinutes: 43200,
        hmacSigningKeyHex: nexConfig?.hmacSigningKeyHex,
      });

      toast({
        title:
          mode === "protected"
            ? "Protected Environment Command Sent"
            : "Unprotected Environment Command Sent",
        description: `Command ${depId.slice(0, 12)} queued for ${endpoint.hostname}. Status will update once the endpoint confirms.`,
      });
    } catch (err) {
      toast({
        title: "Environment Switch Failed",
        description: err instanceof Error ? err.message : "Could not deploy NEX policy.",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handleRefreshInventory = async () => {
    if (!ownerUid || !endpoint) return;
    setBusyAction("refresh_inventory");
    try {
      await createSafeFirewallPolicy({
        ownerUid,
        endpointId: endpoint.endpointId,
        action: "refresh_inventory",
        reason: "Administrator requested fresh installed applications inventory scan",
        ttlMinutes: 15,
      });
      toast({
        title: "Inventory Refresh Requested",
        description: `Sent live app discovery command to ${endpoint.hostname}.`,
      });
    } catch (err) {
      toast({
        title: "Refresh Failed",
        description: err instanceof Error ? err.message : "Could not request inventory refresh.",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePushUpdate = async () => {
    if (!ownerUid || !endpoint || !targetRelease) return;
    setBusyAction("update_agent");
    try {
      await createSafeFirewallPolicy({
        ownerUid,
        endpointId: endpoint.endpointId,
        action: "update_agent",
        ruleName: `Update Agent to v${targetRelease.version}`,
        targetPaths: [targetRelease.downloadUrl, targetRelease.sha256, targetRelease.version],
        reason: `Administrator initiated verified update to v${targetRelease.version}`,
        ttlMinutes: 60,
      });
      toast({
        title: "Agent Update Triggered",
        description: `${endpoint.hostname} received update instructions for v${targetRelease.version}. Waiting for device version confirmation.`,
      });
    } catch (err) {
      toast({
        title: "Update Trigger Failed",
        description: err instanceof Error ? err.message : "Could not trigger update.",
        variant: "destructive",
      });
    } finally {
      setBusyAction(null);
    }
  };

  const latestDeployment = deployments[0] || null;
  const latestAckForDeployment = latestDeployment
    ? acks.find((a) => a.deploymentId === latestDeployment.id) || null
    : null;
  const isPendingCommand = Boolean(latestDeployment && !latestAckForDeployment);

  const [nowMs, setNowMs] = useState(() => Date.now());
  useEffect(() => {
    if (!isPendingCommand) return;
    const t = setInterval(() => setNowMs(Date.now()), 5000);
    return () => clearInterval(t);
  }, [isPendingCommand]);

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

  const badge = STATUS_BADGE[endpoint.computedStatus] || STATUS_BADGE.offline;
  const currentMode = endpoint.nexState?.mode === "protected" ? "protected" : "normal";
  const requestedMode = latestDeployment?.mode || currentMode;

  const pendingElapsedSec =
    isPendingCommand && latestDeployment
      ? Math.max(0, Math.floor((nowMs - latestDeployment.createdAt.getTime()) / 1000))
      : 0;
  const isLegacyPreNexAgent = compareSemver(endpoint.agentVersion, "1.4.0") < 0;
  const isTimedOut = isPendingCommand && pendingElapsedSec >= 45;

  const targetRelease = isAndroid ? releases.android : releases.windows;
  const hasNewerRelease =
    targetRelease && compareSemver(targetRelease.version, endpoint.agentVersion) > 0;
  const updateState = endpoint.updateStatus?.updateState;

  return (
    <div className="space-y-6">
      {/* Breadcrumb Navigation */}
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
        <div className="flex flex-wrap gap-2">
          <Button asChild size="sm" variant="default" className="gap-1.5 font-bold">
            <Link to={`/dashboard/endpoints/${endpoint.endpointId}/monitor`}>
              <Monitor className="w-3.5 h-3.5" />
              MONITOR
            </Link>
          </Button>
          <Button asChild variant="outline" size="sm" className="gap-1.5">
            <Link to="/dashboard/releases">
              <Download className="w-3.5 h-3.5" />
              Releases &amp; Updates
            </Link>
          </Button>
        </div>
      </div>

      {/* Exact Endpoint Identity Banner */}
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
                  Sentinel NEX · Device Control
                </span>
                <h1 className="text-2xl font-bold tracking-tight">{endpoint.hostname}</h1>
                <span className={cn("px-2 py-0.5 rounded text-[11px] font-bold border uppercase", badge.cls)}>
                  {badge.label}
                </span>
              </div>
              <div className="text-xs text-muted-foreground font-mono break-all">
                Endpoint ID: {endpoint.endpointId} · OS: {endpoint.osVersion} · Installed Agent v
                {endpoint.agentVersion}
              </div>
              <div className="text-xs text-muted-foreground">
                Last Successful Sync:{" "}
                {endpoint.lastSeenAt ? endpoint.lastSeenAt.toLocaleString() : "Awaiting sync"}
              </div>
            </div>
          </div>

          <div
            className={cn(
              "px-4 py-2 rounded-xl border text-xs font-bold uppercase tracking-wider flex items-center gap-2",
              currentMode === "protected"
                ? "bg-amber-500/15 text-amber-500 border-amber-500/35"
                : "bg-emerald-500/15 text-emerald-500 border-emerald-500/35"
            )}
          >
            {currentMode === "protected" ? (
              <>
                <Lock className="w-4 h-4" />
                Current Environment: PROTECTED
              </>
            ) : (
              <>
                <Unlock className="w-4 h-4" />
                Current Environment: UNPROTECTED
              </>
            )}
          </div>
        </div>

        {/* Update Notification Banner when newer release is published */}
        {(hasNewerRelease || updateState === "update_available") && targetRelease && (
          <div className="p-3.5 rounded-xl border border-primary/35 bg-primary/10 flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs space-y-0.5">
              <div className="font-bold text-primary flex items-center gap-1.5">
                <Download className="w-4 h-4" />
                UPDATE AVAILABLE — Installed v{endpoint.agentVersion} → Available v{targetRelease.version}
              </div>
              <div className="text-muted-foreground">
                {targetRelease.fileName} ({targetRelease.fileSizeLabel}) · Status:{" "}
                <strong className="text-foreground">{updateState || "update_available"}</strong>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button asChild size="sm" variant="outline" className="h-8 text-xs">
                <a href={targetRelease.downloadUrl} target="_blank" rel="noreferrer">
                  Download Installer
                </a>
              </Button>
              {!isAndroid && (
                <Button
                  size="sm"
                  className="h-8 text-xs gap-1.5"
                  disabled={busyAction === "update_agent" || endpoint.revoked}
                  onClick={handlePushUpdate}
                >
                  <Send className="w-3.5 h-3.5" />
                  Install Update Now
                </Button>
              )}
            </div>
          </div>
        )}

        {/* Primary Simple Two-Button Environment Control */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
          <button
            type="button"
            disabled={busyAction !== null || Boolean(endpoint.revoked)}
            onClick={() => handleModeSwitch("protected")}
            className={cn(
              "p-5 rounded-2xl border-2 text-left transition-all flex items-start justify-between gap-3",
              currentMode === "protected"
                ? "border-amber-500 bg-amber-500/10 shadow-sm"
                : "border-border/70 bg-background/40 hover:border-amber-500/50 hover:bg-amber-500/5"
            )}
          >
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-base font-bold text-foreground">
                <ShieldCheck className="w-5 h-5 text-amber-500" />
                PROTECTED
              </div>
              <p className="text-xs text-muted-foreground">
                {isAndroid
                  ? "Launches the Sentinel NEX custom Android Home screen showing only approved apps on this personal device."
                  : "Activates the Sentinel NEX Protected Windows Desktop and enforces approved application rules."}
              </p>
            </div>
            {busyAction === "protected" ? (
              <RefreshCw className="w-4 h-4 animate-spin text-amber-500 shrink-0 mt-1" />
            ) : currentMode === "protected" ? (
              <span className="px-2 py-0.5 rounded bg-amber-500 text-white text-[10px] font-bold uppercase shrink-0">
                Active
              </span>
            ) : null}
          </button>

          <button
            type="button"
            disabled={busyAction !== null || Boolean(endpoint.revoked)}
            onClick={() => handleModeSwitch("normal")}
            className={cn(
              "p-5 rounded-2xl border-2 text-left transition-all flex items-start justify-between gap-3",
              currentMode === "normal"
                ? "border-emerald-500 bg-emerald-500/10 shadow-sm"
                : "border-border/70 bg-background/40 hover:border-emerald-500/50 hover:bg-emerald-500/5"
            )}
          >
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-base font-bold text-foreground">
                <ShieldOff className="w-5 h-5 text-emerald-500" />
                UNPROTECTED
              </div>
              <p className="text-xs text-muted-foreground">
                {isAndroid
                  ? "Restores normal Android home launcher while keeping Sentinel EDR monitoring and telemetry connected."
                  : "Restores normal Windows desktop experience while keeping Sentinel EDR monitoring and telemetry connected."}
              </p>
            </div>
            {busyAction === "normal" ? (
              <RefreshCw className="w-4 h-4 animate-spin text-emerald-500 shrink-0 mt-1" />
            ) : currentMode === "normal" ? (
              <span className="px-2 py-0.5 rounded bg-emerald-500 text-white text-[10px] font-bold uppercase shrink-0">
                Active
              </span>
            ) : null}
          </button>
        </div>

        {/* Real-Time Synchronization & Acknowledgement Status Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-3 p-3.5 rounded-xl bg-muted/40 border border-border/50 text-xs">
          <div>
            <div className="text-[10px] uppercase text-muted-foreground">Current Mode</div>
            <div className="font-bold mt-0.5 uppercase">
              {currentMode === "protected" ? "PROTECTED" : "UNPROTECTED"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted-foreground">Requested Mode</div>
            <div className="font-bold mt-0.5 uppercase">
              {requestedMode === "protected" ? "PROTECTED" : "UNPROTECTED"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted-foreground">Command Status</div>
            <div className="font-semibold mt-0.5 flex items-center gap-1">
              {isPendingCommand ? (
                <>
                  <Clock className="w-3.5 h-3.5 text-amber-500" />
                  <span>
                    {endpoint.computedStatus !== "online"
                      ? "Queued (Offline)"
                      : isTimedOut
                        ? `Timed out (${pendingElapsedSec}s)`
                        : `Waiting (${pendingElapsedSec}s)`}
                  </span>
                </>
              ) : latestAckForDeployment ? (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5 text-success" />
                  <span>Verified</span>
                </>
              ) : (
                <span>Idle</span>
              )}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted-foreground">Endpoint Ack</div>
            <div className="font-mono font-bold mt-0.5 uppercase">
              {latestAckForDeployment?.state || endpoint.nexState?.enforcementStatus || "normal"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted-foreground">Last Applied Policy</div>
            <div className="font-mono mt-0.5 truncate">
              {endpoint.nexState?.activePolicyVersion
                ? `v${endpoint.nexState.activePolicyVersion}`
                : "Baseline"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase text-muted-foreground">Sync Status</div>
            <div className="font-mono mt-0.5">
              {endpoint.syncState || "synced"} · {endpoint.pendingQueueCount ?? 0} queued
            </div>
          </div>
        </div>

        {/* Timeout / Legacy Agent Diagnostic Banner */}
        {isPendingCommand && (isTimedOut || isLegacyPreNexAgent) && (
          <div className="p-3.5 rounded-xl border border-amber-500/40 bg-amber-500/10 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <div className="font-bold text-foreground">
                  {isLegacyPreNexAgent
                    ? `Agent v${endpoint.agentVersion} does not support NEX Mode Control`
                    : endpoint.computedStatus !== "online"
                      ? `Endpoint is ${endpoint.computedStatus} — command queued until device reconnects`
                      : `No acknowledgement received after ${pendingElapsedSec}s`}
                </div>
                <div className="text-muted-foreground">
                  {isLegacyPreNexAgent
                    ? "Install Sentinel Agent v1.4.1+ on this device (Releases & Updates) to enable PROTECTED/UNPROTECTED switching."
                    : "Ensure the Sentinel agent service/foreground notification is running on the device, or trigger a manual sync."}
                </div>
              </div>
            </div>
            <div className="flex gap-2">
              {isLegacyPreNexAgent ? (
                <Button asChild size="sm" variant="outline" className="h-7 text-xs">
                  <Link to="/dashboard/releases">Update Agent</Link>
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs gap-1"
                  onClick={() =>
                    void createSafeFirewallPolicy({
                      ownerUid: ownerUid!,
                      endpointId: endpoint.endpointId,
                      action: "sync_now",
                      reason: "Retry NEX mode confirmation sync",
                      ttlMinutes: 15,
                    })
                  }
                >
                  <RefreshCw className="w-3 h-3" />
                  Retry Sync
                </Button>
              )}
            </div>
          </div>
        )}

        {/* Honest Capability & Recovery Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-border/50 text-xs">
          <div className="flex items-start gap-2 text-muted-foreground max-w-2xl">
            <Info className="w-4 h-4 text-primary shrink-0 mt-0.5" />
            <span>
              {endpoint.nexState?.complianceDetail ||
                endpoint.nexState?.capabilities?.summaryNote ||
                (isAndroid
                  ? "Personal Android compatible: no factory reset required. Hiding apps from the Protected Launcher does not remove personal phone data."
                  : "Windows edition capability tier reported cleanly once the agent completes its sync.")}
            </span>
          </div>

          <div className="flex items-center gap-2">
            <KeyRound className="w-3.5 h-3.5 text-muted-foreground" />
            <Input
              type="password"
              value={recoveryPin}
              onChange={(e) => setRecoveryPin(e.target.value)}
              placeholder="Optional Recovery PIN"
              className="h-8 w-44 text-xs font-mono"
            />
          </div>
        </div>
      </div>

      {/* Endpoint Application Inventory & Workspace Visibility Manager */}
      <div className="glass-card rounded-2xl border border-border/70 p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-bold flex items-center gap-2">
              <SlidersHorizontal className="w-5 h-5 text-primary" />
              Installed Applications ({discoveredApps.length})
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              Choose which real applications from <strong>{endpoint.hostname}</strong> appear in the{" "}
              <strong>PROTECTED</strong> launcher. Currently{" "}
              <strong className="text-primary">{visibleCount}</strong> selected for Protected Workspace.
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={busyAction === "refresh_inventory" || Boolean(endpoint.revoked)}
              onClick={handleRefreshInventory}
              className="gap-1.5"
            >
              <RefreshCw
                className={cn("w-3.5 h-3.5", busyAction === "refresh_inventory" && "animate-spin")}
              />
              Refresh Inventory
            </Button>
            <Button
              size="sm"
              disabled={busyAction !== null || discoveredApps.length === 0 || Boolean(endpoint.revoked)}
              onClick={() => handleModeSwitch("protected")}
              className="gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Apply Selections in Protected Mode
            </Button>
          </div>
        </div>

        {/* Search & Filter Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl bg-muted/30 border border-border/50">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-muted-foreground absolute left-3 top-2.5" />
            <Input
              placeholder="Search installed app name, package ID, or category..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setPage(1);
              }}
              className="pl-9 h-9 text-xs"
            />
          </div>

          <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
            <Switch
              checked={onlyWorkspaceApps}
              onCheckedChange={(v) => {
                setOnlyWorkspaceApps(v);
                setPage(1);
              }}
            />
            <span>Workspace Only ({visibleCount})</span>
          </label>

          <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
            <Switch
              checked={hideSystemApps}
              onCheckedChange={(v) => {
                setHideSystemApps(v);
                setPage(1);
              }}
            />
            <span>Hide System Apps</span>
          </label>
        </div>

        {/* Honest Platform Notice */}
        <div className="p-3 rounded-lg border border-border/60 bg-background/50 text-xs text-muted-foreground flex items-start gap-2">
          <Shield className="w-4 h-4 text-primary shrink-0 mt-0.5" />
          <span>
            {isAndroid ? (
              <>
                <strong className="text-foreground">Personal Android Visibility Notice:</strong> Showing or hiding apps controls your Sentinel NEX custom Android launcher grid without modifying personal data or requiring factory reset. Hiding an icon does not uninstall the app or prevent opening it via system Settings/other launchers unless Device Owner mode is explicitly provisioned.
              </>
            ) : (
              <>
                <strong className="text-foreground">Windows Visibility vs OS Restriction:</strong> Hiding removes an app tile from Sentinel NEX Desktop; setting Execution Policy to <em>OS Block</em> engages Windows AppLocker / DisallowRun / Active Service Process Guard based on the host Windows edition. Excluded apps are never uninstalled.
              </>
            )}
          </span>
        </div>

        {/* Discovered Apps Grid / Table */}
        {discoveredApps.length === 0 ? (
          <div className="p-10 text-center text-xs text-muted-foreground border border-dashed border-border rounded-xl space-y-2">
            <p className="font-semibold text-foreground">
              No installed applications synced yet for {endpoint.hostname}.
            </p>
            <p>
              Click <strong>Refresh Inventory</strong> above or ensure agent v1.4.0+ is running on the device.
            </p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto rounded-xl border border-border/60">
              <table className="w-full text-left text-xs">
                <thead className="bg-muted/40 border-b border-border/60 text-[11px] uppercase text-muted-foreground">
                  <tr>
                    <th className="py-3 px-4">Application</th>
                    <th className="py-3 px-4">Platform</th>
                    <th className="py-3 px-4">Launchable</th>
                    <th className="py-3 px-4">Protected Workspace</th>
                    {!isAndroid && <th className="py-3 px-4">OS Execution</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/50">
                  {pagedApps.map((app) => {
                    const rule = getRule(app);
                    const canLaunch = app.launchable !== false;
                    return (
                      <tr key={app.packageId} className="hover:bg-muted/20">
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-3">
                            {app.iconBase64 ? (
                              <img
                                src={`data:image/png;base64,${app.iconBase64}`}
                                alt={app.name}
                                className="w-8 h-8 rounded-lg object-contain bg-muted/40 p-0.5 shrink-0"
                                loading="lazy"
                              />
                            ) : (
                              <div className="w-8 h-8 rounded-lg bg-primary/10 text-primary flex items-center justify-center font-bold text-xs shrink-0">
                                {app.name.slice(0, 2).toUpperCase()}
                              </div>
                            )}
                            <div className="min-w-0">
                              <div className="font-semibold text-foreground truncate max-w-[260px]">
                                {app.name}
                              </div>
                              <div className="text-[11px] font-mono text-muted-foreground truncate max-w-[280px]">
                                {app.packageId} {app.version ? `· v${app.version}` : ""}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-[11px] uppercase text-muted-foreground">
                          {app.platform || platform}
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={cn(
                              "px-2 py-0.5 rounded text-[10px] font-semibold",
                              canLaunch
                                ? "bg-success/15 text-success"
                                : "bg-muted text-muted-foreground"
                            )}
                          >
                            {canLaunch ? "Launch Ready" : "Metadata Only"}
                          </span>
                        </td>
                        <td className="py-3 px-4">
                          <button
                            type="button"
                            onClick={() => setAppVisibility(app, !rule.visible)}
                            className={cn(
                              "inline-flex items-center gap-1.5 px-3 py-1 rounded-md border text-[11px] font-semibold transition-colors",
                              rule.visible
                                ? "bg-primary text-primary-foreground border-primary"
                                : "bg-muted/50 text-muted-foreground border-border hover:text-foreground"
                            )}
                          >
                            {rule.visible ? (
                              <>
                                <Eye className="w-3.5 h-3.5" />
                                Shown in Protected
                              </>
                            ) : (
                              <>
                                <EyeOff className="w-3.5 h-3.5" />
                                Hidden
                              </>
                            )}
                          </button>
                        </td>
                        {!isAndroid && (
                          <td className="py-3 px-4">
                            <button
                              type="button"
                              onClick={() => toggleOsExecutionBlock(app)}
                              className={cn(
                                "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-semibold",
                                rule.blocked
                                  ? "bg-destructive/15 text-destructive border-destructive/30"
                                  : "bg-success/15 text-success border-success/30"
                              )}
                            >
                              {rule.blocked ? (
                                <>
                                  <XCircle className="w-3.5 h-3.5" />
                                  OS Blocked
                                </>
                              ) : (
                                <>
                                  <CheckCircle2 className="w-3.5 h-3.5" />
                                  Allowed
                                </>
                              )}
                            </button>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {totalPages > 1 && (
              <div className="flex items-center justify-between text-xs text-muted-foreground pt-1">
                <span>
                  Page {clampedPage} of {totalPages} ({filteredApps.length} matching apps)
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={clampedPage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="h-7 px-2"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={clampedPage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="h-7 px-2"
                  >
                    <ChevronRight className="w-3.5 h-3.5" />
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </div>

      {/* Recent Command & Acknowledgement Log */}
      <div className="glass-card rounded-2xl border border-border/70 p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold uppercase tracking-wider text-muted-foreground">
            Recent Control Acknowledgements ({acks.length})
          </h3>
          <Link to="/dashboard/nex/compliance" className="text-xs text-primary hover:underline">
            Full compliance &amp; keys →
          </Link>
        </div>

        {acks.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No environment transitions acknowledged yet for {endpoint.hostname}.
          </p>
        ) : (
          <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
            {acks.slice(0, 8).map((a) => (
              <div
                key={a.id}
                className="p-3 rounded-lg border border-border/50 bg-background/40 text-xs flex flex-wrap items-center justify-between gap-2"
              >
                <div className="space-y-0.5">
                  <div className="font-semibold">
                    {a.mode === "protected" ? "PROTECTED" : "UNPROTECTED"} (v{a.policyVersion}) —{" "}
                    <span className="font-mono uppercase">{a.state}</span>
                  </div>
                  <div className="text-[11px] text-muted-foreground">{a.message}</div>
                </div>
                <span className="text-[10px] font-mono text-muted-foreground">
                  {a.acknowledgedAt.toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default EndpointControlPage;
