import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Monitor,
  Smartphone,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  KeyRound,
  AppWindow,
  Power,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { createSafeFirewallPolicy } from "@/lib/sentinelFirebaseRepo";
import {
  detectEndpointPlatform,
  OwnerNexSecurityConfig,
  provisionEndpointNexSigningKey,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

const CapPill = ({ ok, label }: { ok?: boolean; label: string }) => (
  <span
    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium border ${
      ok
        ? "bg-success/10 text-success border-success/25"
        : "bg-muted/50 text-muted-foreground border-border/60"
    }`}
  >
    {ok ? <CheckCircle2 className="w-3 h-3" /> : <AlertCircle className="w-3 h-3 opacity-60" />}
    {label}
  </span>
);

export const NexDevicesPage = () => {
  const { user } = useAuth();
  const { endpoints, selectEndpoint } = useSelectedEndpoint();
  const { toast } = useToast();
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    return subscribeOwnerNexConfig(user.uid, setNexConfig);
  }, [user?.uid]);

  const handleSyncApps = async (epId: string, hostname: string) => {
    if (!user?.uid) return;
    setBusyId(epId);
    try {
      await createSafeFirewallPolicy({
        ownerUid: user.uid,
        endpointId: epId,
        action: "sync_now",
        reason: "Refresh NEX app inventory and mode compliance state",
        ttlMinutes: 15,
      });
      toast({
        title: "Sync Requested",
        description: `Sent live telemetry & inventory sync request to ${hostname}.`,
      });
    } catch (e) {
      toast({
        title: "Sync Failed",
        description: e instanceof Error ? e.message : "Could not dispatch sync.",
        variant: "destructive",
      });
    } finally {
      setBusyId(null);
    }
  };

  const handlePushHmacKey = async (epId: string, hostname: string) => {
    if (!user?.uid) return;
    if (!nexConfig?.hmacSigningKeyHex) {
      toast({
        title: "No Signing Key Configured",
        description: "Generate an HMAC key in Provisioning & Keys first.",
        variant: "destructive",
      });
      return;
    }
    setBusyId(epId);
    try {
      await provisionEndpointNexSigningKey(user.uid, epId, nexConfig.hmacSigningKeyHex);
      toast({
        title: "HMAC Key Dispatched",
        description: `Provisioned canonical HMAC signing key to ${hostname}.`,
      });
    } catch (e) {
      toast({
        title: "Key Dispatch Failed",
        description: e instanceof Error ? e.message : "Failed to push key.",
        variant: "destructive",
      });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <NexHeader
        title="Managed Devices & OS Capabilities"
        subtitle="Inspect platform edition, OS enforcement capabilities, active NEX mode, and cryptographic key binding for each enrolled endpoint."
      />

      {endpoints.length === 0 ? (
        <div className="glass-card rounded-xl p-10 text-center text-sm text-muted-foreground border border-border/60">
          No enrolled endpoints found. Visit{" "}
          <Link to="/dashboard/connect-endpoint" className="text-primary underline">
            Connect Endpoint
          </Link>{" "}
          to enroll a Windows or Android device.
        </div>
      ) : (
        <div className="space-y-4">
          {endpoints.map((ep) => {
            const plat = detectEndpointPlatform(ep);
            const cap = ep.nexState?.capabilities;
            const mode = ep.nexState?.mode || "normal";
            const status = ep.nexState?.enforcementStatus || "normal";

            return (
              <div
                key={ep.endpointId}
                className="glass-card rounded-xl p-5 border border-border/60 space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="flex items-start gap-3">
                    <div className="w-11 h-11 rounded-xl bg-primary/10 border border-primary/25 flex items-center justify-center flex-shrink-0">
                      {plat === "android" ? (
                        <Smartphone className="w-5 h-5 text-primary" />
                      ) : (
                        <Monitor className="w-5 h-5 text-primary" />
                      )}
                    </div>
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-base font-bold text-foreground">{ep.hostname}</h3>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] font-mono font-bold uppercase ${
                            ep.computedStatus === "online"
                              ? "bg-success/15 text-success"
                              : "bg-muted text-muted-foreground"
                          }`}
                        >
                          {ep.computedStatus}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] font-bold uppercase ${
                            mode === "protected"
                              ? "bg-warning/15 text-warning border border-warning/30"
                              : "bg-primary/10 text-primary border border-primary/25"
                          }`}
                        >
                          {mode} mode · {status}
                        </span>
                      </div>
                      <p className="text-xs text-muted-foreground mt-1 font-mono">
                        {cap?.windowsEdition || ep.osVersion} · Agent v{ep.agentVersion} · ID{" "}
                        {ep.endpointId.slice(0, 12)}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busyId === ep.endpointId}
                      onClick={() => handleSyncApps(ep.endpointId, ep.hostname)}
                      className="text-xs"
                    >
                      <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
                      Sync Now
                    </Button>
                    {nexConfig?.hmacSigningKeyHex && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busyId === ep.endpointId}
                        onClick={() => handlePushHmacKey(ep.endpointId, ep.hostname)}
                        className="text-xs"
                      >
                        <KeyRound className="w-3.5 h-3.5 mr-1.5" />
                        Sync HMAC Key
                      </Button>
                    )}
                    <Button
                      asChild
                      size="sm"
                      variant="outline"
                      onClick={() => selectEndpoint(ep.endpointId)}
                      className="text-xs"
                    >
                      <Link to="/dashboard/nex/apps">
                        <AppWindow className="w-3.5 h-3.5 mr-1.5" />
                        Apps ({ep.installedApps?.length ?? 0})
                      </Link>
                    </Button>
                    <Button
                      asChild
                      size="sm"
                      onClick={() => selectEndpoint(ep.endpointId)}
                      className="text-xs"
                    >
                      <Link to="/dashboard/nex/mode">
                        <Power className="w-3.5 h-3.5 mr-1.5" />
                        Mode Control
                      </Link>
                    </Button>
                  </div>
                </div>

                {/* OS Capabilities Matrix */}
                <div className="p-3.5 rounded-lg bg-muted/30 border border-border/50 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-foreground">
                      Detected Platform Tier:{" "}
                      <span className="font-mono text-primary">
                        {cap?.editionFamily || "Awaiting NEX telemetry"}
                      </span>
                    </span>
                    <span className="text-muted-foreground font-mono">
                      Active Policy: {ep.nexState?.activePolicyId || "None"} (v
                      {ep.nexState?.activePolicyVersion ?? 0})
                    </span>
                  </div>

                  {plat === "windows" ? (
                    <div className="flex flex-wrap gap-1.5">
                      <CapPill ok={cap?.isElevatedService} label="SYSTEM Elevation" />
                      <CapPill ok={cap?.registryPoliciesSupported} label="Registry/DisallowRun" />
                      <CapPill ok={cap?.processGuardSupported} label="Active Process Guard" />
                      <CapPill ok={cap?.appLockerSupported} label="AppLocker SKU" />
                      <CapPill ok={cap?.appIdSvcRunning} label="AppIDSvc Running" />
                      <CapPill ok={cap?.shellLauncherSupported} label="AssignedAccess/Shell" />
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      <CapPill ok={cap?.isDeviceAdmin} label="Device Admin" />
                      <CapPill ok={cap?.isDeviceOwner} label="Device Owner (Enterprise)" />
                      <CapPill ok={cap?.lockTaskPermitted} label="Lock Task Mode" />
                      <CapPill ok={cap?.packageSuspensionSupported} label="Package Suspension" />
                      <CapPill ok={cap?.persistentHomeSupported} label="Persistent Home" />
                    </div>
                  )}

                  <p className="text-[11px] text-muted-foreground leading-relaxed">
                    {cap?.summaryNote ||
                      "Run Sync Now or wait for the next agent heartbeat to receive hardware & OS enforcement capability telemetry."}
                  </p>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default NexDevicesPage;
