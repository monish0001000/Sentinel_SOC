import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ShieldCheck,
  Monitor,
  Smartphone,
  Power,
  Lock,
  Unlock,
  KeyRound,
  AlertTriangle,
  ArrowRight,
  AppWindow,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { Button } from "@/components/ui/button";
import {
  detectEndpointPlatform,
  NexPolicyTemplate,
  OwnerNexSecurityConfig,
  subscribeNexPolicies,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

export const NexOverviewPage = () => {
  const { user } = useAuth();
  const { endpoints, selectEndpoint } = useSelectedEndpoint();
  const [policies, setPolicies] = useState<NexPolicyTemplate[]>([]);
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    const unsub1 = subscribeNexPolicies(user.uid, setPolicies);
    const unsub2 = subscribeOwnerNexConfig(user.uid, setNexConfig);
    return () => {
      unsub1();
      unsub2();
    };
  }, [user?.uid]);

  const protectedCount = endpoints.filter((e) => e.nexState?.mode === "protected").length;
  const normalCount = endpoints.length - protectedCount;
  const partialOrFailedCount = endpoints.filter((e) =>
    ["partial", "rejected", "failed", "expired"].includes(e.nexState?.enforcementStatus || "")
  ).length;
  const totalDiscoveredApps = endpoints.reduce(
    (sum, e) => sum + (e.installedApps?.length || 0),
    0
  );

  return (
    <div className="space-y-6">
      <NexHeader
        title="Sentinel NEX Control Overview"
        subtitle="Unified Normal / Protected operating environment management across Windows & Android endpoints."
        rightSlot={
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm" variant="outline">
              <Link to="/dashboard/nex/designer" className="gap-1.5">
                Environment Designer
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
            </Button>
            <Button asChild size="sm">
              <Link to="/dashboard/nex/mode" className="gap-1.5">
                <Power className="w-3.5 h-3.5" />
                Remote Mode Control
              </Link>
            </Button>
          </div>
        }
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card rounded-xl p-4 border border-border/60">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Managed Endpoints</span>
            <Monitor className="w-4 h-4 text-primary" />
          </div>
          <div className="text-2xl font-bold mt-2 font-mono">{endpoints.length}</div>
          <p className="text-[11px] text-muted-foreground mt-1">
            {endpoints.filter((e) => detectEndpointPlatform(e) === "windows").length} Windows ·{" "}
            {endpoints.filter((e) => detectEndpointPlatform(e) === "android").length} Android
          </p>
        </div>

        <div className="glass-card rounded-xl p-4 border border-border/60">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Protected Mode Active</span>
            <Lock className="w-4 h-4 text-warning" />
          </div>
          <div className="text-2xl font-bold mt-2 font-mono text-warning">{protectedCount}</div>
          <p className="text-[11px] text-muted-foreground mt-1">
            {normalCount} device(s) running Normal Mode
          </p>
        </div>

        <div className="glass-card rounded-xl p-4 border border-border/60">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Signed Policy Templates</span>
            <ShieldCheck className="w-4 h-4 text-success" />
          </div>
          <div className="text-2xl font-bold mt-2 font-mono">{policies.length}</div>
          <p className="text-[11px] text-muted-foreground mt-1">
            {totalDiscoveredApps} discovered applications cataloged
          </p>
        </div>

        <div className="glass-card rounded-xl p-4 border border-border/60">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Signing & Compliance</span>
            <KeyRound className="w-4 h-4 text-primary" />
          </div>
          <div className="text-sm font-bold mt-2">
            {nexConfig?.hmacSigningKeyHex ? (
              <span className="text-success">HMAC-SHA256 Key Active</span>
            ) : (
              <span className="text-amber-500">SHA-256 Digest Only</span>
            )}
          </div>
          <p className="text-[11px] text-muted-foreground mt-1">
            {partialOrFailedCount > 0 ? (
              <span className="text-warning">{partialOrFailedCount} partial/degraded enforcement</span>
            ) : (
              "No reported enforcement errors"
            )}
          </p>
        </div>
      </div>

      {/* Cryptographic signing nudge if key not configured */}
      {!nexConfig?.hmacSigningKeyHex && (
        <div className="glass-card rounded-xl p-4 border border-amber-500/30 bg-amber-500/5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-500 mt-0.5 flex-shrink-0" />
            <div>
              <h3 className="text-sm font-semibold text-foreground">
                Provision a Workspace HMAC-SHA256 Signing Key
              </h3>
              <p className="text-xs text-muted-foreground mt-0.5">
                Deployments are currently SHA-256 integrity hashed. Generate an owner HMAC signing key in Provisioning &amp; Keys to cryptographically authenticate every Windows &amp; Android mode switch.
              </p>
            </div>
          </div>
          <Button asChild size="sm" variant="outline">
            <Link to="/dashboard/nex/provisioning">Configure Signing Key</Link>
          </Button>
        </div>
      )}

      {/* Enrolled Device Modes Table */}
      <div className="glass-card rounded-xl p-5 border border-border/60 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold">Live Endpoint Operating Environments</h2>
            <p className="text-xs text-muted-foreground">
              Real-time state reported by enrolled Windows agents and Android NEX modules.
            </p>
          </div>
          <Link to="/dashboard/nex/devices" className="text-xs text-primary hover:underline">
            View capability matrix →
          </Link>
        </div>

        {endpoints.length === 0 ? (
          <div className="text-center py-8 text-xs text-muted-foreground border border-dashed border-border rounded-lg">
            No endpoints enrolled yet. Enroll a Windows or Android device from{" "}
            <Link to="/dashboard/connect-endpoint" className="text-primary underline">
              Connect Endpoint
            </Link>
            .
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {endpoints.map((ep) => {
              const plat = detectEndpointPlatform(ep);
              const isProtected = ep.nexState?.mode === "protected";
              const status = ep.nexState?.enforcementStatus || "normal";
              return (
                <div
                  key={ep.endpointId}
                  className="p-4 rounded-xl border border-border/60 bg-background/40 flex flex-col justify-between gap-3"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <div className="w-9 h-9 rounded-lg bg-primary/10 flex items-center justify-center flex-shrink-0">
                        {plat === "android" ? (
                          <Smartphone className="w-4 h-4 text-primary" />
                        ) : (
                          <Monitor className="w-4 h-4 text-primary" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="font-semibold text-sm truncate">{ep.hostname}</div>
                        <div className="text-[11px] text-muted-foreground font-mono truncate">
                          {ep.nexState?.capabilities?.editionFamily || plat} · {ep.osVersion}
                        </div>
                      </div>
                    </div>

                    <span
                      className={`px-2 py-0.5 rounded-full text-[11px] font-bold uppercase ${
                        isProtected
                          ? "bg-warning/15 text-warning border border-warning/30"
                          : "bg-success/15 text-success border border-success/30"
                      }`}
                    >
                      {isProtected ? (
                        <span className="inline-flex items-center gap-1">
                          <Lock className="w-3 h-3" /> PROTECTED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1">
                          <Unlock className="w-3 h-3" /> NORMAL
                        </span>
                      )}
                    </span>
                  </div>

                  <div className="text-xs text-muted-foreground space-y-1">
                    <div className="flex items-center justify-between">
                      <span>Enforcement State:</span>
                      <span className="font-mono text-foreground font-semibold">{status}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span>Active Policy:</span>
                      <span className="font-mono text-foreground">
                        {ep.nexState?.activePolicyVersion
                          ? `v${ep.nexState.activePolicyVersion}`
                          : "Baseline"}
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span>Discovered Apps:</span>
                      <span className="font-mono text-foreground">
                        {ep.installedApps?.length ?? 0}
                      </span>
                    </div>
                    {ep.nexState?.complianceDetail && (
                      <p className="text-[11px] pt-1 border-t border-border/40 text-muted-foreground line-clamp-2">
                        {ep.nexState.complianceDetail}
                      </p>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-2 pt-1">
                    <Button
                      asChild
                      size="sm"
                      variant="outline"
                      onClick={() => selectEndpoint(ep.endpointId)}
                      className="text-xs h-7"
                    >
                      <Link to="/dashboard/nex/apps">
                        <AppWindow className="w-3 h-3 mr-1" />
                        Apps ({ep.installedApps?.length ?? 0})
                      </Link>
                    </Button>
                    <Button
                      asChild
                      size="sm"
                      onClick={() => selectEndpoint(ep.endpointId)}
                      className="text-xs h-7"
                    >
                      <Link to="/dashboard/nex/mode">
                        <Power className="w-3 h-3 mr-1" />
                        Switch Mode
                      </Link>
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

export default NexOverviewPage;
