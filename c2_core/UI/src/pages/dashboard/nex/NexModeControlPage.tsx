import { useEffect, useState } from "react";
import { Lock, Unlock, ShieldAlert, Clock, CheckCircle2, XCircle } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import {
  DEFAULT_NEX_RESTRICTIONS,
  deployNexPolicyToEndpoint,
  NexComplianceAckRecord,
  NexDeploymentRecord,
  NexMode,
  NexPolicyTemplate,
  OwnerNexSecurityConfig,
  subscribeNexAcks,
  subscribeNexDeployments,
  subscribeNexPolicies,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

export const NexModeControlPage = () => {
  const { user } = useAuth();
  const { selectedEndpoint } = useSelectedEndpoint();
  const { toast } = useToast();

  const [policies, setPolicies] = useState<NexPolicyTemplate[]>([]);
  const [selectedPolicyId, setSelectedPolicyId] = useState<string>("");
  const [deployments, setDeployments] = useState<NexDeploymentRecord[]>([]);
  const [acks, setAcks] = useState<NexComplianceAckRecord[]>([]);
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [switching, setSwitching] = useState(false);

  useEffect(() => {
    if (!user?.uid) return;
    const u1 = subscribeNexPolicies(user.uid, (list) => {
      setPolicies(list);
      setSelectedPolicyId((cur) => cur || list[0]?.id || "");
    });
    const u2 = subscribeOwnerNexConfig(user.uid, setNexConfig);
    return () => {
      u1();
      u2();
    };
  }, [user?.uid]);

  useEffect(() => {
    if (!user?.uid || !selectedEndpoint?.endpointId) return;
    const u1 = subscribeNexDeployments(user.uid, selectedEndpoint.endpointId, setDeployments);
    const u2 = subscribeNexAcks(user.uid, selectedEndpoint.endpointId, setAcks);
    return () => {
      u1();
      u2();
    };
  }, [user?.uid, selectedEndpoint?.endpointId]);

  const handleModeSwitch = async (mode: NexMode) => {
    if (!user?.uid || !selectedEndpoint) return;
    setSwitching(true);
    try {
      const tpl = policies.find((p) => p.id === selectedPolicyId);
      const fallbackApps = (selectedEndpoint.installedApps || []).slice(0, 12).map((a, idx) => ({
        packageId: a.packageId,
        name: a.name,
        executablePath: a.executablePath,
        category: a.category,
        visible: idx < 4 && !a.isSystemApp,
        allowed: idx < 4 && !a.isSystemApp,
        blocked: idx >= 4 && !a.isSystemApp,
        order: idx,
        scheduleEnabled: false,
        scheduleDays: [1, 2, 3, 4, 5],
        scheduleStartHHmm: "08:00",
        scheduleEndHHmm: "18:00",
      }));

      const depId = await deployNexPolicyToEndpoint({
        ownerUid: user.uid,
        endpoint: selectedEndpoint,
        policyId: tpl?.id || `mode_switch_${mode}`,
        policyName: tpl?.name || `Remote ${mode.toUpperCase()} Transition`,
        policyVersion: (selectedEndpoint.nexState?.activePolicyVersion ?? 0) + 1,
        mode,
        apps: mode === "normal" ? [] : tpl?.apps.length ? tpl.apps : fallbackApps,
        restrictions: tpl?.restrictions || DEFAULT_NEX_RESTRICTIONS,
        recoveryPinSha256: tpl?.recoveryPinSha256 || "",
        expirationMinutes: tpl?.expirationMinutes || 43200,
        hmacSigningKeyHex: nexConfig?.hmacSigningKeyHex,
      });

      toast({
        title: `Dispatched ${mode.toUpperCase()} Mode Command`,
        description: `Signed deployment ${depId.slice(0, 12)} queued for ${selectedEndpoint.hostname}. Mode will reflect once the device reports OS enforcement.`,
      });
    } catch (e) {
      toast({
        title: "Mode Switch Failed",
        description: e instanceof Error ? e.message : "Could not dispatch mode switch.",
        variant: "destructive",
      });
    } finally {
      setSwitching(false);
    }
  };

  const currentMode = selectedEndpoint?.nexState?.mode || "normal";
  const latestAck = acks[0];

  return (
    <div className="space-y-6">
      <NexHeader
        title="Remote Operating Mode Control"
        subtitle="Remotely transition enrolled devices between Normal Mode and OS-enforced Protected Kiosk Mode with cryptographic verification."
      />

      <EndpointSelectorBar contextLabel="Mode Transition Controller" />

      {!selectedEndpoint ? (
        <div className="glass-card rounded-xl p-10 text-center text-xs text-muted-foreground border border-border/60">
          Select an endpoint above to control its operating environment.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left: Mode Switch Card */}
          <div className="lg:col-span-6 glass-card rounded-xl p-5 border border-border/60 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h2 className="text-lg font-bold">{selectedEndpoint.hostname}</h2>
                <p className="text-xs text-muted-foreground font-mono">
                  {selectedEndpoint.nexState?.capabilities?.windowsEdition ||
                    selectedEndpoint.osVersion}
                </p>
              </div>
              <span
                className={`px-3 py-1 rounded-full text-xs font-bold uppercase ${
                  currentMode === "protected"
                    ? "bg-warning/15 text-warning border border-warning/30"
                    : "bg-success/15 text-success border border-success/30"
                }`}
              >
                {currentMode} Mode Active
              </span>
            </div>

            <div className="p-3.5 rounded-lg bg-muted/40 border border-border/50 text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-muted-foreground">Enforcement Status:</span>
                <span className="font-mono font-bold text-foreground">
                  {selectedEndpoint.nexState?.enforcementStatus || "normal"}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">OS Mechanism:</span>
                <span className="font-mono text-foreground text-right max-w-[260px] truncate">
                  {selectedEndpoint.nexState?.enforcementMethod || "Normal Desktop/Launcher"}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Active Policy Version:</span>
                <span className="font-mono">
                  v{selectedEndpoint.nexState?.activePolicyVersion ?? 0}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-muted-foreground">Last Confirmed Transition:</span>
                <span className="font-mono">
                  {selectedEndpoint.nexState?.lastTransitionAt
                    ? selectedEndpoint.nexState.lastTransitionAt.toLocaleString()
                    : "Baseline"}
                </span>
              </div>
            </div>

            <div className="space-y-2">
              <label className="text-xs font-semibold text-foreground">
                Protected Policy Template
              </label>
              <select
                value={selectedPolicyId}
                onChange={(e) => setSelectedPolicyId(e.target.value)}
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-xs"
              >
                <option value="">
                  Quick Default (Top 4 visible user apps allowed, rest blocked)
                </option>
                {policies.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} (v{p.version} · {p.apps.filter((a) => a.allowed && !a.blocked).length}{" "}
                    allowed)
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <Button
                disabled={switching}
                onClick={() => handleModeSwitch("protected")}
                className="h-11 bg-amber-600 hover:bg-amber-700 text-white gap-2"
              >
                <Lock className="w-4 h-4" />
                Activate Protected Mode
              </Button>
              <Button
                disabled={switching}
                variant="outline"
                onClick={() => handleModeSwitch("normal")}
                className="h-11 border-emerald-500/40 text-emerald-500 hover:bg-emerald-500/10 gap-2"
              >
                <Unlock className="w-4 h-4" />
                Restore Normal Mode
              </Button>
            </div>

            {selectedEndpoint.computedStatus !== "online" && (
              <div className="flex items-start gap-2 text-[11px] text-amber-500 bg-amber-500/10 border border-amber-500/25 rounded-lg p-3">
                <Clock className="w-4 h-4 flex-shrink-0 mt-0.5" />
                <span>
                  Device is currently <strong>{selectedEndpoint.computedStatus}</strong>. Any mode switch dispatched now is persisted and will be enforced &amp; acknowledged automatically on reconnect.
                </span>
              </div>
            )}
          </div>

          {/* Right: Live Delivery & Compliance Timeline */}
          <div className="lg:col-span-6 glass-card rounded-xl p-5 border border-border/60 space-y-4">
            <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground">
              Endpoint Mode Transition Verification ({acks.length} Acks)
            </h2>

            {latestAck && (
              <div className="p-3.5 rounded-lg border border-border/60 bg-background/50 space-y-1.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-bold flex items-center gap-1.5">
                    {latestAck.state === "enforced" ? (
                      <CheckCircle2 className="w-4 h-4 text-success" />
                    ) : latestAck.state === "partial" ? (
                      <ShieldAlert className="w-4 h-4 text-warning" />
                    ) : (
                      <XCircle className="w-4 h-4 text-destructive" />
                    )}
                    Latest Ack: {latestAck.state.toUpperCase()} ({latestAck.mode.toUpperCase()})
                  </span>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {latestAck.acknowledgedAt.toLocaleTimeString()}
                  </span>
                </div>
                <p className="text-muted-foreground text-[11px]">{latestAck.message}</p>
                <div className="text-[10px] font-mono text-muted-foreground">
                  Method: {latestAck.enforcementMethod} · Allowed {latestAck.allowedAppCount} · Blocked{" "}
                  {latestAck.blockedAppCount}
                </div>
              </div>
            )}

            <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
              {deployments.length === 0 ? (
                <div className="text-xs text-muted-foreground py-6 text-center">
                  No NEX deployments dispatched to {selectedEndpoint.hostname} yet.
                </div>
              ) : (
                deployments.map((dep) => {
                  const matchingAck = acks.find((a) => a.deploymentId === dep.id);
                  return (
                    <div
                      key={dep.id}
                      className="p-3 rounded-lg border border-border/50 bg-background/30 text-xs flex items-start justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold">
                          → {dep.mode.toUpperCase()} (v{dep.policyVersion})
                        </div>
                        <div className="text-[10px] font-mono text-muted-foreground truncate">
                          {dep.id} · SHA {dep.payloadSha256.slice(0, 12)}…
                        </div>
                        {matchingAck?.message && (
                          <div className="text-[11px] text-muted-foreground mt-1">
                            {matchingAck.message}
                          </div>
                        )}
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase flex-shrink-0 ${
                          matchingAck?.state === "enforced"
                            ? "bg-success/15 text-success"
                            : matchingAck?.state === "partial"
                              ? "bg-warning/15 text-warning"
                              : matchingAck
                                ? "bg-destructive/15 text-destructive"
                                : "bg-muted text-muted-foreground"
                        }`}
                      >
                        {matchingAck ? matchingAck.state : "pending_delivery"}
                      </span>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default NexModeControlPage;
