import { useEffect, useState } from "react";
import {
  Palette,
  Save,
  Send,
  ArrowUp,
  ArrowDown,
  Lock,
  Monitor,
  Smartphone,
  Shield,
  KeyRound,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { useToast } from "@/hooks/use-toast";
import {
  createOrSaveNexPolicy,
  DEFAULT_NEX_RESTRICTIONS,
  deployNexPolicyToEndpoint,
  detectEndpointPlatform,
  NexAppRuleRecord,
  NexMode,
  NexSystemRestrictionsRecord,
  OwnerNexSecurityConfig,
  sha256HexWeb,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

export const NexDesignerPage = () => {
  const { user } = useAuth();
  const { selectedEndpoint } = useSelectedEndpoint();
  const { toast } = useToast();

  const [policyName, setPolicyName] = useState("Protected Kiosk Profile");
  const [description, setDescription] = useState(
    "Controlled workspace permitting only administrator-approved business applications."
  );
  const [targetMode, setTargetMode] = useState<NexMode>("protected");
  const [expirationMinutes, setExpirationMinutes] = useState(43200);
  const [rawRecoveryPin, setRawRecoveryPin] = useState("");
  const [restrictions, setRestrictions] = useState<NexSystemRestrictionsRecord>(
    DEFAULT_NEX_RESTRICTIONS
  );
  const [appRules, setAppRules] = useState<NexAppRuleRecord[]>([]);
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!user?.uid) return;
    return subscribeOwnerNexConfig(user.uid, setNexConfig);
  }, [user?.uid]);

  // Seed rules either from Apps page draft or selectedEndpoint discovered apps
  const endpointInstalledApps = selectedEndpoint?.installedApps;
  useEffect(() => {
    const seedRaw = sessionStorage.getItem("sentinel_nex_designer_seed");
    if (seedRaw) {
      try {
        const parsed = JSON.parse(seedRaw) as NexAppRuleRecord[];
        if (Array.isArray(parsed) && parsed.length > 0) {
          setAppRules(parsed);
          sessionStorage.removeItem("sentinel_nex_designer_seed");
          return;
        }
      } catch {
        // Ignore malformed draft seed
      }
    }
    if (endpointInstalledApps && endpointInstalledApps.length > 0) {
      setAppRules(
        endpointInstalledApps.slice(0, 60).map((a, idx) => ({
          packageId: a.packageId,
          name: a.name,
          executablePath: a.executablePath,
          category: a.category,
          visible: !a.isSystemApp && idx < 6,
          allowed: !a.isSystemApp && idx < 6,
          blocked: !a.isSystemApp && idx >= 6,
          order: idx,
          scheduleEnabled: false,
          scheduleDays: [1, 2, 3, 4, 5],
          scheduleStartHHmm: "08:00",
          scheduleEndHHmm: "18:00",
        }))
      );
    }
  }, [selectedEndpoint?.endpointId, endpointInstalledApps]);

  const platform = selectedEndpoint ? detectEndpointPlatform(selectedEndpoint) : "windows";
  const visibleApprovedApps = appRules
    .filter((a) => a.visible && a.allowed && !a.blocked)
    .sort((a, b) => a.order - b.order);

  const toggleRuleField = (pkgId: string, field: "visible" | "allowed" | "blocked") => {
    setAppRules((prev) =>
      prev.map((a) => {
        if (a.packageId !== pkgId) return a;
        if (field === "visible") return { ...a, visible: !a.visible };
        if (field === "allowed") {
          const nextAllowed = !a.allowed;
          return { ...a, allowed: nextAllowed, blocked: !nextAllowed };
        }
        const nextBlocked = !a.blocked;
        return {
          ...a,
          blocked: nextBlocked,
          allowed: !nextBlocked,
          visible: nextBlocked ? false : a.visible,
        };
      })
    );
  };

  const moveTile = (idx: number, dir: -1 | 1) => {
    setAppRules((prev) => {
      const next = [...prev];
      const swapIdx = idx + dir;
      if (swapIdx < 0 || swapIdx >= next.length) return prev;
      [next[idx], next[swapIdx]] = [next[swapIdx], next[idx]];
      return next.map((item, i) => ({ ...item, order: i }));
    });
  };

  const buildPinHash = async () =>
    rawRecoveryPin.trim().length >= 4 ? sha256HexWeb(rawRecoveryPin.trim()) : "";

  const handleSaveTemplate = async () => {
    if (!user?.uid) return;
    setBusy(true);
    try {
      const pinHash = await buildPinHash();
      const id = await createOrSaveNexPolicy(user.uid, {
        name: policyName,
        description,
        version: 1,
        targetPlatform: selectedEndpoint ? platform : "all",
        mode: targetMode,
        assignedEndpointIds: selectedEndpoint ? [selectedEndpoint.endpointId] : [],
        deviceGroup: "Managed Group",
        apps: appRules,
        restrictions,
        recoveryPinSha256: pinHash,
        expirationMinutes,
        active: true,
      });
      toast({
        title: "Policy Template Saved",
        description: `Saved '${policyName}' (${id.slice(0, 12)}) to Policy Center.`,
      });
    } catch (e) {
      toast({
        title: "Save Failed",
        description: e instanceof Error ? e.message : "Could not save policy.",
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleDeployNow = async () => {
    if (!user?.uid || !selectedEndpoint) {
      toast({
        title: "No Target Endpoint",
        description: "Select a Windows or Android endpoint above first.",
        variant: "destructive",
      });
      return;
    }
    setBusy(true);
    try {
      const pinHash = await buildPinHash();
      const policyId = await createOrSaveNexPolicy(user.uid, {
        name: policyName,
        description,
        version: (selectedEndpoint.nexState?.activePolicyVersion ?? 0) + 1,
        targetPlatform: platform,
        mode: targetMode,
        assignedEndpointIds: [selectedEndpoint.endpointId],
        deviceGroup: "Direct Deployment",
        apps: appRules,
        restrictions,
        recoveryPinSha256: pinHash,
        expirationMinutes,
        active: true,
      });
      const depId = await deployNexPolicyToEndpoint({
        ownerUid: user.uid,
        endpoint: selectedEndpoint,
        policyId,
        policyName,
        policyVersion: (selectedEndpoint.nexState?.activePolicyVersion ?? 0) + 1,
        mode: targetMode,
        apps: appRules,
        restrictions,
        recoveryPinSha256: pinHash,
        expirationMinutes,
        hmacSigningKeyHex: nexConfig?.hmacSigningKeyHex,
      });
      toast({
        title: "Signed Environment Deployed",
        description: `Sent '${targetMode.toUpperCase()}' configuration (${depId.slice(0, 12)}) to ${selectedEndpoint.hostname}. Waiting for device OS confirmation.`,
      });
    } catch (e) {
      toast({
        title: "Deploy Failed",
        description: e instanceof Error ? e.message : "Failed to deploy.",
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <NexHeader
        title="Protected Environment Designer"
        subtitle="Design the Sentinel Workspace UI, approved launcher tiles, OS blocklists, hardware/system restrictions, and Emergency Recovery PIN."
        rightSlot={
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" disabled={busy} onClick={handleSaveTemplate} className="gap-1.5">
              <Save className="w-4 h-4" />
              Save Policy
            </Button>
            <Button disabled={busy || !selectedEndpoint} onClick={handleDeployNow} className="gap-1.5">
              <Send className="w-4 h-4" />
              Sign &amp; Deploy Now
            </Button>
          </div>
        }
      />

      <EndpointSelectorBar contextLabel="Workspace Designer Target" />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Configuration & Rules */}
        <div className="xl:col-span-7 space-y-5">
          <div className="glass-card rounded-xl p-5 border border-border/60 space-y-4">
            <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
              <Palette className="w-4 h-4 text-primary" />
              Workspace Identity &amp; Security
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="text-xs font-medium">Policy Name</label>
                <Input
                  value={policyName}
                  onChange={(e) => setPolicyName(e.target.value)}
                  className="h-9 text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">Target Operating Mode</label>
                <div className="flex gap-2">
                  {(["protected", "normal"] as NexMode[]).map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setTargetMode(m)}
                      className={`flex-1 h-9 rounded-md border text-xs font-bold uppercase ${
                        targetMode === m
                          ? m === "protected"
                            ? "bg-warning/20 text-warning border-warning/40"
                            : "bg-success/20 text-success border-success/40"
                          : "bg-background text-muted-foreground border-border"
                      }`}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium">Kiosk Header Title</label>
                <Input
                  value={restrictions.kioskTitle}
                  onChange={(e) =>
                    setRestrictions((r) => ({ ...r, kioskTitle: e.target.value }))
                  }
                  className="h-9 text-xs"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs font-medium flex items-center gap-1">
                  <KeyRound className="w-3.5 h-3.5 text-primary" />
                  Local Emergency Recovery PIN (SHA-256 hashed)
                </label>
                <Input
                  type="password"
                  placeholder="Optional 4-12 digit PIN"
                  value={rawRecoveryPin}
                  onChange={(e) => setRawRecoveryPin(e.target.value)}
                  className="h-9 text-xs font-mono"
                />
              </div>
            </div>
            <div className="space-y-1">
              <label className="text-xs font-medium">Workspace Compliance Banner</label>
              <Input
                value={restrictions.bannerMessage}
                onChange={(e) =>
                  setRestrictions((r) => ({ ...r, bannerMessage: e.target.value }))
                }
                className="h-9 text-xs"
              />
            </div>
          </div>

          {/* OS & Device Restrictions */}
          <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
            <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
              <Shield className="w-4 h-4 text-primary" />
              OS &amp; Hardware Restrictions
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              {[
                { key: "disableTaskManager", label: "Disable Task Manager / Safe Boot" },
                { key: "disableControlPanel", label: "Restrict Control Panel / Wi-Fi Config" },
                { key: "disableRegistryTools", label: "Disable Registry Editor" },
                { key: "disableRunDialog", label: "Disable Win+R Run Dialog" },
                { key: "blockUsbStorage", label: "Block USB Mass Storage / File Transfer" },
                { key: "allowLocalRecovery", label: "Show Emergency Recovery Option" },
              ].map((item) => (
                <label
                  key={item.key}
                  className="flex items-center justify-between p-2.5 rounded-lg border border-border/50 bg-background/40 cursor-pointer"
                >
                  <span>{item.label}</span>
                  <Switch
                    checked={Boolean(
                      restrictions[item.key as keyof NexSystemRestrictionsRecord]
                    )}
                    onCheckedChange={(val) =>
                      setRestrictions((prev) => ({ ...prev, [item.key]: val }))
                    }
                  />
                </label>
              ))}
            </div>
          </div>

          {/* Application Visibility & Execution Rules */}
          <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground">
                Workspace App Rules ({appRules.length})
              </h2>
              <span className="text-[11px] text-muted-foreground">
                {visibleApprovedApps.length} visible ·{" "}
                {appRules.filter((a) => a.blocked).length} OS-blocked
              </span>
            </div>

            {appRules.length === 0 ? (
              <p className="text-xs text-muted-foreground py-4">
                No discovered applications loaded yet. Select an endpoint that has reported its app inventory.
              </p>
            ) : (
              <div className="max-h-96 overflow-y-auto space-y-1.5 pr-1">
                {appRules.map((app, idx) => (
                  <div
                    key={app.packageId}
                    className="flex items-center justify-between gap-2 p-2.5 rounded-lg border border-border/50 bg-background/40 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="font-semibold truncate">{app.name}</div>
                      <div className="text-[10px] font-mono text-muted-foreground truncate">
                        {app.packageId}
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 flex-shrink-0">
                      <button
                        type="button"
                        onClick={() => moveTile(idx, -1)}
                        className="p-1 rounded hover:bg-muted text-muted-foreground"
                        title="Move up"
                      >
                        <ArrowUp className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => moveTile(idx, 1)}
                        className="p-1 rounded hover:bg-muted text-muted-foreground"
                        title="Move down"
                      >
                        <ArrowDown className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => toggleRuleField(app.packageId, "visible")}
                        className={`px-2 py-0.5 rounded border text-[11px] ${
                          app.visible
                            ? "bg-primary/15 text-primary border-primary/30"
                            : "bg-muted text-muted-foreground border-border"
                        }`}
                      >
                        {app.visible ? "Visible" : "Hidden"}
                      </button>
                      <button
                        type="button"
                        onClick={() => toggleRuleField(app.packageId, "blocked")}
                        className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${
                          app.blocked
                            ? "bg-destructive/15 text-destructive border-destructive/30"
                            : "bg-success/15 text-success border-success/30"
                        }`}
                      >
                        {app.blocked ? "Blocked" : "Allowed"}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right: Live Sentinel Workspace Mockup Preview */}
        <div className="xl:col-span-5 space-y-4">
          <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3 sticky top-4">
            <div className="flex items-center justify-between text-xs">
              <span className="font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                {platform === "android" ? (
                  <Smartphone className="w-4 h-4 text-primary" />
                ) : (
                  <Monitor className="w-4 h-4 text-primary" />
                )}
                Live {platform === "android" ? "Android Kiosk" : "Windows Shell"} Preview
              </span>
              <span className="font-mono text-muted-foreground">
                TTL: {Math.round(expirationMinutes / 60)}h
              </span>
            </div>

            {/* Device Frame */}
            <div
              className={`rounded-xl bg-[#0B1120] text-[#E2E8F0] border-2 border-[#1E293B] p-4 flex flex-col justify-between shadow-lg ${
                platform === "android" ? "max-w-[320px] mx-auto min-h-[470px]" : "min-h-[340px]"
              }`}
            >
              <div className="space-y-3">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
                  <div>
                    <div className="text-xs font-bold text-sky-400 flex items-center gap-1.5">
                      <Lock className="w-3.5 h-3.5" />
                      {restrictions.kioskTitle || "Sentinel NEX Protected Workspace"}
                    </div>
                    <div className="text-[10px] text-slate-400">
                      {selectedEndpoint?.hostname || "Target Device"} · Protected Mode
                    </div>
                  </div>
                  <div className="text-[11px] font-mono text-slate-300">15:00</div>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-[11px] text-amber-300">
                  {restrictions.bannerMessage}
                </div>

                <div
                  className={`grid gap-2 ${
                    platform === "android" ? "grid-cols-2" : "grid-cols-3"
                  }`}
                >
                  {visibleApprovedApps.length === 0 ? (
                    <div className="col-span-full py-8 text-center text-[11px] text-slate-500 border border-dashed border-slate-800 rounded-lg">
                      No Visible + Allowed apps selected
                    </div>
                  ) : (
                    visibleApprovedApps.slice(0, 9).map((a) => (
                      <div
                        key={a.packageId}
                        className="p-2.5 rounded-lg bg-[#111827] border border-sky-500/30 flex flex-col justify-between min-h-[62px]"
                      >
                        <div className="text-[11px] font-semibold text-white truncate">
                          {a.name}
                        </div>
                        <div className="text-[9px] text-sky-400 uppercase font-mono">
                          {a.category}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {restrictions.allowLocalRecovery && (
                <div className="pt-3 mt-3 border-t border-slate-800 flex items-center justify-between text-[10px]">
                  <span className="text-slate-400">Protected Sandbox Active</span>
                  <span className="px-2 py-1 rounded border border-red-500/40 bg-red-950/60 text-red-300 font-semibold">
                    Admin Emergency Recovery
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default NexDesignerPage;
