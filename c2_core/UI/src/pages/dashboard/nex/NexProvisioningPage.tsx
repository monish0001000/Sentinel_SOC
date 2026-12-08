import { useEffect, useState } from "react";
import { KeyRound, RefreshCw, Send, Shield, Smartphone, Monitor, Copy } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import {
  generateRandomHex,
  OwnerNexSecurityConfig,
  provisionEndpointNexSigningKey,
  saveOwnerNexHmacKey,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

const ADB_DEVICE_OWNER_CMD =
  "adb shell dpm set-device-owner com.sentinelsoc.agent/.service.SentinelDeviceAdminReceiver";

export const NexProvisioningPage = () => {
  const { user } = useAuth();
  const { endpoints } = useSelectedEndpoint();
  const { toast } = useToast();

  const [config, setConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [keyInput, setKeyInput] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!user?.uid) return;
    return subscribeOwnerNexConfig(user.uid, (cfg) => {
      setConfig(cfg);
      if (cfg?.hmacSigningKeyHex) setKeyInput(cfg.hmacSigningKeyHex);
    });
  }, [user?.uid]);

  const handleSaveAndPushAll = async () => {
    if (!user?.uid) return;
    const clean = keyInput.trim();
    if (clean.length < 32) {
      toast({
        title: "Key Too Short",
        description: "Generate or enter at least a 32-character hex HMAC-SHA256 signing key.",
        variant: "destructive",
      });
      return;
    }

    setBusy(true);
    try {
      await saveOwnerNexHmacKey(user.uid, clean);
      let pushedCount = 0;
      for (const ep of endpoints) {
        await provisionEndpointNexSigningKey(user.uid, ep.endpointId, clean);
        pushedCount++;
      }
      toast({
        title: "HMAC Key Saved & Dispatched",
        description: `Stored private NEX key and queued 'configure_nex_key' to ${pushedCount} enrolled endpoint(s).`,
      });
    } catch (e) {
      toast({
        title: "Provisioning Failed",
        description: e instanceof Error ? e.message : "Could not save/push key.",
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };

  const copyAdbCmd = async () => {
    await navigator.clipboard.writeText(ADB_DEVICE_OWNER_CMD);
    toast({ title: "Copied ADB Command", description: ADB_DEVICE_OWNER_CMD });
  };

  return (
    <div className="space-y-6">
      <NexHeader
        title="Cryptographic Key Provisioning & OS Enrollment"
        subtitle="Manage owner HMAC-SHA256 policy verification keys and review honest Windows & Android Enterprise provisioning prerequisites."
      />

      {/* HMAC Signing Key Manager */}
      <div className="glass-card rounded-xl p-5 border border-border/60 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-bold flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-primary" />
              Policy Payload HMAC-SHA256 Signing Key
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              Stored privately in your owner-only settings document and pushed directly to enrolled agents so forged or modified policies are automatically rejected.
            </p>
          </div>
          {config?.hmacSigningKeyHex && (
            <span className="px-2.5 py-1 rounded-full bg-success/15 text-success text-[11px] font-bold">
              KEY ACTIVE
            </span>
          )}
        </div>

        <div className="flex flex-wrap gap-2">
          <Input
            type="password"
            value={keyInput}
            onChange={(e) => setKeyInput(e.target.value)}
            placeholder="64-hex-character 256-bit HMAC signing key"
            className="flex-1 min-w-[260px] h-9 font-mono text-xs"
          />
          <Button
            type="button"
            variant="outline"
            onClick={() => setKeyInput(generateRandomHex(32))}
            className="gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Generate 256-bit Key
          </Button>
          <Button disabled={busy} onClick={handleSaveAndPushAll} className="gap-1.5">
            <Send className="w-3.5 h-3.5" />
            Save &amp; Sync to All Endpoints ({endpoints.length})
          </Button>
        </div>
      </div>

      {/* Platform Provisioning Guides */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
          <div className="flex items-center gap-2 font-bold text-sm">
            <Monitor className="w-4 h-4 text-primary" />
            Windows 10 / 11 Edition Capabilities
          </div>
          <ul className="text-xs text-muted-foreground space-y-2 list-disc pl-4 leading-relaxed">
            <li>
              <strong className="text-foreground">Enterprise / Education:</strong> Full OS enforcement via Windows{" "}
              <code>AppLocker</code> XML policy + <code>AppIDSvc</code>, per-SID Explorer <code>DisallowRun</code> policies, TaskMgr/RegEdit/Run restrictions, optional <code>USBSTOR</code> disablement, and active Sentinel Service Process Guard.
            </li>
            <li>
              <strong className="text-foreground">Windows Pro:</strong> Enforces Registry GPOs, <code>DisallowRun</code> allowlist, hardware <code>USBSTOR</code> lock, and Sentinel Service active Process Guard terminating unauthorized processes every 2 seconds (plus AppLocker when <code>AppIDSvc</code> is running).
            </li>
            <li>
              <strong className="text-foreground">Windows Home:</strong> Applies Sentinel Protected Workspace shell, <code>DisallowRun</code> policies, and Sentinel Service Process Guard. Windows Home does not include AppLockerkernel enforcement and reports compliance honestly as <code>partial</code>.
            </li>
          </ul>
        </div>

        <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
          <div className="flex items-center gap-2 font-bold text-sm">
            <Smartphone className="w-4 h-4 text-primary" />
            Android Enterprise Device Owner vs Personal Mode
          </div>
          <ul className="text-xs text-muted-foreground space-y-2 list-disc pl-4 leading-relaxed">
            <li>
              <strong className="text-foreground">Device Owner (Full OS Kiosk):</strong> Unlocks Android <code>LockTask</code> mode, persistent managed Home Launcher (<code>SentinelNexLauncherActivity</code>), true non-destructive <code>setPackagesSuspended</code> app blocking, and <code>UserManager</code> restrictions.
            </li>
            <li>
              <strong className="text-foreground">ADB Provisioning (Fresh/Unconfigured Device):</strong> On a factory-reset or account-free test Android device with USB Debugging enabled:
            </li>
          </ul>
          <div className="p-2.5 rounded-lg bg-muted/60 border border-border flex items-center justify-between gap-2">
            <code className="text-[11px] font-mono break-all text-foreground">
              {ADB_DEVICE_OWNER_CMD}
            </code>
            <Button size="sm" variant="ghost" onClick={copyAdbCmd} className="flex-shrink-0">
              <Copy className="w-3.5 h-3.5" />
            </Button>
          </div>
          <p className="text-[11px] text-muted-foreground flex items-start gap-1.5">
            <Shield className="w-3.5 h-3.5 text-primary flex-shrink-0 mt-0.5" />
            <span>
              On standard personal devices without Device Owner provisioning, Sentinel NEX runs its Workspace launcher &amp; schedules honestly reporting <code>partial</code> OS enforcement status.
            </span>
          </p>
        </div>
      </div>
    </div>
  );
};

export default NexProvisioningPage;
