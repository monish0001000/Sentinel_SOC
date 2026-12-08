import { useEffect, useState } from "react";
import { Clock, Save, Send } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import {
  bumpAndUpdateNexPolicy,
  deployNexPolicyToEndpoint,
  NexAppRuleRecord,
  NexPolicyTemplate,
  OwnerNexSecurityConfig,
  subscribeNexPolicies,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

const DAY_LABELS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export const NexSchedulesPage = () => {
  const { user } = useAuth();
  const { selectedEndpoint } = useSelectedEndpoint();
  const { toast } = useToast();

  const [policies, setPolicies] = useState<NexPolicyTemplate[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [apps, setApps] = useState<NexAppRuleRecord[]>([]);
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!user?.uid) return;
    const u1 = subscribeNexPolicies(user.uid, (list) => {
      setPolicies(list);
      setSelectedId((cur) => cur || list[0]?.id || "");
    });
    const u2 = subscribeOwnerNexConfig(user.uid, setNexConfig);
    return () => {
      u1();
      u2();
    };
  }, [user?.uid]);

  const activePolicy = policies.find((p) => p.id === selectedId);

  useEffect(() => {
    if (activePolicy) setApps(activePolicy.apps);
  }, [activePolicy]);

  const updateApp = (pkgId: string, patch: Partial<NexAppRuleRecord>) => {
    setApps((prev) => prev.map((a) => (a.packageId === pkgId ? { ...a, ...patch } : a)));
  };

  const toggleDay = (pkgId: string, day: number) => {
    setApps((prev) =>
      prev.map((a) => {
        if (a.packageId !== pkgId) return a;
        const has = a.scheduleDays.includes(day);
        return {
          ...a,
          scheduleDays: has
            ? a.scheduleDays.filter((d) => d !== day)
            : [...a.scheduleDays, day].sort(),
        };
      })
    );
  };

  const handleSaveAndDeploy = async (deployNow: boolean) => {
    if (!user?.uid || !activePolicy) return;
    setSaving(true);
    try {
      const nextVersion = activePolicy.version + 1;
      await bumpAndUpdateNexPolicy(user.uid, activePolicy.id, {
        apps,
        version: nextVersion,
      });
      if (deployNow && selectedEndpoint) {
        await deployNexPolicyToEndpoint({
          ownerUid: user.uid,
          endpoint: selectedEndpoint,
          policyId: activePolicy.id,
          policyName: activePolicy.name,
          policyVersion: nextVersion,
          mode: activePolicy.mode,
          apps,
          restrictions: activePolicy.restrictions,
          recoveryPinSha256: activePolicy.recoveryPinSha256,
          expirationMinutes: activePolicy.expirationMinutes,
          hmacSigningKeyHex: nexConfig?.hmacSigningKeyHex,
        });
      }
      toast({
        title: deployNow ? "Schedule Saved & Deployed" : "Schedule Rules Updated",
        description: `Updated policy '${activePolicy.name}' to v${nextVersion}.`,
      });
    } catch (e) {
      toast({
        title: "Schedule Save Error",
        description: e instanceof Error ? e.message : "Could not save schedule.",
        variant: "destructive",
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <NexHeader
        title="Application Access Schedules"
        subtitle="Configure weekday and time-of-day access windows evaluated directly by Windows & Android NEX agents."
        rightSlot={
          activePolicy && (
            <div className="flex gap-2">
              <Button
                variant="outline"
                disabled={saving}
                onClick={() => handleSaveAndDeploy(false)}
                className="gap-1.5"
              >
                <Save className="w-4 h-4" /> Save Schedules
              </Button>
              <Button
                disabled={saving || !selectedEndpoint}
                onClick={() => handleSaveAndDeploy(true)}
                className="gap-1.5"
              >
                <Send className="w-4 h-4" /> Save &amp; Deploy
              </Button>
            </div>
          )
        }
      />

      <EndpointSelectorBar contextLabel="Schedule Deployment Target" />

      <div className="glass-card rounded-xl p-5 border border-border/60 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Clock className="w-4 h-4 text-primary" />
            <span>Select NEX Policy Template:</span>
          </div>
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="h-9 min-w-[260px] rounded-md border border-input bg-background px-3 text-xs"
          >
            {policies.length === 0 ? (
              <option value="">No policies yet — create one in Environment Designer</option>
            ) : (
              policies.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} (v{p.version})
                </option>
              ))
            )}
          </select>
        </div>

        {apps.length === 0 ? (
          <div className="py-8 text-center text-xs text-muted-foreground">
            Select a policy with application rules to configure time-window schedules.
          </div>
        ) : (
          <div className="space-y-2.5">
            {apps.map((app) => (
              <div
                key={app.packageId}
                className="p-3.5 rounded-lg border border-border/50 bg-background/40 flex flex-wrap items-center justify-between gap-4 text-xs"
              >
                <div className="min-w-[180px]">
                  <div className="font-semibold">{app.name}</div>
                  <div className="text-[10px] font-mono text-muted-foreground">{app.packageId}</div>
                </div>

                <label className="flex items-center gap-2 cursor-pointer">
                  <Switch
                    checked={app.scheduleEnabled}
                    onCheckedChange={(v) => updateApp(app.packageId, { scheduleEnabled: v })}
                  />
                  <span>Schedule Active</span>
                </label>

                <div className="flex items-center gap-1">
                  {DAY_LABELS.map((lbl, dayIdx) => {
                    const active = app.scheduleDays.includes(dayIdx);
                    return (
                      <button
                        key={lbl}
                        type="button"
                        disabled={!app.scheduleEnabled}
                        onClick={() => toggleDay(app.packageId, dayIdx)}
                        className={`px-2 py-1 rounded text-[10px] font-bold border ${
                          !app.scheduleEnabled
                            ? "opacity-40 bg-muted border-border"
                            : active
                              ? "bg-primary text-primary-foreground border-primary"
                              : "bg-background text-muted-foreground border-border"
                        }`}
                      >
                        {lbl}
                      </button>
                    );
                  })}
                </div>

                <div className="flex items-center gap-1.5 font-mono">
                  <Input
                    type="time"
                    disabled={!app.scheduleEnabled}
                    value={app.scheduleStartHHmm}
                    onChange={(e) =>
                      updateApp(app.packageId, { scheduleStartHHmm: e.target.value })
                    }
                    className="h-8 w-28 text-xs"
                  />
                  <span>→</span>
                  <Input
                    type="time"
                    disabled={!app.scheduleEnabled}
                    value={app.scheduleEndHHmm}
                    onChange={(e) => updateApp(app.packageId, { scheduleEndHHmm: e.target.value })}
                    className="h-8 w-28 text-xs"
                  />
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};

export default NexSchedulesPage;
