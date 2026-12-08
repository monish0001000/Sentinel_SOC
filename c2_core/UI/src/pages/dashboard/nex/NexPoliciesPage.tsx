import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  FileCheck2,
  Copy,
  Trash2,
  Send,
  RotateCcw,
  Plus,
  CheckCircle2,
  PauseCircle,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import {
  bumpAndUpdateNexPolicy,
  deleteNexPolicy,
  deployNexPolicyToEndpoint,
  detectEndpointPlatform,
  duplicateNexPolicy,
  NexPolicyTemplate,
  OwnerNexSecurityConfig,
  subscribeNexPolicies,
  subscribeOwnerNexConfig,
} from "@/lib/sentinelNexRepo";

export const NexPoliciesPage = () => {
  const { user } = useAuth();
  const { selectedEndpoint } = useSelectedEndpoint();
  const { toast } = useToast();
  const [policies, setPolicies] = useState<NexPolicyTemplate[]>([]);
  const [nexConfig, setNexConfig] = useState<OwnerNexSecurityConfig | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    const u1 = subscribeNexPolicies(user.uid, setPolicies);
    const u2 = subscribeOwnerNexConfig(user.uid, setNexConfig);
    return () => {
      u1();
      u2();
    };
  }, [user?.uid]);

  const handleDeploy = async (policy: NexPolicyTemplate, rollback = false) => {
    if (!user?.uid || !selectedEndpoint) {
      toast({
        title: "No Endpoint Selected",
        description: "Select a target device above before deploying.",
        variant: "destructive",
      });
      return;
    }
    const epPlat = detectEndpointPlatform(selectedEndpoint);
    if (policy.targetPlatform !== "all" && policy.targetPlatform !== epPlat) {
      toast({
        title: "Platform Mismatch",
        description: `Policy targets '${policy.targetPlatform}', whereas ${selectedEndpoint.hostname} runs '${epPlat}'.`,
        variant: "destructive",
      });
      return;
    }

    setBusyId(policy.id);
    try {
      const depId = await deployNexPolicyToEndpoint({
        ownerUid: user.uid,
        endpoint: selectedEndpoint,
        policyId: policy.id,
        policyName: policy.name,
        policyVersion: policy.version,
        rollbackAuthorized: rollback,
        mode: policy.mode,
        apps: policy.apps,
        restrictions: policy.restrictions,
        recoveryPinSha256: policy.recoveryPinSha256,
        expirationMinutes: policy.expirationMinutes,
        hmacSigningKeyHex: nexConfig?.hmacSigningKeyHex,
      });
      toast({
        title: rollback ? "Rollback Deployment Queued" : "Signed Policy Deployed",
        description: `Deployment ${depId.slice(0, 14)} queued for ${selectedEndpoint.hostname}. Status stays pending until the endpoint confirms OS enforcement.`,
      });
    } catch (e) {
      toast({
        title: "Deployment Error",
        description: e instanceof Error ? e.message : "Failed to deploy policy.",
        variant: "destructive",
      });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <NexHeader
        title="Central Policy Management Engine"
        subtitle="Versioned, SHA-256 + HMAC-SHA256 signed NEX policies with explicit anti-rollback protection and endpoint acknowledgement tracking."
        rightSlot={
          <Button asChild>
            <Link to="/dashboard/nex/designer" className="gap-1.5">
              <Plus className="w-4 h-4" />
              Create Policy in Designer
            </Link>
          </Button>
        }
      />

      <EndpointSelectorBar contextLabel="Target Deployment Device" />

      {policies.length === 0 ? (
        <div className="glass-card rounded-xl p-10 text-center space-y-3 border border-border/60">
          <FileCheck2 className="w-8 h-8 text-primary mx-auto opacity-80" />
          <div className="text-sm font-semibold">No NEX Policy Templates Created Yet</div>
          <p className="text-xs text-muted-foreground max-w-md mx-auto">
            Use the Environment Designer to configure approved applications, hidden/blocked rules, and OS restrictions, then save as a reusable policy template.
          </p>
          <Button asChild size="sm">
            <Link to="/dashboard/nex/designer">Open Environment Designer</Link>
          </Button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {policies.map((pol) => {
            const allowedCount = pol.apps.filter((a) => a.allowed && !a.blocked).length;
            const blockedCount = pol.apps.filter((a) => a.blocked || !a.allowed).length;
            return (
              <div
                key={pol.id}
                className="glass-card rounded-xl p-5 border border-border/60 flex flex-col justify-between gap-4"
              >
                <div className="space-y-2">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <h3 className="font-bold text-base text-foreground">{pol.name}</h3>
                        <span className="px-2 py-0.5 rounded bg-muted text-xs font-mono">
                          v{pol.version}
                        </span>
                      </div>
                      <p className="text-xs text-muted-foreground mt-0.5">
                        {pol.description || "No description"}
                      </p>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded-full text-[11px] font-bold uppercase ${
                        pol.mode === "protected"
                          ? "bg-warning/15 text-warning border border-warning/30"
                          : "bg-success/15 text-success border border-success/30"
                      }`}
                    >
                      {pol.mode} · {pol.targetPlatform}
                    </span>
                  </div>

                  <div className="grid grid-cols-3 gap-2 pt-2 text-xs">
                    <div className="p-2 rounded bg-muted/40">
                      <div className="text-[10px] text-muted-foreground uppercase">Approved Apps</div>
                      <div className="font-mono font-bold text-success">{allowedCount}</div>
                    </div>
                    <div className="p-2 rounded bg-muted/40">
                      <div className="text-[10px] text-muted-foreground uppercase">Blocked Apps</div>
                      <div className="font-mono font-bold text-destructive">{blockedCount}</div>
                    </div>
                    <div className="p-2 rounded bg-muted/40">
                      <div className="text-[10px] text-muted-foreground uppercase">Status</div>
                      <div className="font-mono font-bold">
                        {pol.active ? "Active" : "Paused"}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-border/50">
                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs"
                      onClick={() => user?.uid && duplicateNexPolicy(user.uid, pol)}
                    >
                      <Copy className="w-3.5 h-3.5 mr-1" /> Duplicate
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs"
                      onClick={() =>
                        user?.uid &&
                        bumpAndUpdateNexPolicy(user.uid, pol.id, { active: !pol.active })
                      }
                    >
                      {pol.active ? (
                        <>
                          <PauseCircle className="w-3.5 h-3.5 mr-1" /> Deactivate
                        </>
                      ) : (
                        <>
                          <CheckCircle2 className="w-3.5 h-3.5 mr-1" /> Activate
                        </>
                      )}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 text-xs text-destructive hover:text-destructive"
                      onClick={() => user?.uid && deleteNexPolicy(user.uid, pol)}
                    >
                      <Trash2 className="w-3.5 h-3.5 mr-1" /> Delete
                    </Button>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 text-xs"
                      disabled={busyId === pol.id || !selectedEndpoint}
                      onClick={() => handleDeploy(pol, true)}
                      title="Deploy with rollbackAuthorized=true"
                    >
                      <RotateCcw className="w-3 h-3 mr-1" /> Rollback
                    </Button>
                    <Button
                      size="sm"
                      className="h-7 text-xs"
                      disabled={busyId === pol.id || !selectedEndpoint || !pol.active}
                      onClick={() => handleDeploy(pol, false)}
                    >
                      <Send className="w-3 h-3 mr-1" /> Deploy
                    </Button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};

export default NexPoliciesPage;
