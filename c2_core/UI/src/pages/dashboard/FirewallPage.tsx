import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Lock,
  Shield,
  ShieldCheck,
  ShieldAlert,
  Ban,
  Unlock,
  RefreshCw,
  Server,
  ArrowRight,
  CheckCircle2,
  Clock,
  ShieldBan,
  Network,
  FileCode2,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  createSafeFirewallPolicy,
  DesiredFirewallPolicyRecord,
  EndpointPolicyAction,
  FirewallPolicyAck,
  subscribeEndpointPolicies,
  subscribePolicyAcks,
} from "@/lib/sentinelFirebaseRepo";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { useToast } from "@/hooks/use-toast";
import { cn } from "@/lib/utils";

const FirewallPage = () => {
  const { user } = useAuth();
  const { toast } = useToast();
  const { endpoints, selectedEndpoint } = useSelectedEndpoint();

  const [policies, setPolicies] = useState<DesiredFirewallPolicyRecord[]>([]);
  const [acks, setAcks] = useState<FirewallPolicyAck[]>([]);

  const [ruleTab, setRuleTab] = useState<"ip" | "port" | "app">("ip");
  const [direction, setDirection] = useState<"Outbound" | "Inbound" | "Both">("Outbound");
  const [targetIp, setTargetIp] = useState("");
  const [targetPort, setTargetPort] = useState("");
  const [portProtocol, setPortProtocol] = useState<"TCP" | "UDP">("TCP");
  const [programPath, setProgramPath] = useState("");
  const [reason, setReason] = useState("");
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!isFirebaseConfigured || !user?.uid || !selectedEndpoint) {
      setPolicies([]);
      setAcks([]);
      return;
    }
    const unsubPol = subscribeEndpointPolicies(user.uid, selectedEndpoint.endpointId, setPolicies);
    const unsubAck = subscribePolicyAcks(user.uid, selectedEndpoint.endpointId, setAcks);
    return () => {
      unsubPol();
      unsubAck();
    };
  }, [user?.uid, selectedEndpoint]);

  const queuePolicy = async (
    action: EndpointPolicyAction,
    overrides?: {
      targetIp?: string;
      targetPort?: number;
      protocol?: "TCP" | "UDP" | "ANY";
      programPath?: string;
      profileName?: "domain" | "private" | "public" | "all";
      direction?: "Inbound" | "Outbound" | "Both";
      reason?: string;
    }
  ) => {
    if (!user?.uid || !selectedEndpoint) return;

    const ipVal = (overrides?.targetIp ?? targetIp).trim();
    const portVal = overrides?.targetPort ?? (targetPort.trim() ? Number(targetPort.trim()) : undefined);
    const appVal = (overrides?.programPath ?? programPath).trim();

    if ((action === "block_ip" || action === "unblock_ip") && !ipVal) {
      toast({ title: "Validation error", description: "Target public IPv4/IPv6 or CIDR is required.", variant: "destructive" });
      return;
    }
    if ((action === "block_port" || action === "unblock_port") && (!portVal || !Number.isInteger(portVal) || portVal < 1 || portVal > 65535)) {
      toast({ title: "Validation error", description: "Port must be an integer between 1 and 65535.", variant: "destructive" });
      return;
    }
    if ((action === "block_app" || action === "unblock_app") && !appVal.toLowerCase().endsWith(".exe")) {
      toast({ title: "Validation error", description: "Provide a full rooted Windows executable path ending in .exe.", variant: "destructive" });
      return;
    }

    setSubmitting(true);
    try {
      const policyId = await createSafeFirewallPolicy({
        ownerUid: user.uid,
        endpointId: selectedEndpoint.endpointId,
        action,
        targetIp: action === "block_ip" || action === "unblock_ip" ? ipVal : undefined,
        targetPort: action === "block_port" || action === "unblock_port" ? portVal : undefined,
        protocol: action === "block_port" || action === "unblock_port" ? (overrides?.protocol ?? portProtocol) : undefined,
        programPath: action === "block_app" || action === "unblock_app" ? appVal : undefined,
        profileName: overrides?.profileName,
        direction: overrides?.direction ?? direction,
        reason: overrides?.reason || reason.trim() || `${action} issued from Enterprise Firewall Console`,
        ttlMinutes,
      });
      toast({
        title: "Enterprise Policy Queued",
        description: `Policy ${action.toUpperCase()} (${policyId.slice(0, 14)}) queued for ${selectedEndpoint.hostname}.`,
      });
      if (!overrides) {
        setTargetIp("");
        setTargetPort("");
        setProgramPath("");
        setReason("");
      }
    } catch (err: unknown) {
      toast({
        title: "Policy creation failed",
        description: err instanceof Error ? err.message : "Permission error",
        variant: "destructive",
      });
    } finally {
      setSubmitting(false);
    }
  };

  const isIsolated = Boolean(selectedEndpoint?.deviceSensors?.hostIsolated);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <Lock className="w-6 h-6 text-primary" />
            Enterprise Host Firewall Control
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            Per-endpoint bidirectional IP/CIDR, port/protocol, application rules, profiles, and network isolation
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedEndpoint && (
            <span
              className={cn(
                "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-mono border",
                isIsolated
                  ? "border-destructive/40 bg-destructive/15 text-destructive"
                  : selectedEndpoint.firewallEnabled
                    ? "border-success/30 bg-success/10 text-success"
                    : "border-warning/30 bg-warning/10 text-warning"
              )}
            >
              {isIsolated ? (
                <>
                  <ShieldBan className="w-3.5 h-3.5" />
                  HOST ISOLATED ({selectedEndpoint.hostname})
                </>
              ) : selectedEndpoint.firewallEnabled ? (
                <>
                  <ShieldCheck className="w-3.5 h-3.5" />
                  FIREWALL ACTIVE ({selectedEndpoint.hostname})
                </>
              ) : (
                <>
                  <ShieldAlert className="w-3.5 h-3.5" />
                  FIREWALL OFF / SANDBOXED
                </>
              )}
            </span>
          )}
        </div>
      </div>

      <EndpointSelectorBar contextLabel="Enterprise Firewall" />

      {endpoints.length === 0 ? (
        <div className="glass-card rounded-xl p-8 border border-border/60 text-center space-y-3">
          <Server className="w-10 h-10 text-muted-foreground mx-auto opacity-40" />
          <h2 className="text-base font-semibold text-foreground">No Endpoints Enrolled</h2>
          <p className="text-sm text-muted-foreground max-w-lg mx-auto">
            Enroll a Windows endpoint (`v1.1.0+`) or Android device first to inspect firewall state and apply policies.
          </p>
          <Button asChild size="sm">
            <Link to="/dashboard/connect-endpoint" className="gap-2">
              Connect Endpoint
              <ArrowRight className="w-4 h-4" />
            </Link>
          </Button>
        </div>
      ) : (
        <>
          {/* Enterprise Host Posture & Emergency Actions Bar */}
          <div className="glass-card rounded-xl p-5 border border-border/60 flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <p className="text-xs font-bold uppercase tracking-wider text-primary">
                Host Firewall Profiles &amp; Containment — {selectedEndpoint?.hostname}
              </p>
              <p className="text-xs font-mono text-muted-foreground">
                {selectedEndpoint?.deviceSensors?.firewallProfilesSummary ||
                  (selectedEndpoint?.osVersion.toLowerCase().includes("android")
                    ? "Android Sandbox: Host iptables restricted on non-root devices"
                    : "Profile status reported by agent v1.1.0+")}
              </p>
            </div>

            <div className="flex flex-wrap gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={submitting || !selectedEndpoint || Boolean(selectedEndpoint?.revoked)}
                onClick={() =>
                  queuePolicy("query_status", {
                    reason: "Query Domain/Private/Public profiles and SentinelSOC_Managed_* rules",
                  })
                }
                className="gap-1.5"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                Query Rules &amp; Profiles
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={submitting || !selectedEndpoint || Boolean(selectedEndpoint?.revoked)}
                onClick={() =>
                  queuePolicy("enable_firewall_profile", {
                    profileName: "all",
                    reason: "Enable Windows Firewall across Domain, Private & Public profiles",
                  })
                }
                className="gap-1.5"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-success" />
                Enforce All Profiles
              </Button>
              {isIsolated ? (
                <Button
                  variant="default"
                  size="sm"
                  disabled={submitting || !selectedEndpoint || Boolean(selectedEndpoint?.revoked)}
                  onClick={() =>
                    queuePolicy("unisolate_host", {
                      reason: "Restore normal host network connectivity from SOC Firewall Console",
                    })
                  }
                  className="gap-1.5"
                >
                  <Unlock className="w-3.5 h-3.5" />
                  Restore Network
                </Button>
              ) : (
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={submitting || !selectedEndpoint || Boolean(selectedEndpoint?.revoked)}
                  onClick={() =>
                    queuePolicy("isolate_host", {
                      reason: "Emergency host containment (blocks non-agent traffic while preserving Firebase C2)",
                    })
                  }
                  className="gap-1.5"
                >
                  <ShieldBan className="w-3.5 h-3.5" />
                  Isolate Host
                </Button>
              )}
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Enterprise Rule Builder */}
            <div className="glass-card rounded-xl p-6 border border-border/60 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-foreground flex items-center gap-2">
                  <Shield className="w-4 h-4 text-primary" />
                  Create Enterprise Firewall Rule
                </h2>

                <div className="flex gap-1 bg-muted/60 p-1 rounded-lg border border-border">
                  {(
                    [
                      { id: "ip", label: "IP / CIDR", icon: Ban },
                      { id: "port", label: "Port / Proto", icon: Network },
                      { id: "app", label: "Application", icon: FileCode2 },
                    ] as const
                  ).map((t) => (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => setRuleTab(t.id)}
                      className={cn(
                        "flex items-center gap-1 px-2.5 py-1 rounded text-xs font-medium transition-colors",
                        ruleTab === t.id
                          ? "bg-card text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      )}
                    >
                      <t.icon className="w-3 h-3" />
                      {t.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-3">
                {ruleTab === "ip" && (
                  <>
                    <p className="text-xs text-muted-foreground">
                      Supports public IPv4/IPv6 or CIDR blocks (e.g. <code className="font-mono">203.0.113.0/24</code>). Loopback and private ranges remain protected.
                    </p>
                    <Input
                      value={targetIp}
                      onChange={(e) => setTargetIp(e.target.value)}
                      placeholder="Target Public IPv4/IPv6 or CIDR (e.g. 203.0.113.50)"
                    />
                  </>
                )}

                {ruleTab === "port" && (
                  <>
                    <div className="flex flex-wrap gap-1.5 text-[11px]">
                      {[
                        { label: "SMB 445", port: "445", proto: "TCP" as const },
                        { label: "RDP 3389", port: "3389", proto: "TCP" as const },
                        { label: "SSH 22", port: "22", proto: "TCP" as const },
                        { label: "Telnet 23", port: "23", proto: "TCP" as const },
                      ].map((p) => (
                        <button
                          key={p.label}
                          type="button"
                          onClick={() => {
                            setTargetPort(p.port);
                            setPortProtocol(p.proto);
                          }}
                          className="px-2 py-1 rounded bg-muted hover:bg-muted/80 font-mono text-foreground border border-border/60"
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <Input
                        type="number"
                        min={1}
                        max={65535}
                        value={targetPort}
                        onChange={(e) => setTargetPort(e.target.value)}
                        placeholder="Port (1–65535)"
                      />
                      <select
                        aria-label="Port protocol"
                        value={portProtocol}
                        onChange={(e) => setPortProtocol(e.target.value as "TCP" | "UDP")}
                        className="h-10 px-3 rounded-md border border-border bg-background text-sm"
                      >
                        <option value="TCP">TCP</option>
                        <option value="UDP">UDP</option>
                      </select>
                    </div>
                  </>
                )}

                {ruleTab === "app" && (
                  <>
                    <p className="text-xs text-muted-foreground">
                      Block or unblock a specific Windows executable path cleanly via <code className="font-mono">netsh advfirewall</code>.
                    </p>
                    <Input
                      value={programPath}
                      onChange={(e) => setProgramPath(e.target.value)}
                      placeholder="C:\Users\Public\suspect.exe"
                    />
                  </>
                )}

                <Input
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Justification / Incident Ticket ID"
                />

                <div className="flex flex-wrap items-center gap-2.5">
                  <select
                    aria-label="Traffic direction"
                    value={direction}
                    onChange={(e) => setDirection(e.target.value as "Outbound" | "Inbound" | "Both")}
                    className="h-9 px-2.5 rounded-md border border-border bg-background text-xs"
                  >
                    <option value="Outbound">Outbound</option>
                    <option value="Inbound">Inbound</option>
                    <option value="Both">Inbound + Outbound</option>
                  </select>

                  <select
                    aria-label="Policy expiry"
                    value={ttlMinutes}
                    onChange={(e) => setTtlMinutes(Number(e.target.value))}
                    className="h-9 px-2.5 rounded-md border border-border bg-background text-xs"
                  >
                    <option value={60}>Expires in 1 hour</option>
                    <option value={1440}>Expires in 24 hours</option>
                    <option value={10080}>Expires in 7 days</option>
                  </select>

                  <Button
                    variant="destructive"
                    size="sm"
                    disabled={submitting || Boolean(selectedEndpoint?.revoked)}
                    onClick={() =>
                      queuePolicy(
                        ruleTab === "ip" ? "block_ip" : ruleTab === "port" ? "block_port" : "block_app"
                      )
                    }
                    className="gap-1.5"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    Block {ruleTab.toUpperCase()}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={submitting || Boolean(selectedEndpoint?.revoked)}
                    onClick={() =>
                      queuePolicy(
                        ruleTab === "ip" ? "unblock_ip" : ruleTab === "port" ? "unblock_port" : "unblock_app"
                      )
                    }
                    className="gap-1.5"
                  >
                    <Unlock className="w-3.5 h-3.5" />
                    Unblock
                  </Button>
                </div>
              </div>
            </div>

            {/* Agent Enforcement Acknowledgements */}
            <div className="glass-card rounded-xl p-6 border border-border/60 space-y-4">
              <h2 className="text-base font-semibold text-foreground flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-success" />
                Enforcement Results — {selectedEndpoint?.hostname}
              </h2>
              {acks.length === 0 ? (
                <p className="text-xs text-muted-foreground italic py-6 text-center">
                  No policy acknowledgements reported by {selectedEndpoint?.hostname} yet.
                </p>
              ) : (
                <div className="space-y-2 max-h-72 overflow-y-auto">
                  {acks.map((ack) => (
                    <div key={ack.id} className="p-3 rounded-lg bg-muted/40 border border-border/60 text-xs space-y-1">
                      <div className="flex items-center justify-between font-mono">
                        <span
                          className={cn(
                            "px-2 py-0.5 rounded font-bold uppercase text-[10px]",
                            ack.state === "applied"
                              ? "bg-success/15 text-success"
                              : "bg-destructive/15 text-destructive"
                          )}
                        >
                          {ack.state}
                        </span>
                        <span className="text-muted-foreground">
                          {ack.acknowledgedAt.toLocaleString()}
                        </span>
                      </div>
                      <p className="font-mono text-muted-foreground">{ack.policyId}</p>
                      <p className="text-foreground break-words whitespace-pre-wrap">{ack.message}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Desired Policies List */}
          <div className="glass-card rounded-xl p-6 border border-border/60 space-y-3">
            <h2 className="text-base font-semibold text-foreground flex items-center gap-2">
              <Shield className="w-4 h-4 text-primary" />
              Queued Policies for {selectedEndpoint?.hostname}
            </h2>
            {policies.length === 0 ? (
              <p className="text-xs text-muted-foreground">No firewall policies queued for this endpoint.</p>
            ) : (
              <div className="divide-y divide-border/50">
                {policies.map((pol) => (
                  <div key={pol.id} className="py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div className="space-y-0.5">
                      <p className="font-mono font-bold text-foreground">
                        {pol.action.toUpperCase()} ({pol.direction || "Outbound"}){" "}
                        {pol.targetIp || (pol.targetPort ? `${pol.protocol || "TCP"}:${pol.targetPort}` : "") || pol.programPath || pol.profileName || ""}
                      </p>
                      <p className="text-muted-foreground">{pol.reason}</p>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className="flex items-center gap-1 text-muted-foreground font-mono">
                        <Clock className="w-3 h-3" />
                        Expires {pol.expiresAt.toLocaleString()}
                      </span>
                      {pol.action === "block_ip" && pol.targetIp && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={submitting}
                          onClick={() =>
                            queuePolicy("unblock_ip", {
                              targetIp: pol.targetIp || undefined,
                              direction: (pol.direction as "Inbound" | "Outbound" | "Both") || "Outbound",
                              reason: `Unblock ${pol.targetIp}`,
                            })
                          }
                        >
                          Remove Block
                        </Button>
                      )}
                      {pol.action === "block_port" && pol.targetPort && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={submitting}
                          onClick={() =>
                            queuePolicy("unblock_port", {
                              targetPort: pol.targetPort || undefined,
                              protocol: (pol.protocol as "TCP" | "UDP") || "TCP",
                              direction: (pol.direction as "Inbound" | "Outbound" | "Both") || "Outbound",
                              reason: `Unblock port ${pol.targetPort}`,
                            })
                          }
                        >
                          Remove Block
                        </Button>
                      )}
                      {pol.action === "block_app" && pol.programPath && (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={submitting}
                          onClick={() =>
                            queuePolicy("unblock_app", {
                              programPath: pol.programPath || undefined,
                              direction: (pol.direction as "Inbound" | "Outbound" | "Both") || "Outbound",
                              reason: `Unblock ${pol.programPath}`,
                            })
                          }
                        >
                          Remove Block
                        </Button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};

export default FirewallPage;
