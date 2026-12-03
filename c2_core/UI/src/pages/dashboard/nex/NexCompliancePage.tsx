import { useEffect, useState } from "react";
import { ShieldCheck, FileSignature, ScrollText } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { AuditLogRecord, subscribeUserAuditLogs } from "@/lib/sentinelFirebaseRepo";
import {
  NexComplianceAckRecord,
  NexDeploymentRecord,
  subscribeNexAcks,
  subscribeNexDeployments,
} from "@/lib/sentinelNexRepo";

export const NexCompliancePage = () => {
  const { user } = useAuth();
  const { selectedEndpoint } = useSelectedEndpoint();

  const [deployments, setDeployments] = useState<NexDeploymentRecord[]>([]);
  const [acks, setAcks] = useState<NexComplianceAckRecord[]>([]);
  const [audits, setAudits] = useState<AuditLogRecord[]>([]);

  useEffect(() => {
    if (!user?.uid) return;
    return subscribeUserAuditLogs(user.uid, (rows) => {
      setAudits(rows.filter((r) => r.action.startsWith("nex_")));
    });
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

  return (
    <div className="space-y-6">
      <NexHeader
        title="NEX Compliance & Immutable Audit Trail"
        subtitle="Inspect signed deployments, real endpoint enforcement acknowledgements, cryptographic verification hashes, and owner audit logs."
      />

      <EndpointSelectorBar contextLabel="Compliance Inspection Target" />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Compliance Acknowledgements */}
        <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
          <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-primary" />
            Endpoint Compliance Acknowledgements ({acks.length})
          </h2>

          {acks.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">
              No NEX acknowledgements recorded for {selectedEndpoint?.hostname || "this endpoint"}.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {acks.map((a) => (
                <div
                  key={a.id}
                  className="p-3.5 rounded-lg border border-border/50 bg-background/40 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold">
                      {a.mode.toUpperCase()} · v{a.policyVersion}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        a.state === "enforced"
                          ? "bg-success/15 text-success"
                          : a.state === "partial" || a.state === "rolled_back"
                            ? "bg-warning/15 text-warning"
                            : "bg-destructive/15 text-destructive"
                      }`}
                    >
                      {a.state}
                    </span>
                  </div>
                  <p className="text-muted-foreground text-[11px]">{a.message}</p>
                  <div className="flex flex-wrap justify-between gap-2 text-[10px] font-mono text-muted-foreground pt-1 border-t border-border/40">
                    <span>{a.enforcementMethod}</span>
                    <span>{a.acknowledgedAt.toLocaleString()}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Signed Deployments */}
        <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
          <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
            <FileSignature className="w-4 h-4 text-primary" />
            Signed Policy Payloads ({deployments.length})
          </h2>

          {deployments.length === 0 ? (
            <div className="py-8 text-center text-xs text-muted-foreground">
              No signed NEX payloads deployed to {selectedEndpoint?.hostname || "this endpoint"}.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {deployments.map((d) => (
                <div
                  key={d.id}
                  className="p-3.5 rounded-lg border border-border/50 bg-background/40 text-xs space-y-1"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold">
                      {d.mode.toUpperCase()} · v{d.policyVersion}
                      {d.rollbackAuthorized ? " (Rollback)" : ""}
                    </span>
                    <span className="text-[10px] font-mono text-muted-foreground">
                      {d.createdAt.toLocaleString()}
                    </span>
                  </div>
                  <div className="font-mono text-[10px] text-muted-foreground break-all">
                    Nonce: {d.nonce}
                  </div>
                  <div className="font-mono text-[10px] text-muted-foreground break-all">
                    SHA-256: {d.payloadSha256}
                  </div>
                  <div className="font-mono text-[10px] text-muted-foreground">
                    HMAC-SHA256:{" "}
                    {d.signatureHmac ? `${d.signatureHmac.slice(0, 24)}…` : "Not provisioned"}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Immutable Audit Log */}
      <div className="glass-card rounded-xl p-5 border border-border/60 space-y-3">
        <h2 className="text-sm font-bold uppercase tracking-wider text-muted-foreground flex items-center gap-2">
          <ScrollText className="w-4 h-4 text-primary" />
          NEX Administrator Audit Trail ({audits.length})
        </h2>

        {audits.length === 0 ? (
          <div className="py-6 text-center text-xs text-muted-foreground">
            No NEX audit events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-muted/40 border-b border-border/60 text-[11px] text-muted-foreground uppercase">
                <tr>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Action</th>
                  <th className="py-2.5 px-3">Target Endpoint</th>
                  <th className="py-2.5 px-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {audits.map((aud) => (
                  <tr key={aud.id}>
                    <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                      {aud.createdAt.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono font-semibold text-primary">
                      {aud.action}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px]">
                      {aud.targetEndpointId ? aud.targetEndpointId.slice(0, 12) : "Library"}
                    </td>
                    <td className="py-2.5 px-3 text-muted-foreground">{aud.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default NexCompliancePage;
