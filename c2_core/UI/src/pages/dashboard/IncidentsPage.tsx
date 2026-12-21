import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ShieldAlert,
  Plus,
  Sparkles,
  Lock,
  ShieldOff,
  FileCheck2,
  Ban,
  Download,
  Clock,
  CheckCircle2,
  MessageSquarePlus,
  ExternalLink,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import {
  correlateOpenAlertsToIncident,
  createSafeFirewallPolicy,
  createSecurityIncident,
  dispatchRemoteScreenLock,
  EndpointAlertRecord,
  IncidentStatus,
  SecurityIncidentRecord,
  subscribeEndpointAlerts,
  subscribeSecurityIncidents,
  updateSecurityIncident,
} from "@/lib/sentinelFirebaseRepo";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";

const STATUS_STYLE: Record<IncidentStatus, string> = {
  open: "bg-destructive/15 text-destructive border-destructive/30",
  investigating: "bg-warning/15 text-warning border-warning/30",
  contained: "bg-primary/15 text-primary border-primary/30",
  resolved: "bg-success/15 text-success border-success/30",
  closed: "bg-muted text-muted-foreground border-border",
};

const IncidentsPage = () => {
  const { user } = useAuth();
  const { toast } = useToast();
  const { endpoints, selectedEndpoint } = useSelectedEndpoint();

  const [incidents, setIncidents] = useState<SecurityIncidentRecord[]>([]);
  const [endpointAlerts, setEndpointAlerts] = useState<EndpointAlertRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | "all">("all");
  const [endpointOnly, setEndpointOnly] = useState(false);

  // Create incident form
  const [showNewForm, setShowNewForm] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newSeverity, setNewSeverity] = useState<"low" | "medium" | "high" | "critical">("high");
  const [newCategory, setNewCategory] = useState("Execution & Process");

  // Case workspace actions
  const [noteInput, setNoteInput] = useState("");
  const [assigneeInput, setAssigneeInput] = useState("");
  const [busy, setBusy] = useState(false);

  const ownerUid = user?.uid;

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid) {
      setIncidents([]);
      return;
    }
    return subscribeSecurityIncidents(ownerUid, (list) => {
      setIncidents(list);
      setSelectedId((prev) => (prev && list.some((i) => i.id === prev) ? prev : list[0]?.id || null));
    });
  }, [ownerUid]);

  useEffect(() => {
    if (!isFirebaseConfigured || !ownerUid || !selectedEndpoint) {
      setEndpointAlerts([]);
      return;
    }
    return subscribeEndpointAlerts(ownerUid, selectedEndpoint.endpointId, setEndpointAlerts);
  }, [ownerUid, selectedEndpoint]);

  const filtered = useMemo(() => {
    return incidents.filter((inc) => {
      if (statusFilter !== "all" && inc.status !== statusFilter) return false;
      if (endpointOnly && selectedEndpoint && inc.endpointId !== selectedEndpoint.endpointId) return false;
      return true;
    });
  }, [incidents, statusFilter, endpointOnly, selectedEndpoint]);

  const activeIncident = useMemo(
    () => filtered.find((i) => i.id === selectedId) || incidents.find((i) => i.id === selectedId) || null,
    [filtered, incidents, selectedId]
  );

  useEffect(() => {
    if (activeIncident) {
      setAssigneeInput(activeIncident.assignedTo || "");
    }
  }, [activeIncident]);

  const counts = useMemo(() => {
    return {
      open: incidents.filter((i) => i.status === "open").length,
      investigating: incidents.filter((i) => i.status === "investigating").length,
      contained: incidents.filter((i) => i.status === "contained").length,
      resolved: incidents.filter((i) => i.status === "resolved" || i.status === "closed").length,
    };
  }, [incidents]);

  const openEndpointAlerts = useMemo(
    () => endpointAlerts.filter((a) => a.status === "open"),
    [endpointAlerts]
  );

  const handleCreateIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ownerUid || !newTitle.trim()) return;
    setBusy(true);
    try {
      const id = await createSecurityIncident(ownerUid, {
        title: newTitle.trim(),
        description: newDescription.trim() || "Analyst-created incident case.",
        severity: newSeverity,
        category: newCategory,
        endpointId: selectedEndpoint?.endpointId,
        endpointHostname: selectedEndpoint?.hostname,
        actorEmail: user?.email || undefined,
      });
      setSelectedId(id);
      setNewTitle("");
      setNewDescription("");
      setShowNewForm(false);
      toast({ title: "Incident created", description: `Case ${id.slice(0, 14)} opened.` });
    } catch (err: unknown) {
      toast({
        title: "Failed to create incident",
        description: err instanceof Error ? err.message : "Error creating incident",
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleCorrelateOpenAlerts = async () => {
    if (!ownerUid || !selectedEndpoint || openEndpointAlerts.length === 0) return;
    setBusy(true);
    try {
      const id = await correlateOpenAlertsToIncident(
        ownerUid,
        selectedEndpoint,
        openEndpointAlerts,
        user?.email || undefined
      );
      setSelectedId(id);
      toast({
        title: "Open Alerts Correlated",
        description: `Grouped ${openEndpointAlerts.length} alert(s) on ${selectedEndpoint.hostname} into incident ${id.slice(0, 14)}.`,
      });
    } catch (err: unknown) {
      toast({
        title: "Correlation failed",
        description: err instanceof Error ? err.message : "Error correlating alerts",
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleStatusTransition = async (nextStatus: IncidentStatus) => {
    if (!ownerUid || !activeIncident) return;
    setBusy(true);
    try {
      await updateSecurityIncident(ownerUid, activeIncident.id, activeIncident.timeline, {
        status: nextStatus,
        noteAction: `status_${nextStatus}`,
        noteText: `Incident status updated from '${activeIncident.status}' to '${nextStatus}'.`,
        actorEmail: user?.email || undefined,
        targetEndpointId: activeIncident.endpointId,
      });
      toast({ title: `Status -> ${nextStatus.toUpperCase()}` });
    } finally {
      setBusy(false);
    }
  };

  const handleAddNote = async () => {
    if (!ownerUid || !activeIncident || !noteInput.trim()) return;
    setBusy(true);
    try {
      await updateSecurityIncident(ownerUid, activeIncident.id, activeIncident.timeline, {
        assignedTo: assigneeInput.trim() || activeIncident.assignedTo,
        noteAction: "analyst_note",
        noteText: noteInput.trim(),
        actorEmail: user?.email || undefined,
        targetEndpointId: activeIncident.endpointId,
      });
      setNoteInput("");
      toast({ title: "Timeline note added" });
    } finally {
      setBusy(false);
    }
  };

  const handlePlaybookAction = async (
    kind: "isolate" | "lock" | "fim" | "block_ip",
    ipToBlock?: string
  ) => {
    if (!ownerUid || !activeIncident || !activeIncident.endpointId) return;
    setBusy(true);
    try {
      const targetEp = endpoints.find((e) => e.endpointId === activeIncident.endpointId);
      if (targetEp?.revoked) {
        throw new Error("Target endpoint is currently paused/revoked.");
      }

      let desc = "";
      if (kind === "lock") {
        const res = await dispatchRemoteScreenLock({
          ownerUid,
          endpointId: activeIncident.endpointId,
          reason: `Incident ${activeIncident.id} containment lock`,
        });
        desc = `Executed remote screen lock (${res.policyId.slice(0, 12)}). Unlock camera capture armed=${res.unlockCaptureArmed}.`;
      } else if (kind === "isolate") {
        const pid = await createSafeFirewallPolicy({
          ownerUid,
          endpointId: activeIncident.endpointId,
          action: "isolate_host",
          reason: `Incident ${activeIncident.id} host containment`,
          ttlMinutes: 60,
        });
        desc = `Queued host network isolation policy (${pid.slice(0, 12)}).`;
      } else if (kind === "fim") {
        const pid = await createSafeFirewallPolicy({
          ownerUid,
          endpointId: activeIncident.endpointId,
          action: "run_fim_scan",
          reason: `Incident ${activeIncident.id} integrity verification scan`,
          ttlMinutes: 15,
        });
        desc = `Queued immediate File Integrity scan (${pid.slice(0, 12)}).`;
      } else if (kind === "block_ip" && ipToBlock) {
        const pid = await createSafeFirewallPolicy({
          ownerUid,
          endpointId: activeIncident.endpointId,
          action: "block_ip",
          targetIp: ipToBlock,
          direction: "Outbound",
          reason: `Incident ${activeIncident.id} source IP containment`,
          ttlMinutes: 120,
        });
        desc = `Queued outbound IP block for ${ipToBlock} (${pid.slice(0, 12)}).`;
      }

      await updateSecurityIncident(ownerUid, activeIncident.id, activeIncident.timeline, {
        status: kind === "isolate" || kind === "lock" || kind === "block_ip" ? "contained" : activeIncident.status,
        noteAction: `playbook_${kind}`,
        noteText: desc,
        actorEmail: user?.email || undefined,
        targetEndpointId: activeIncident.endpointId,
      });

      toast({ title: "Containment Action Executed", description: desc });
    } catch (err: unknown) {
      toast({
        title: "Playbook failed",
        description: err instanceof Error ? err.message : "Containment failed",
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleExportReport = () => {
    if (!activeIncident) return;
    const md = [
      `# Security Incident Report: ${activeIncident.title}`,
      `- **Incident ID:** ${activeIncident.id}`,
      `- **Status:** ${activeIncident.status.toUpperCase()}`,
      `- **Severity:** ${activeIncident.severity.toUpperCase()}`,
      `- **Category:** ${activeIncident.category}`,
      `- **Endpoint:** ${activeIncident.endpointHostname || activeIncident.endpointId || "Fleet"}`,
      `- **Assigned To:** ${activeIncident.assignedTo}`,
      `- **MITRE ATT&CK:** ${activeIncident.mitreTechniques.join(", ") || "None"}`,
      `- **Created:** ${activeIncident.createdAt.toISOString()}`,
      "",
      "## Description & Evidence",
      activeIncident.description,
      "",
      "## Investigation Timeline",
      ...activeIncident.timeline.map((t) => `- \`${t.timestamp}\` **${t.actor}** [${t.action}]: ${t.note}`),
    ].join("\n");

    const blob = new Blob([md], { type: "text/markdown" });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${activeIncident.id}_report.md`;
    a.click();
    window.URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6 pb-10">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <ShieldAlert className="w-6 h-6 text-primary" />
            Security Incident Management
          </h1>
          <p className="text-sm text-muted-foreground mt-0.5">
            Track triage lifecycle, correlate open alerts, execute containment playbooks, and document investigation timelines.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {selectedEndpoint && openEndpointAlerts.length > 0 && (
            <Button
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={handleCorrelateOpenAlerts}
              className="gap-1.5 border-warning/40 text-warning hover:bg-warning/10"
            >
              <Sparkles className="w-4 h-4" />
              Correlate {openEndpointAlerts.length} Open Alert(s)
            </Button>
          )}
          <Button size="sm" onClick={() => setShowNewForm(!showNewForm)} className="gap-1.5">
            <Plus className="w-4 h-4" />
            New Incident
          </Button>
        </div>
      </div>

      <EndpointSelectorBar contextLabel="Incident Correlation" />

      {/* Incident KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card rounded-xl border p-4">
          <p className="text-xs text-muted-foreground">Open Cases</p>
          <p className="text-2xl font-bold text-destructive mt-1">{counts.open}</p>
        </div>
        <div className="glass-card rounded-xl border p-4">
          <p className="text-xs text-muted-foreground">Investigating</p>
          <p className="text-2xl font-bold text-warning mt-1">{counts.investigating}</p>
        </div>
        <div className="glass-card rounded-xl border p-4">
          <p className="text-xs text-muted-foreground">Contained</p>
          <p className="text-2xl font-bold text-primary mt-1">{counts.contained}</p>
        </div>
        <div className="glass-card rounded-xl border p-4">
          <p className="text-xs text-muted-foreground">Resolved / Closed</p>
          <p className="text-2xl font-bold text-success mt-1">{counts.resolved}</p>
        </div>
      </div>

      {/* Create New Incident Panel */}
      {showNewForm && (
        <form onSubmit={handleCreateIncident} className="glass-card rounded-xl border border-primary/30 p-5 space-y-4">
          <h2 className="text-sm font-bold uppercase tracking-wider">Open New Security Incident</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="md:col-span-2 space-y-1">
              <Label htmlFor="inc-title" className="text-xs">Incident Title</Label>
              <Input
                id="inc-title"
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g. Repeated failed RDP attempts + PowerShell spawn"
                required
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <Label htmlFor="inc-sev" className="text-xs">Severity</Label>
                <select
                  id="inc-sev"
                  value={newSeverity}
                  onChange={(e) => setNewSeverity(e.target.value as "low" | "medium" | "high" | "critical")}
                  className="w-full h-10 px-2.5 rounded-md bg-background border border-border text-xs"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="inc-cat" className="text-xs">Category</Label>
                <select
                  id="inc-cat"
                  value={newCategory}
                  onChange={(e) => setNewCategory(e.target.value)}
                  className="w-full h-10 px-2.5 rounded-md bg-background border border-border text-xs"
                >
                  <option>Execution & Process</option>
                  <option>Login Anomaly</option>
                  <option>File Integrity</option>
                  <option>Network C2</option>
                  <option>Physical / Unlock</option>
                </select>
              </div>
            </div>
          </div>
          <div className="space-y-1">
            <Label htmlFor="inc-desc" className="text-xs">Initial Summary &amp; Scope ({selectedEndpoint?.hostname || "Fleet-wide"})</Label>
            <textarea
              id="inc-desc"
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              rows={3}
              className="w-full rounded-md bg-background border border-border p-2.5 text-xs"
              placeholder="Describe observed indicators, affected host, or response rationale..."
            />
          </div>
          <div className="flex gap-2">
            <Button type="submit" size="sm" disabled={busy}>Create Incident Case</Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setShowNewForm(false)}>Cancel</Button>
          </div>
        </form>
      )}

      {/* Incident List + Active Case Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card rounded-xl border p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as IncidentStatus | "all")}
              className="h-8 px-2 rounded-md bg-background border border-border text-xs"
            >
              <option value="all">All Statuses ({incidents.length})</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
              <option value="closed">Closed</option>
            </select>
            <label className="flex items-center gap-1.5 text-xs cursor-pointer">
              <input
                type="checkbox"
                checked={endpointOnly}
                onChange={(e) => setEndpointOnly(e.target.checked)}
              />
              Selected Host Only
            </label>
          </div>

          {filtered.length === 0 ? (
            <div className="py-10 text-center space-y-2 text-xs text-muted-foreground">
              <CheckCircle2 className="w-8 h-8 mx-auto opacity-35" />
              <p>No security incidents match the current filter.</p>
              <p>Promote an alert from Threats or click <strong>New Incident</strong> to track a case.</p>
            </div>
          ) : (
            <div className="space-y-2 max-h-[560px] overflow-y-auto">
              {filtered.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  onClick={() => setSelectedId(inc.id)}
                  className={cn(
                    "w-full text-left p-3 rounded-lg border transition-colors space-y-1.5",
                    activeIncident?.id === inc.id
                      ? "bg-primary/5 border-primary/50 ring-1 ring-primary/30"
                      : "bg-card/60 border-border/50 hover:border-border"
                  )}
                >
                  <div className="flex items-center justify-between gap-2 text-[10px] font-bold uppercase">
                    <span className={cn("px-1.5 py-0.5 rounded border", STATUS_STYLE[inc.status])}>
                      {inc.status}
                    </span>
                    <span className="text-muted-foreground font-mono">{inc.severity}</span>
                  </div>
                  <p className="text-xs font-semibold text-foreground line-clamp-2">{inc.title}</p>
                  <p className="text-[11px] text-muted-foreground flex justify-between">
                    <span>{inc.endpointHostname || "Fleet"}</span>
                    <span>{inc.updatedAt.toLocaleDateString()}</span>
                  </p>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-2 glass-card rounded-xl border p-5 space-y-5">
          {!activeIncident ? (
            <div className="py-16 text-center text-sm text-muted-foreground">
              Select an incident from the queue (or promote an alert from Threats / Detection &amp; FIM) to manage response and containment.
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border/60 pb-4">
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={cn("px-2 py-0.5 rounded text-[11px] font-bold uppercase border", STATUS_STYLE[activeIncident.status])}>
                      {activeIncident.status}
                    </span>
                    <span className="text-xs font-mono text-muted-foreground">
                      {activeIncident.id} · {activeIncident.severity.toUpperCase()} · {activeIncident.category}
                    </span>
                  </div>
                  <h2 className="text-lg font-bold text-foreground">{activeIncident.title}</h2>
                  <p className="text-xs text-muted-foreground">
                    Endpoint: <strong>{activeIncident.endpointHostname || activeIncident.endpointId || "Fleet"}</strong>
                    {activeIncident.endpointId && (
                      <>
                        {" · "}
                        <Link to={`/dashboard/endpoints/${activeIncident.endpointId}`} className="text-primary hover:underline inline-flex items-center gap-0.5">
                          Open Endpoint Manager <ExternalLink className="w-3 h-3" />
                        </Link>
                      </>
                    )}
                  </p>
                </div>

                <Button size="sm" variant="outline" onClick={handleExportReport} className="gap-1.5">
                  <Download className="w-3.5 h-3.5" />
                  Export .md
                </Button>
              </div>

              <div className="space-y-2">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Lifecycle State</p>
                <div className="flex flex-wrap gap-1.5">
                  {(["open", "investigating", "contained", "resolved", "closed"] as IncidentStatus[]).map((st) => (
                    <Button
                      key={st}
                      size="sm"
                      variant={activeIncident.status === st ? "default" : "outline"}
                      className="h-7 text-xs capitalize"
                      disabled={busy}
                      onClick={() => handleStatusTransition(st)}
                    >
                      {st}
                    </Button>
                  ))}
                </div>
              </div>

              {/* Direct Containment Playbooks */}
              {activeIncident.endpointId && (
                <div className="p-3.5 rounded-xl bg-muted/40 border border-border/60 space-y-2">
                  <p className="text-xs font-bold uppercase tracking-wider text-foreground">
                    Containment Playbooks ({activeIncident.endpointHostname || activeIncident.endpointId.slice(0, 10)})
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="destructive"
                      className="h-8 text-xs gap-1.5"
                      disabled={busy}
                      onClick={() => handlePlaybookAction("isolate")}
                    >
                      <ShieldOff className="w-3.5 h-3.5" />
                      Isolate Host
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 text-xs gap-1.5"
                      disabled={busy}
                      onClick={() => handlePlaybookAction("lock")}
                    >
                      <Lock className="w-3.5 h-3.5 text-destructive" />
                      Lock Screen &amp; Arm Photos
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 text-xs gap-1.5"
                      disabled={busy}
                      onClick={() => handlePlaybookAction("fim")}
                    >
                      <FileCheck2 className="w-3.5 h-3.5 text-primary" />
                      Run FIM Integrity Check
                    </Button>
                    {activeIncident.sourceIps.map((ip) => (
                      <Button
                        key={ip}
                        size="sm"
                        variant="outline"
                        className="h-8 text-xs gap-1.5"
                        disabled={busy}
                        onClick={() => handlePlaybookAction("block_ip", ip)}
                      >
                        <Ban className="w-3.5 h-3.5 text-destructive" />
                        Block {ip}
                      </Button>
                    ))}
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Evidence &amp; Description</p>
                <pre className="p-3 rounded-lg bg-muted/40 border border-border/50 text-xs font-mono whitespace-pre-wrap break-words max-h-48 overflow-y-auto">
                  {activeIncident.description}
                </pre>
              </div>

              {/* Analyst Notes & Timeline */}
              <div className="space-y-3 pt-2 border-t border-border/60">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                  <Clock className="w-3.5 h-3.5" /> Investigation Timeline ({activeIncident.timeline.length})
                </p>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <Input
                    value={assigneeInput}
                    onChange={(e) => setAssigneeInput(e.target.value)}
                    placeholder="Assignee (analyst)"
                    className="h-9 text-xs"
                  />
                  <Input
                    value={noteInput}
                    onChange={(e) => setNoteInput(e.target.value)}
                    placeholder="Add investigation note or evidence summary..."
                    className="sm:col-span-2 h-9 text-xs"
                  />
                </div>
                <Button
                  size="sm"
                  onClick={handleAddNote}
                  disabled={busy || !noteInput.trim()}
                  className="gap-1.5"
                >
                  <MessageSquarePlus className="w-3.5 h-3.5" />
                  Append Timeline Note
                </Button>

                <div className="space-y-2 max-h-60 overflow-y-auto pt-1">
                  {[...activeIncident.timeline].reverse().map((ev, idx) => (
                    <div key={`${ev.timestamp}-${idx}`} className="p-2.5 rounded-lg bg-muted/30 border border-border/50 text-xs space-y-0.5">
                      <div className="flex justify-between font-mono text-[11px] text-muted-foreground">
                        <span>{ev.actor} · [{ev.action}]</span>
                        <span>{new Date(ev.timestamp).toLocaleString()}</span>
                      </div>
                      <p className="text-foreground">{ev.note}</p>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};

export default IncidentsPage;
