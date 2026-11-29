import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Search,
  Eye,
  EyeOff,
  ShieldCheck,
  ShieldBan,
  Info,
  Sparkles,
} from "lucide-react";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { EndpointSelectorBar } from "@/components/dashboard/EndpointSelectorBar";
import { NexHeader } from "@/components/dashboard/NexSubNav";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { NexAppRuleRecord } from "@/lib/sentinelNexRepo";

interface AppDraftState {
  visible: boolean;
  allowed: boolean;
  blocked: boolean;
}

export const NexAppsPage = () => {
  const { selectedEndpoint } = useSelectedEndpoint();
  const navigate = useNavigate();

  const [searchTerm, setSearchTerm] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [hideSystem, setHideSystem] = useState(true);
  const [drafts, setDrafts] = useState<Record<string, AppDraftState>>({});

  const apps = useMemo(
    () => selectedEndpoint?.installedApps || [],
    [selectedEndpoint?.installedApps]
  );

  const categories = useMemo(() => {
    const set = new Set<string>(["ALL"]);
    apps.forEach((a) => set.add(a.category || "Application"));
    return Array.from(set);
  }, [apps]);

  const filteredApps = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return apps.filter((a) => {
      if (hideSystem && a.isSystemApp) return false;
      if (categoryFilter !== "ALL" && a.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        a.name.toLowerCase().includes(q) ||
        a.packageId.toLowerCase().includes(q) ||
        a.publisher.toLowerCase().includes(q)
      );
    });
  }, [apps, searchTerm, categoryFilter, hideSystem]);

  const getRule = (pkgId: string): AppDraftState =>
    drafts[pkgId] || { visible: true, allowed: true, blocked: false };

  const updateRule = (pkgId: string, patch: Partial<AppDraftState>) => {
    setDrafts((prev) => {
      const cur = prev[pkgId] || { visible: true, allowed: true, blocked: false };
      const next = { ...cur, ...patch };
      // Enforce consistent execution policy invariants
      if (patch.blocked === true) {
        next.allowed = false;
        next.visible = false;
      } else if (patch.allowed === true) {
        next.blocked = false;
      } else if (patch.allowed === false) {
        next.blocked = true;
      }
      return { ...prev, [pkgId]: next };
    });
  };

  const applyDraftToDesigner = () => {
    const rules: NexAppRuleRecord[] = apps.map((a, idx) => {
      const r = getRule(a.packageId);
      return {
        packageId: a.packageId,
        name: a.name,
        executablePath: a.executablePath,
        category: a.category,
        visible: r.visible,
        allowed: r.allowed,
        blocked: r.blocked,
        order: idx,
        scheduleEnabled: false,
        scheduleDays: [1, 2, 3, 4, 5],
        scheduleStartHHmm: "08:00",
        scheduleEndHHmm: "18:00",
      };
    });
    sessionStorage.setItem("sentinel_nex_designer_seed", JSON.stringify(rules));
    navigate("/dashboard/nex/designer");
  };

  return (
    <div className="space-y-6">
      <NexHeader
        title="Centralized Application Management"
        subtitle="Inspect discovered packages on Windows & Android devices. Configure workspace visibility separately from OS-level execution blocking."
        rightSlot={
          <Button onClick={applyDraftToDesigner} disabled={apps.length === 0} className="gap-1.5">
            <Sparkles className="w-4 h-4" />
            Open Selection in Environment Designer
          </Button>
        }
      />

      <EndpointSelectorBar contextLabel="Installed Application Discovery" />

      <div className="glass-card rounded-xl p-4 border border-primary/25 bg-primary/5 flex items-start gap-3">
        <Info className="w-4 h-4 text-primary mt-0.5 flex-shrink-0" />
        <p className="text-xs text-muted-foreground leading-relaxed">
          <strong className="text-foreground">Non-Destructive Guarantee:</strong> Excluding or blocking an application here{" "}
          <strong>never silently uninstalls</strong> it from the device.{" "}
          <span className="text-foreground">Visible/Hidden</span> controls Workspace Launcher display, while{" "}
          <span className="text-foreground">Allowed/Blocked</span> enforces genuine OS execution controls (Windows DisallowRun / AppLocker / Process Guard; Android Package Suspension / LockTask allowlist).
        </p>
      </div>

      {/* Filters */}
      <div className="glass-card rounded-xl p-4 border border-border/60 flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-muted-foreground absolute left-3 top-2.5" />
          <Input
            placeholder="Search app name, package ID, or publisher..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="pl-9 h-9 text-xs"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`px-2.5 py-1 rounded-md text-xs font-medium transition-colors border ${
                categoryFilter === cat
                  ? "bg-primary text-primary-foreground border-primary"
                  : "bg-background/60 text-muted-foreground border-border hover:text-foreground"
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        <label className="flex items-center gap-2 text-xs text-muted-foreground cursor-pointer">
          <Switch checked={hideSystem} onCheckedChange={setHideSystem} />
          <span>Hide system components</span>
        </label>
      </div>

      {/* App List */}
      <div className="glass-card rounded-xl border border-border/60 overflow-hidden">
        {!selectedEndpoint ? (
          <div className="p-8 text-center text-xs text-muted-foreground">
            Select an enrolled endpoint above to inspect discovered applications.
          </div>
        ) : filteredApps.length === 0 ? (
          <div className="p-8 text-center text-xs text-muted-foreground">
            No applications matched on <strong>{selectedEndpoint.hostname}</strong>. Wait up to 2 minutes after enrollment or click Sync Now on the Managed Devices tab.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-muted/40 border-b border-border/60 text-muted-foreground uppercase text-[11px]">
                <tr>
                  <th className="py-3 px-4">Application &amp; Package ID</th>
                  <th className="py-3 px-4">Category</th>
                  <th className="py-3 px-4">Version / Publisher</th>
                  <th className="py-3 px-4">Workspace Visibility</th>
                  <th className="py-3 px-4">OS Execution Policy</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {filteredApps.map((app) => {
                  const r = getRule(app.packageId);
                  return (
                    <tr key={app.packageId} className="hover:bg-muted/20">
                      <td className="py-3 px-4">
                        <div className="font-semibold text-foreground">{app.name}</div>
                        <div className="font-mono text-[11px] text-muted-foreground break-all">
                          {app.packageId}
                        </div>
                        {app.executablePath && app.executablePath !== app.packageId && (
                          <div className="font-mono text-[10px] text-muted-foreground/80 truncate max-w-xs">
                            {app.executablePath}
                          </div>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <span className="px-2 py-0.5 rounded bg-muted text-foreground text-[11px]">
                          {app.category}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-muted-foreground">
                        <div>{app.version || "—"}</div>
                        <div className="truncate max-w-[160px]">{app.publisher || "Unknown"}</div>
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() => updateRule(app.packageId, { visible: !r.visible })}
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-medium ${
                            r.visible
                              ? "bg-primary/10 text-primary border-primary/30"
                              : "bg-muted/50 text-muted-foreground border-border"
                          }`}
                        >
                          {r.visible ? (
                            <>
                              <Eye className="w-3.5 h-3.5" /> Visible Tile
                            </>
                          ) : (
                            <>
                              <EyeOff className="w-3.5 h-3.5" /> Hidden in UI
                            </>
                          )}
                        </button>
                      </td>
                      <td className="py-3 px-4">
                        <button
                          type="button"
                          onClick={() =>
                            updateRule(app.packageId, {
                              blocked: !r.blocked,
                              allowed: r.blocked,
                            })
                          }
                          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-semibold ${
                            r.blocked
                              ? "bg-destructive/15 text-destructive border-destructive/30"
                              : "bg-success/15 text-success border-success/30"
                          }`}
                        >
                          {r.blocked ? (
                            <>
                              <ShieldBan className="w-3.5 h-3.5" /> Blocked (OS)
                            </>
                          ) : (
                            <>
                              <ShieldCheck className="w-3.5 h-3.5" /> Allowed
                            </>
                          )}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default NexAppsPage;
