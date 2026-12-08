import { Link } from "react-router-dom";
import { Laptop, Smartphone, Server, Plus, Battery, Camera, Mic } from "lucide-react";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { isFirebaseConfigured } from "@/lib/firebase";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

export const EndpointSelectorBar = ({ contextLabel }: { contextLabel?: string }) => {
  const { endpoints, selectedEndpointId, selectedEndpoint, selectEndpoint } = useSelectedEndpoint();

  if (!isFirebaseConfigured) return null;

  if (endpoints.length === 0) {
    return (
      <div className="glass-card rounded-xl p-3.5 border border-border/60 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Server className="w-4 h-4 text-primary" />
          <span>No enrolled endpoints yet. Connect Windows or Android devices to view scoped telemetry.</span>
        </div>
        <Button asChild size="sm" variant="outline">
          <Link to="/dashboard/connect-endpoint" className="gap-1.5">
            <Plus className="w-3.5 h-3.5" />
            Connect Endpoint
          </Link>
        </Button>
      </div>
    );
  }

  return (
    <div className="glass-card rounded-xl p-3.5 border border-border/60 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Server className="w-4 h-4 text-primary" />
          <span className="text-xs font-bold uppercase tracking-wider text-muted-foreground">
            Active Endpoint Scope {contextLabel ? `· ${contextLabel}` : ""}
          </span>
          <span className="px-2 py-0.5 rounded-full bg-primary/10 text-primary text-[11px] font-mono font-semibold">
            {endpoints.length} Connected Node{endpoints.length === 1 ? "" : "s"}
          </span>
        </div>

        {selectedEndpoint && (
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-muted-foreground">
            <span>Selected: <strong className="text-foreground">{selectedEndpoint.hostname}</strong></span>
            {selectedEndpoint.deviceSensors?.batteryPercent != null && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-muted/60 text-foreground">
                <Battery className="w-3 h-3 text-success" />
                {selectedEndpoint.deviceSensors.batteryPercent}%
              </span>
            )}
            {selectedEndpoint.deviceSensors?.cameraInUse && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-warning/15 text-warning border border-warning/30">
                <Camera className="w-3 h-3" />
                CAM ON
              </span>
            )}
            {selectedEndpoint.deviceSensors?.microphoneInUse && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-warning/15 text-warning border border-warning/30">
                <Mic className="w-3 h-3" />
                MIC ON
              </span>
            )}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {endpoints.map((ep) => {
          const active = ep.endpointId === selectedEndpointId;
          const isMobile = ep.osVersion.toLowerCase().includes("android");
          const dotCls =
            ep.computedStatus === "online"
              ? "bg-success"
              : ep.computedStatus === "revoked"
                ? "bg-warning"
                : "bg-muted-foreground";
          return (
            <button
              key={ep.endpointId}
              type="button"
              onClick={() => selectEndpoint(ep.endpointId)}
              className={cn(
                "flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs transition-all text-left",
                active
                  ? "bg-primary/10 border-primary text-foreground font-semibold ring-1 ring-primary/30"
                  : "bg-background/60 border-border/60 text-muted-foreground hover:text-foreground hover:border-primary/40"
              )}
            >
              <span className={cn("w-2 h-2 rounded-full shrink-0", dotCls)} />
              {isMobile ? (
                <Smartphone className="w-3.5 h-3.5 text-primary shrink-0" />
              ) : (
                <Laptop className="w-3.5 h-3.5 text-primary shrink-0" />
              )}
              <span className="truncate max-w-[140px]">{ep.hostname}</span>
              <span className="text-[10px] font-mono opacity-75 uppercase">
                {ep.computedStatus}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
};
