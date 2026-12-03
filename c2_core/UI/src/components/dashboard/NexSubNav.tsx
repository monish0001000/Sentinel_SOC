import { NavLink } from "react-router-dom";
import { cn } from "@/lib/utils";
import {
  LayoutGrid,
  MonitorSmartphone,
  AppWindow,
  FileCheck2,
  Palette,
  Power,
  Clock,
  ShieldCheck,
  KeyRound,
} from "lucide-react";

const nexTabs = [
  { to: "/dashboard/nex", icon: LayoutGrid, label: "Overview", end: true },
  { to: "/dashboard/nex/devices", icon: MonitorSmartphone, label: "Managed Devices" },
  { to: "/dashboard/nex/apps", icon: AppWindow, label: "Applications" },
  { to: "/dashboard/nex/policies", icon: FileCheck2, label: "Policy Center" },
  { to: "/dashboard/nex/designer", icon: Palette, label: "Environment Designer" },
  { to: "/dashboard/nex/mode", icon: Power, label: "Mode Control" },
  { to: "/dashboard/nex/schedules", icon: Clock, label: "Schedules" },
  { to: "/dashboard/nex/compliance", icon: ShieldCheck, label: "Compliance & Audit" },
  { to: "/dashboard/nex/provisioning", icon: KeyRound, label: "Provisioning & Keys" },
];

export const NexHeader = ({
  title,
  subtitle,
  rightSlot,
}: {
  title: string;
  subtitle: string;
  rightSlot?: React.ReactNode;
}) => (
  <div className="space-y-4">
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div>
        <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded-full bg-primary/10 border border-primary/25 text-primary text-[11px] font-bold tracking-wider uppercase mb-1.5">
          SENTINEL NEX · Managed Environment Engine
        </div>
        <h1 className="text-2xl font-bold text-foreground tracking-tight">{title}</h1>
        <p className="text-xs sm:text-sm text-muted-foreground mt-0.5">{subtitle}</p>
      </div>
      {rightSlot}
    </div>

    <div className="flex flex-wrap gap-1.5 p-1.5 rounded-xl bg-muted/40 border border-border/60">
      {nexTabs.map((tab) => (
        <NavLink
          key={tab.to}
          to={tab.to}
          end={tab.end}
          className={({ isActive }) =>
            cn(
              "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors",
              isActive
                ? "bg-primary text-primary-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground hover:bg-background/60"
            )
          }
        >
          <tab.icon className="w-3.5 h-3.5" />
          <span>{tab.label}</span>
        </NavLink>
      ))}
    </div>
  </div>
);
