import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { ShieldAlert, LogOut } from "lucide-react";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { SystemStatusBanner } from "./SystemStatusBanner";
import { ErrorBoundary } from "@/components/ErrorBoundary";
import { EndpointProvider } from "@/context/EndpointContext";
import { useAuth } from "@/context/AuthContext";
import { Button } from "@/components/ui/button";

const DashboardLayout = () => {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const location = useLocation();
  const { isIdleWarning, remainingIdleSeconds, extendSession, logout } = useAuth();

  return (
    <EndpointProvider>
      <div className="min-h-screen flex bg-background cyber-grid">
        <Sidebar
          mobileOpen={mobileMenuOpen}
          onClose={() => setMobileMenuOpen(false)}
        />

        <div className="flex-1 flex flex-col min-w-0">
          <TopBar onMenuClick={() => setMobileMenuOpen(true)} />
          <SystemStatusBanner />

          {isIdleWarning && (
            <div className="bg-warning/15 border-b border-warning/40 px-4 md:px-6 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2 text-foreground font-medium">
                <ShieldAlert className="w-4 h-4 text-warning shrink-0" />
                <span>
                  Security auto-logout in <strong className="font-mono">{remainingIdleSeconds}s</strong> due to inactivity.
                </span>
              </div>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="default" className="h-7 text-xs" onClick={extendSession}>
                  Stay Signed In
                </Button>
                <Button size="sm" variant="outline" className="h-7 text-xs gap-1" onClick={() => void logout()}>
                  <LogOut className="w-3 h-3" />
                  Sign Out
                </Button>
              </div>
            </div>
          )}

          <main className="flex-1 p-4 md:p-6 overflow-x-hidden overflow-y-auto">
            <ErrorBoundary resetKey={location.pathname} fallbackTitle="Dashboard View Error">
              <Outlet />
            </ErrorBoundary>
          </main>
        </div>
      </div>
    </EndpointProvider>
  );
};

export default DashboardLayout;
