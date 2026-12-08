import { lazy, Suspense } from "react";
import { Toaster } from "@/components/ui/toaster";
import { Toaster as Sonner } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import Landing from "./pages/Landing";
import Login from "./pages/Login";
import MobileAgent from "./pages/mobile/MobileAgent";
import ProtectedRoute from "./components/auth/ProtectedRoute";
import NotFound from "./pages/NotFound";
import { ErrorBoundary } from "./components/ErrorBoundary";

const DashboardLayout = lazy(() => import("./components/dashboard/DashboardLayout"));
const DashboardHome = lazy(() => import("./pages/dashboard/DashboardHome"));
const LogsPage = lazy(() => import("./pages/dashboard/LogsPage"));
const ThreatsPage = lazy(() => import("./pages/dashboard/ThreatsPage"));
const AnalyticsPage = lazy(() => import("./pages/dashboard/AnalyticsPage"));
const SettingsPage = lazy(() => import("./pages/dashboard/SettingsPage"));
const FirewallPage = lazy(() => import("./pages/dashboard/FirewallPage"));
const NodesPage = lazy(() => import("./pages/dashboard/NodesPage"));
const EndpointManagerPage = lazy(() => import("./pages/dashboard/EndpointManagerPage"));
const EndpointControlPage = lazy(() => import("./pages/dashboard/EndpointControlPage"));
const EndpointMonitorPage = lazy(() => import("./pages/dashboard/EndpointMonitorPage"));
const ReleasesPage = lazy(() => import("./pages/dashboard/ReleasesPage"));
const DetectionIntelligencePage = lazy(() => import("./pages/dashboard/DetectionIntelligencePage"));
const IncidentsPage = lazy(() => import("./pages/dashboard/IncidentsPage"));
const ConnectEndpointPage = lazy(() => import("./pages/dashboard/ConnectEndpointPage"));
const ForensicsPage = lazy(() => import("./pages/dashboard/ForensicsPage"));
const TrafficPage = lazy(() => import("./pages/dashboard/TrafficPage"));
const AIAnalystPage = lazy(() => import("./pages/dashboard/AIAnalystPage"));
const PoliciesPage = lazy(() => import("./pages/dashboard/PoliciesPage"));
const NexOverviewPage = lazy(() => import("./pages/dashboard/nex/NexOverviewPage"));
const NexDevicesPage = lazy(() => import("./pages/dashboard/nex/NexDevicesPage"));
const NexAppsPage = lazy(() => import("./pages/dashboard/nex/NexAppsPage"));
const NexPoliciesPage = lazy(() => import("./pages/dashboard/nex/NexPoliciesPage"));
const NexDesignerPage = lazy(() => import("./pages/dashboard/nex/NexDesignerPage"));
const NexModeControlPage = lazy(() => import("./pages/dashboard/nex/NexModeControlPage"));
const NexSchedulesPage = lazy(() => import("./pages/dashboard/nex/NexSchedulesPage"));
const NexCompliancePage = lazy(() => import("./pages/dashboard/nex/NexCompliancePage"));
const NexProvisioningPage = lazy(() => import("./pages/dashboard/nex/NexProvisioningPage"));

const queryClient = new QueryClient();

const RouteFallback = () => (
  <div className="min-h-screen flex items-center justify-center text-sm text-muted-foreground">
    Loading Sentinel SOC...
  </div>
);

const App = () => (
  <div className="sentinel-app min-h-screen">
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <Toaster />
        <Sonner />
        <ErrorBoundary fallbackTitle="Sentinel SOC Application Error">
          <BrowserRouter>
            <Suspense fallback={<RouteFallback />}>
            <Routes>
              <Route path="/" element={<Landing />} />
              <Route path="/login" element={<Login />} />
              <Route path="/mobile-agent" element={<MobileAgent />} />

              <Route element={<ProtectedRoute />}>
                <Route path="/dashboard" element={<DashboardLayout />}>
                  <Route index element={<DashboardHome />} />
                  <Route path="intelligence" element={<DetectionIntelligencePage />} />
                  <Route path="incidents" element={<IncidentsPage />} />
                  <Route path="logs" element={<LogsPage />} />
                  <Route path="threats" element={<ThreatsPage />} />
                  <Route path="analytics" element={<AnalyticsPage />} />
                  <Route path="traffic" element={<TrafficPage />} />
                  <Route path="ai" element={<Navigate to="/dashboard/ai-analyst" replace />} />
                  <Route path="ai-analyst" element={<AIAnalystPage />} />
                  <Route path="firewall" element={<FirewallPage />} />
                  <Route path="policies" element={<PoliciesPage />} />
                  <Route path="forensics" element={<ForensicsPage />} />
                  <Route path="nodes" element={<NodesPage />} />
                  <Route path="endpoints/:endpointId" element={<EndpointManagerPage />} />
                  <Route path="endpoints/:endpointId/control" element={<EndpointControlPage />} />
                  <Route path="endpoints/:endpointId/monitor" element={<EndpointMonitorPage />} />
                  <Route path="releases" element={<ReleasesPage />} />
                  <Route path="connect-endpoint" element={<ConnectEndpointPage />} />
                  <Route path="settings" element={<SettingsPage />} />
                  <Route path="nex" element={<NexOverviewPage />} />
                  <Route path="nex/devices" element={<NexDevicesPage />} />
                  <Route path="nex/apps" element={<NexAppsPage />} />
                  <Route path="nex/policies" element={<NexPoliciesPage />} />
                  <Route path="nex/designer" element={<NexDesignerPage />} />
                  <Route path="nex/mode" element={<NexModeControlPage />} />
                  <Route path="nex/schedules" element={<NexSchedulesPage />} />
                  <Route path="nex/compliance" element={<NexCompliancePage />} />
                  <Route path="nex/provisioning" element={<NexProvisioningPage />} />
                </Route>
              </Route>

              <Route path="*" element={<NotFound />} />
            </Routes>
            </Suspense>
          </BrowserRouter>
        </ErrorBoundary>
      </TooltipProvider>
    </QueryClientProvider>
  </div>
);

export default App;
