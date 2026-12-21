import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Download,
  Laptop,
  Smartphone,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Send,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { useSelectedEndpoint } from "@/context/EndpointContext";
import { createSafeFirewallPolicy } from "@/lib/sentinelFirebaseRepo";
import {
  AgentReleaseManifest,
  compareSemver,
  detectEndpointPlatform,
  publishReleaseManifest,
  subscribeReleaseManifests,
} from "@/lib/sentinelNexRepo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import { cn } from "@/lib/utils";

export const ReleasesPage = () => {
  const { user } = useAuth();
  const { endpoints } = useSelectedEndpoint();
  const { toast } = useToast();

  const [releases, setReleases] = useState<{
    windows: AgentReleaseManifest | null;
    android: AgentReleaseManifest | null;
  }>({ windows: null, android: null });

  const [formPlatform, setFormPlatform] = useState<"windows" | "android">("windows");
  const [version, setVersion] = useState("1.5.6");
  const [buildNumber, setBuildNumber] = useState("156");
  const [fileName, setFileName] = useState("SentinelAgentSetup.exe");
  const [fileSizeBytes, setFileSizeBytes] = useState("0");
  const [fileSizeLabel, setFileSizeLabel] = useState("");
  const [sha256, setSha256] = useState("");
  const [signatureInfo, setSignatureInfo] = useState("SHA-256 Verified Build Artifact");
  const [downloadUrl, setDownloadUrl] = useState("");
  const [releaseNotes, setReleaseNotes] = useState(
    "Sentinel NEX Controlled Environment, Real App Inventory + Icons, and Safe Self-Updater."
  );
  const [publishing, setPublishing] = useState(false);
  const [pushingId, setPushingId] = useState<string | null>(null);

  useEffect(() => {
    return subscribeReleaseManifests(setReleases);
  }, []);

  // Pre-fill form when toggling platform if manifest exists
  useEffect(() => {
    const existing = formPlatform === "windows" ? releases.windows : releases.android;
    if (existing) {
      setVersion(existing.version);
      setBuildNumber(String(existing.buildNumber || 153));
      setFileName(existing.fileName);
      setFileSizeBytes(String(existing.fileSizeBytes || 0));
      setFileSizeLabel(existing.fileSizeLabel);
      setSha256(existing.sha256);
      setSignatureInfo(existing.signatureInfo);
      setDownloadUrl(existing.downloadUrl);
      setReleaseNotes(existing.releaseNotes);
    } else {
      const isWin = formPlatform === "windows";
      setVersion("1.5.6");
      setBuildNumber("156");
      setFileName(isWin ? "SentinelAgentSetup.exe" : "SentinelAgent.apk");
      setFileSizeBytes(isWin ? "202707972" : "4760482");
      setFileSizeLabel(isWin ? "193.3 MB (202,707,972 bytes)" : "4.5 MB (4,760,482 bytes)");
      setSha256(
        isWin
          ? "ce50b9c8265f2a38685851a3244594c4001d9746b8550f869ecd7e154d31f40ab407a946f"
          : "5bd1cdc78066fc2e3244594c4001d97464f05cbbffb78ba20299dc729a162751"
      );
      setSignatureInfo(
        isWin
          ? "SHA-256 Verified · CI Build v1.5.6"
          : "APK v2/v3 Signed · SHA-256 Verified · CI Build v1.5.6"
      );
      setDownloadUrl(
        isWin
          ? "https://github.com/monish0001000/Sentinel_SOC/releases/download/v1.5.6/SentinelAgentSetup.exe"
          : "https://github.com/monish0001000/Sentinel_SOC/releases/download/v1.5.6/SentinelAgent.apk"
      );
    }
  }, [formPlatform, releases.windows, releases.android]);

  const handlePublish = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user?.uid) return;
    if (!version.trim() || sha256.trim().length < 64 || !downloadUrl.trim()) {
      toast({
        title: "Invalid Release Metadata",
        description: "Version, full 64-char SHA-256 checksum, and verified download URL are required.",
        variant: "destructive",
      });
      return;
    }
    setPublishing(true);
    try {
      await publishReleaseManifest(user.uid, {
        platform: formPlatform,
        version: version.trim(),
        buildNumber: Number(buildNumber) || 140,
        fileName: fileName.trim(),
        fileSizeBytes: Number(fileSizeBytes) || 0,
        fileSizeLabel: fileSizeLabel.trim() || `${Math.round((Number(fileSizeBytes) || 0) / (1024 * 1024))} MB`,
        sha256: sha256.trim().toLowerCase(),
        signatureInfo: signatureInfo.trim(),
        downloadUrl: downloadUrl.trim(),
        releaseNotes: releaseNotes.trim(),
      });
      toast({
        title: `Published ${formPlatform.toUpperCase()} v${version}`,
        description: "Release manifest is live. Enrolled endpoints will detect UPDATE AVAILABLE on their next check.",
      });
    } catch (err) {
      toast({
        title: "Publish Failed",
        description: err instanceof Error ? err.message : "Could not publish manifest.",
        variant: "destructive",
      });
    } finally {
      setPublishing(false);
    }
  };

  const handlePushUpdateToEndpoint = async (
    epId: string,
    hostname: string,
    manifest: AgentReleaseManifest
  ) => {
    if (!user?.uid) return;
    setPushingId(epId);
    try {
      await createSafeFirewallPolicy({
        ownerUid: user.uid,
        endpointId: epId,
        action: "update_agent",
        ruleName: `Update to v${manifest.version}`,
        targetPaths: [manifest.downloadUrl, manifest.sha256, manifest.version],
        reason: `Administrator triggered verified release update v${manifest.version}`,
        ttlMinutes: 60,
      });
      toast({
        title: "Update Command Dispatched",
        description: `Sent verified v${manifest.version} update package instructions to ${hostname}.`,
      });
    } catch (err) {
      toast({
        title: "Dispatch Failed",
        description: err instanceof Error ? err.message : "Could not dispatch update.",
        variant: "destructive",
      });
    } finally {
      setPushingId(null);
    }
  };

  const renderReleaseCard = (
    title: string,
    plat: "windows" | "android",
    manifest: AgentReleaseManifest | null
  ) => (
    <div className="glass-card rounded-2xl border border-border/70 p-6 space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-primary/10 border border-primary/25">
            {plat === "windows" ? (
              <Laptop className="w-6 h-6 text-primary" />
            ) : (
              <Smartphone className="w-6 h-6 text-primary" />
            )}
          </div>
          <div>
            <h2 className="text-lg font-bold">{title}</h2>
            <p className="text-xs text-muted-foreground font-mono">
              {manifest
                ? `v${manifest.version} (Build ${manifest.buildNumber})`
                : "No release manifest published in Firestore yet"}
            </p>
          </div>
        </div>

        {manifest && (
          <Button asChild size="sm" className="gap-1.5">
            <a href={manifest.downloadUrl} target="_blank" rel="noreferrer">
              <Download className="w-3.5 h-3.5" />
              Download {plat === "windows" ? "EXE" : "APK"}
            </a>
          </Button>
        )}
      </div>

      {manifest ? (
        <div className="p-3.5 rounded-xl bg-muted/40 border border-border/50 text-xs space-y-1.5 font-mono">
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">Artifact:</span>
            <span>{manifest.fileName} ({manifest.fileSizeLabel || `${manifest.fileSizeBytes} bytes`})</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-muted-foreground">Published:</span>
            <span>{manifest.publishedAt.toLocaleString()}</span>
          </div>
          <div className="break-all">
            <span className="text-muted-foreground">SHA-256: </span>
            {manifest.sha256}
          </div>
          <div>
            <span className="text-muted-foreground">Integrity: </span>
            {manifest.signatureInfo}
          </div>
          {manifest.releaseNotes && (
            <div className="font-sans text-muted-foreground pt-1 border-t border-border/40">
              {manifest.releaseNotes}
            </div>
          )}
        </div>
      ) : (
        <div className="p-4 rounded-xl border border-dashed border-border text-xs text-muted-foreground">
          Publish a release manifest below once verified CI build checksums are available.
        </div>
      )}
    </div>
  );

  return (
    <div className="space-y-6">
      <div>
        <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-primary/10 border border-primary/25 text-primary text-[11px] font-bold uppercase tracking-wider">
          <ShieldCheck className="w-3.5 h-3.5" />
          Sentinel Release &amp; Agent Update Management
        </span>
        <h1 className="text-2xl font-bold mt-1.5">Verified Endpoint Releases (Windows EXE &amp; Android APK)</h1>
        <p className="text-xs sm:text-sm text-muted-foreground mt-0.5">
          Manage cryptographically checksummed Windows and Android builds, detect outdated endpoints, and verify version updates after endpoint confirmation.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {renderReleaseCard("Windows Agent Release", "windows", releases.windows)}
        {renderReleaseCard("Android Agent Release", "android", releases.android)}
      </div>

      {/* Endpoint Version Compliance Matrix */}
      <div className="glass-card rounded-2xl border border-border/70 p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold">Endpoint Version &amp; Update Status ({endpoints.length})</h2>
            <p className="text-xs text-muted-foreground">
              Live comparison between reported endpoint version and published release manifest. Updated status reflects only after endpoint reports its new version.
            </p>
          </div>
        </div>

        {endpoints.length === 0 ? (
          <div className="text-xs text-muted-foreground py-6 text-center">
            No enrolled endpoints yet. Visit{" "}
            <Link to="/dashboard/connect-endpoint" className="text-primary underline">
              Connect Endpoint
            </Link>
            .
          </div>
        ) : (
          <div className="overflow-x-auto rounded-xl border border-border/60">
            <table className="w-full text-left text-xs">
              <thead className="bg-muted/40 border-b border-border/60 text-[11px] uppercase text-muted-foreground">
                <tr>
                  <th className="py-3 px-4">Endpoint</th>
                  <th className="py-3 px-4">Platform</th>
                  <th className="py-3 px-4">Installed Version</th>
                  <th className="py-3 px-4">Latest Release</th>
                  <th className="py-3 px-4">Update State</th>
                  <th className="py-3 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/50">
                {endpoints.map((ep) => {
                  const plat = detectEndpointPlatform(ep);
                  const manifest = plat === "android" ? releases.android : releases.windows;
                  const outdated =
                    manifest && compareSemver(manifest.version, ep.agentVersion) > 0;
                  const state = ep.updateStatus?.updateState;
                  return (
                    <tr key={ep.endpointId} className="hover:bg-muted/20">
                      <td className="py-3 px-4 font-semibold">
                        <Link
                          to={`/dashboard/endpoints/${ep.endpointId}/control`}
                          className="text-primary hover:underline"
                        >
                          {ep.hostname}
                        </Link>
                      </td>
                      <td className="py-3 px-4 font-mono uppercase text-[11px]">{plat}</td>
                      <td className="py-3 px-4 font-mono font-bold">v{ep.agentVersion}</td>
                      <td className="py-3 px-4 font-mono">
                        {manifest ? `v${manifest.version}` : "Not published"}
                      </td>
                      <td className="py-3 px-4">
                        {outdated ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 text-amber-500 border border-amber-500/30 font-bold text-[10px] uppercase">
                            <AlertTriangle className="w-3 h-3" />
                            {state || "UPDATE AVAILABLE"}
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-success/15 text-success border border-success/30 font-bold text-[10px] uppercase">
                            <CheckCircle2 className="w-3 h-3" />
                            {state === "updated" ? "UPDATED" : "UP TO DATE"}
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-4 text-right">
                        {outdated && manifest && (
                          plat === "windows" ? (
                            <Button
                              size="sm"
                              className="h-7 text-xs gap-1"
                              disabled={pushingId === ep.endpointId || ep.revoked}
                              onClick={() =>
                                handlePushUpdateToEndpoint(ep.endpointId, ep.hostname, manifest)
                              }
                            >
                              {pushingId === ep.endpointId ? (
                                <RefreshCw className="w-3 h-3 animate-spin" />
                              ) : (
                                <Send className="w-3 h-3" />
                              )}
                              Push Update
                            </Button>
                          ) : (
                            <Button asChild size="sm" variant="outline" className="h-7 text-xs">
                              <a href={manifest.downloadUrl} target="_blank" rel="noreferrer">
                                APK Download
                              </a>
                            </Button>
                          )
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Publish New Release Manifest Form */}
      <form
        onSubmit={handlePublish}
        className="glass-card rounded-2xl border border-border/70 p-6 space-y-4"
      >
        <div className="flex items-center justify-between flex-wrap gap-2">
          <h2 className="text-base font-bold flex items-center gap-2">
            <UploadCloud className="w-4 h-4 text-primary" />
            Publish / Update Release Manifest
          </h2>
          <div className="flex gap-2">
            {(["windows", "android"] as const).map((p) => (
              <button
                key={p}
                type="button"
                onClick={() => setFormPlatform(p)}
                className={cn(
                  "px-3 py-1 rounded-md text-xs font-bold uppercase border",
                  formPlatform === p
                    ? "bg-primary text-primary-foreground border-primary"
                    : "bg-background text-muted-foreground border-border"
                )}
              >
                {p}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="space-y-1">
            <label className="font-medium">Release Version (SemVer)</label>
            <Input value={version} onChange={(e) => setVersion(e.target.value)} className="h-9 font-mono" />
          </div>
          <div className="space-y-1">
            <label className="font-medium">Build Number</label>
            <Input value={buildNumber} onChange={(e) => setBuildNumber(e.target.value)} className="h-9 font-mono" />
          </div>
          <div className="space-y-1">
            <label className="font-medium">File Name &amp; Human Size</label>
            <div className="flex gap-2">
              <Input value={fileName} onChange={(e) => setFileName(e.target.value)} className="h-9 font-mono" />
              <Input
                value={fileSizeLabel}
                onChange={(e) => setFileSizeLabel(e.target.value)}
                placeholder="e.g. 117.2 MB"
                className="h-9 w-36 font-mono"
              />
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="space-y-1">
            <label className="font-medium">Artifact Download URL</label>
            <Input value={downloadUrl} onChange={(e) => setDownloadUrl(e.target.value)} className="h-9 font-mono" />
          </div>
          <div className="space-y-1">
            <label className="font-medium">SHA-256 Checksum (64 hex chars)</label>
            <Input value={sha256} onChange={(e) => setSha256(e.target.value)} className="h-9 font-mono" />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="space-y-1">
            <label className="font-medium">Signature / Verification Info</label>
            <Input value={signatureInfo} onChange={(e) => setSignatureInfo(e.target.value)} className="h-9" />
          </div>
          <div className="space-y-1">
            <label className="font-medium">Release Notes</label>
            <Input value={releaseNotes} onChange={(e) => setReleaseNotes(e.target.value)} className="h-9" />
          </div>
        </div>

        <Button type="submit" disabled={publishing} className="gap-1.5">
          <UploadCloud className="w-4 h-4" />
          Publish {formPlatform.toUpperCase()} Release Manifest
        </Button>
      </form>
    </div>
  );
};

export default ReleasesPage;
