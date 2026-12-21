import { EndpointAlertRecord, EndpointRecord } from "./sentinelFirebaseRepo";
import { NexInstalledAppRecord } from "./sentinelNexRepo";

export interface RiskSignalReason {
  id: string;
  label: string;
  points: number;
  severity: "low" | "medium" | "high" | "critical";
  recommendation: string;
}

export interface EndpointRiskAssessment {
  score: number;
  category: "low" | "medium" | "high" | "critical";
  reasons: RiskSignalReason[];
  recommendations: string[];
  calculatedAt: Date;
}

export interface VulnerabilityFinding {
  cveId: string;
  packageName: string;
  installedVersion: string;
  fixedVersion: string;
  cvssScore: number;
  severity: "low" | "medium" | "high" | "critical";
  knownExploited: boolean;
  summary: string;
  remediation: string;
}

interface CveAdvisoryRule {
  cveId: string;
  matchPattern: RegExp;
  minAffectedVersion: string;
  fixedVersion: string;
  cvssScore: number;
  severity: "low" | "medium" | "high" | "critical";
  knownExploited: boolean;
  summary: string;
  remediation: string;
}

const CVE_ADVISORIES: CveAdvisoryRule[] = [
  {
    cveId: "CVE-2024-7971",
    matchPattern: /google chrome/i,
    minAffectedVersion: "70.0.0",
    fixedVersion: "128.0.6613.84",
    cvssScore: 8.8,
    severity: "high",
    knownExploited: true,
    summary: "V8 type confusion in Google Chrome allowing remote code execution.",
    remediation: "Update Google Chrome to 128.0.6613.84 or newer.",
  },
  {
    cveId: "CVE-2024-43461",
    matchPattern: /microsoft edge/i,
    minAffectedVersion: "80.0.0",
    fixedVersion: "128.0.2739.79",
    cvssScore: 8.8,
    severity: "high",
    knownExploited: true,
    summary: "MSHTML / Chromium spoofing & memory corruption vulnerability.",
    remediation: "Update Microsoft Edge to 128.0.2739.79 or newer.",
  },
  {
    cveId: "CVE-2024-9680",
    matchPattern: /mozilla firefox/i,
    minAffectedVersion: "60.0.0",
    fixedVersion: "131.0.2",
    cvssScore: 9.8,
    severity: "critical",
    knownExploited: true,
    summary: "Use-after-free in Firefox Animation timelines exploited in the wild.",
    remediation: "Update Mozilla Firefox to 131.0.2 or newer.",
  },
  {
    cveId: "CVE-2024-11477",
    matchPattern: /7-zip/i,
    minAffectedVersion: "9.0.0",
    fixedVersion: "24.07",
    cvssScore: 7.8,
    severity: "high",
    knownExploited: false,
    summary: "Zstandard decompression integer underflow leading to RCE in 7-Zip.",
    remediation: "Upgrade 7-Zip to version 24.07 or newer.",
  },
  {
    cveId: "CVE-2023-38831",
    matchPattern: /winrar/i,
    minAffectedVersion: "4.0.0",
    fixedVersion: "6.23",
    cvssScore: 7.8,
    severity: "high",
    knownExploited: true,
    summary: "WinRAR archive spoofing remote code execution vulnerability.",
    remediation: "Upgrade WinRAR to 6.23+ (7.01 recommended).",
  },
  {
    cveId: "CVE-2024-31497",
    matchPattern: /putty/i,
    minAffectedVersion: "0.50",
    fixedVersion: "0.81",
    cvssScore: 7.5,
    severity: "high",
    knownExploited: false,
    summary: "PuTTY P-521 ECDSA private key recovery vulnerability.",
    remediation: "Upgrade PuTTY to 0.81+ and rotate exposed SSH keys.",
  },
  {
    cveId: "CVE-2024-32002",
    matchPattern: /^git(\s|$)/i,
    minAffectedVersion: "2.0.0",
    fixedVersion: "2.45.1",
    cvssScore: 9.0,
    severity: "critical",
    knownExploited: false,
    summary: "Git symlink submodule clone remote code execution.",
    remediation: "Upgrade Git for Windows to 2.45.1 or newer.",
  },
  {
    cveId: "CVE-2024-45230",
    matchPattern: /node\.js/i,
    minAffectedVersion: "12.0.0",
    fixedVersion: "20.17.0",
    cvssScore: 7.5,
    severity: "high",
    knownExploited: false,
    summary: "Node.js HTTP/2 and permission model bypass vulnerabilities.",
    remediation: "Upgrade Node.js to 20.17.0+ LTS or 22.x.",
  },
];

export function compareVersionsNumeric(a: string, b: string): number {
  const pa = a.replace(/[^0-9.]/g, "").split(".").filter(Boolean).map((n) => parseInt(n, 10) || 0);
  const pb = b.replace(/[^0-9.]/g, "").split(".").filter(Boolean).map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va !== vb) return va - vb;
  }
  return 0;
}

export function correlateSoftwareVulnerabilities(apps: NexInstalledAppRecord[]): VulnerabilityFinding[] {
  const findings: VulnerabilityFinding[] = [];
  for (const app of apps) {
    if (!app.version || !/^\d+(\.\d+)+/.test(app.version.trim())) continue;
    for (const rule of CVE_ADVISORIES) {
      if (
        rule.matchPattern.test(app.name) &&
        compareVersionsNumeric(app.version, rule.minAffectedVersion) >= 0 &&
        compareVersionsNumeric(app.version, rule.fixedVersion) < 0
      ) {
        findings.push({
          cveId: rule.cveId,
          packageName: app.name,
          installedVersion: app.version,
          fixedVersion: rule.fixedVersion,
          cvssScore: rule.cvssScore,
          severity: rule.severity,
          knownExploited: rule.knownExploited,
          summary: rule.summary,
          remediation: rule.remediation,
        });
      }
    }
  }
  return findings.sort((a, b) => b.cvssScore - a.cvssScore);
}

export function computeEndpointRiskScore(
  endpoint: EndpointRecord,
  openAlerts: EndpointAlertRecord[],
  vulns: VulnerabilityFinding[] = []
): EndpointRiskAssessment {
  const reasons: RiskSignalReason[] = [];
  const epAlerts = openAlerts.filter((a) => a.endpointId === endpoint.endpointId && a.status === "open");

  const critAlerts = epAlerts.filter((a) => a.severity === "critical");
  const highAlerts = epAlerts.filter((a) => a.severity === "high");
  const medAlerts = epAlerts.filter((a) => a.severity === "medium");

  if (critAlerts.length > 0) {
    reasons.push({
      id: "crit-alerts",
      label: `${critAlerts.length} critical open security alert(s)`,
      points: Math.min(45, critAlerts.length * 25),
      severity: "critical",
      recommendation: "Triage critical alerts immediately and isolate endpoint if active compromise is confirmed.",
    });
  }
  if (highAlerts.length > 0) {
    reasons.push({
      id: "high-alerts",
      label: `${highAlerts.length} high-severity open alert(s)`,
      points: Math.min(30, highAlerts.length * 15),
      severity: "high",
      recommendation: "Investigate high-severity detections and terminate malicious processes if verified.",
    });
  }
  if (medAlerts.length > 0) {
    reasons.push({
      id: "med-alerts",
      label: `${medAlerts.length} medium-severity open alert(s)`,
      points: Math.min(15, medAlerts.length * 7),
      severity: "medium",
      recommendation: "Review medium alerts in Detection Intelligence.",
    });
  }

  if (!endpoint.firewallEnabled) {
    reasons.push({
      id: "fw-disabled",
      label: "Host firewall is disabled",
      points: 15,
      severity: "high",
      recommendation: "Enable host firewall profile via Firewall Control.",
    });
  }

  const riskyProcs = (endpoint.processTree || []).filter((p) => p.riskLevel === "high" || p.riskLevel === "suspicious");
  if (riskyProcs.length > 0) {
    reasons.push({
      id: "risky-procs",
      label: `${riskyProcs.length} suspicious/high-risk process(es) active (${riskyProcs.slice(0, 2).map((p) => p.name).join(", ")})`,
      points: Math.min(20, riskyProcs.length * 10),
      severity: riskyProcs.some((p) => p.riskLevel === "high") ? "high" : "medium",
      recommendation: "Inspect Process Tree and terminate unauthorized binaries.",
    });
  }

  const drift = endpoint.fimSummary?.driftCount || 0;
  if (drift > 0) {
    reasons.push({
      id: "fim-drift",
      label: `${drift} file integrity change(s) detected`,
      points: drift >= 10 ? 15 : 8,
      severity: drift >= 10 ? "high" : "medium",
      recommendation: "Audit modified/created files in Forensics & FIM Timeline.",
    });
  }

  const riskyPorts = new Set([445, 3389, 23, 4444, 1337, 5900]);
  const exposedConns = (endpoint.activeConnections || []).filter((c) => riskyPorts.has(c.remotePort) || riskyPorts.has(c.localPort));
  if (exposedConns.length > 0) {
    reasons.push({
      id: "risky-ports",
      label: `${exposedConns.length} connection(s) on sensitive/high-risk ports (RDP/SMB/Telnet/C2)`,
      points: 8,
      severity: "medium",
      recommendation: "Block unauthorized ports or remote IPs in Firewall Control.",
    });
  }

  if (vulns.length > 0) {
    const kevCount = vulns.filter((v) => v.knownExploited).length;
    const pts = Math.min(20, vulns.reduce((acc, v) => acc + (v.severity === "critical" ? 10 : 6), 0));
    reasons.push({
      id: "cves",
      label: `${vulns.length} known CVE(s) in installed software${kevCount > 0 ? ` (${kevCount} CISA KEV)` : ""}`,
      points: pts,
      severity: kevCount > 0 ? "high" : "medium",
      recommendation: `Patch outdated packages (${vulns.slice(0, 2).map((v) => v.packageName).join(", ")}).`,
    });
  }

  if (endpoint.computedStatus === "stale" || endpoint.computedStatus === "error") {
    reasons.push({
      id: "telemetry-health",
      label: `Endpoint telemetry state is ${endpoint.computedStatus.toUpperCase()}`,
      points: 6,
      severity: "low",
      recommendation: "Verify agent connectivity and sync status.",
    });
  }

  const score = Math.min(100, reasons.reduce((sum, r) => sum + r.points, 0));
  const category: EndpointRiskAssessment["category"] =
    score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";

  return {
    score,
    category,
    reasons,
    recommendations: Array.from(new Set(reasons.map((r) => r.recommendation))),
    calculatedAt: new Date(),
  };
}

export interface MitreMapping {
  tactic: string;
  techniqueId: string;
  techniqueName: string;
}

export function mapAlertToMitre(ruleId: string, reason: string): MitreMapping {
  const r = `${ruleId} ${reason}`.toLowerCase();
  if (r.includes("fim")) {
    return { tactic: "Impact / Defense Evasion", techniqueId: "T1565", techniqueName: "Data Manipulation (File Integrity)" };
  }
  if (r.includes("login") || r.includes("brute") || r.includes("4625")) {
    return { tactic: "Credential Access", techniqueId: "T1110", techniqueName: "Brute Force" };
  }
  if (r.includes("powershell") || r.includes("cmd") || r.includes("script") || r.includes("proc")) {
    return { tactic: "Execution", techniqueId: "T1059", techniqueName: "Command and Scripting Interpreter" };
  }
  if (r.includes("nex") || r.includes("kiosk")) {
    return { tactic: "Defense Evasion", techniqueId: "T1562", techniqueName: "Impair Defenses" };
  }
  return { tactic: "Discovery / Command & Control", techniqueId: "T1071", techniqueName: "Application Layer Protocol" };
}
