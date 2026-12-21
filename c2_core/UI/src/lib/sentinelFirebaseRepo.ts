import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  writeBatch,
  Timestamp,
  limit,
  Unsubscribe,
} from "firebase/firestore";
import { db } from "./firebase";

export type EndpointComputedStatus =
  | "enrolled"
  | "online"
  | "stale"
  | "offline"
  | "revoked"
  | "error";

export interface EndpointConnectionRecord {
  protocol: string;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  remoteHost?: string;
  state: string;
  processId?: number;
  processName?: string;
  browserUrl?: string;
  browserDomain?: string;
  urlSource?: string;
}

export interface DeviceSensorsRecord {
  batteryPercent?: number | null;
  isCharging?: boolean | null;
  powerSource?: string;
  cameraInUse?: boolean;
  cameraApp?: string;
  microphoneInUse?: boolean;
  microphoneApp?: string;
  locationStatus?: string;
  firewallProfilesSummary?: string;
  hostIsolated?: boolean;
}

export const SENTINEL_TELEGRAM_CHAT_URL = "https://web.telegram.org/k/#@monish_srm_bot";

export interface OwnerAiSettingsRecord {
  provider: "groq" | "openai" | "custom";
  apiKey: string;
  model: string;
  customBaseUrl?: string;
  updatedAt?: Date;
}

export interface OwnerTelegramSettingsRecord {
  botToken: string;
  chatId: string;
  captureOnUnlock: boolean;
  photoCount: number;
  screenshotIntervalSeconds?: number;
  updatedAt?: Date;
}

export interface DesiredFirewallPolicyRecord {
  id: string;
  targetEndpointId: string;
  action: string;
  targetIp?: string | null;
  targetPort?: number | null;
  protocol?: string | null;
  programPath?: string | null;
  profileName?: string | null;
  direction?: string;
  reason: string;
  approved: boolean;
  createdAt: Date;
  expiresAt: Date;
}

export interface ProcessNodeRecord {
  pid: number;
  parentPid: number;
  name: string;
  parentName?: string;
  executablePath?: string;
  commandLine?: string;
  sessionId?: number;
  memoryMb?: number;
  riskLevel: "clean" | "suspicious" | "high" | string;
  riskReason?: string;
}

export interface LoginEventRecord {
  eventId: number;
  eventTime: Date;
  username: string;
  logonType: number;
  logonTypeLabel: string;
  sourceIp: string;
  status: string;
  anomalyRule?: string;
  severity?: string;
}

export interface FimChangeRecord {
  filePath: string;
  changeType: "modified" | "created" | "deleted" | string;
  previousSha256?: string;
  currentSha256?: string;
  fileSize?: number;
  detectedAt: Date;
}

export interface FimSummaryRecord {
  monitoredDirectories: string[];
  trackedFileCount: number;
  lastScanAt?: Date;
  driftCount: number;
  recentChanges: FimChangeRecord[];
}

export type IncidentStatus = "open" | "investigating" | "contained" | "resolved" | "closed";

export interface IncidentTimelineEntry {
  timestamp: string;
  actor: string;
  action: string;
  note: string;
}

export interface SecurityIncidentRecord {
  id: string;
  title: string;
  description: string;
  status: IncidentStatus;
  severity: "low" | "medium" | "high" | "critical";
  category: string;
  endpointId?: string;
  endpointHostname?: string;
  mitreTechniques: string[];
  linkedAlertIds: string[];
  sourceIps: string[];
  assignedTo: string;
  timeline: IncidentTimelineEntry[];
  createdAt: Date;
  updatedAt: Date;
}

export interface NexInstalledAppRecord {
  packageId: string;
  name: string;
  version: string;
  publisher: string;
  category: string;
  executablePath: string;
  installLocation: string;
  platform: "windows" | "android" | string;
  isSystemApp: boolean;
  launchable?: boolean;
  iconBase64?: string;
}

export interface ScreenMonitorStateRecord {
  active: boolean;
  sessionId?: string;
  mode?: string;
  consentGranted?: boolean;
  intervalSeconds?: number;
  frameWidth?: number;
  frameHeight?: number;
  frameUpdatedAt?: Date | null;
  lastScreenshotAt?: Date | null;
  telegramStatus?: string;
  telegramDeliveredCount?: number;
  telegramError?: string;
  lastError?: string;
}

export interface EndpointUpdateStatusRecord {
  availableVersion?: string;
  updateState: "up_to_date" | "update_available" | "downloading" | "installing" | "updated" | "failed" | string;
  lastCheckedAt?: Date | null;
  errorMessage?: string;
}

export interface NexCapabilityRecord {
  platform: string;
  windowsEdition?: string;
  editionFamily: string;
  isElevatedService?: boolean;
  appLockerSupported?: boolean;
  appIdSvcRunning?: boolean;
  shellLauncherSupported?: boolean;
  registryPoliciesSupported?: boolean;
  processGuardSupported?: boolean;
  isDeviceOwner?: boolean;
  isProfileOwner?: boolean;
  isDeviceAdmin?: boolean;
  lockTaskPermitted?: boolean;
  packageSuspensionSupported?: boolean;
  persistentHomeSupported?: boolean;
  summaryNote: string;
}

export interface NexEndpointStateRecord {
  mode: "normal" | "protected" | string;
  requestedMode?: "normal" | "protected" | string;
  activePolicyId: string;
  activePolicyVersion: number;
  lastDeploymentId: string;
  enforcementStatus: string;
  enforcementMethod: string;
  complianceDetail: string;
  appCount?: number;
  inventoryHash?: string;
  inventoryUpdatedAt?: Date | null;
  lastTransitionAt?: Date | null;
  capabilities?: NexCapabilityRecord;
}

export interface EndpointRecord {
  id: string;
  endpointId: string;
  hostname: string;
  osVersion: string;
  osBuild?: string;
  agentVersion: string;
  agentIntegrityHash?: string;
  lastSeenAt?: Date | null;
  uptimeSeconds?: number;
  computedStatus: EndpointComputedStatus;
  syncState?: string;
  pendingQueueCount?: number;
  firewallEnabled?: boolean;
  revoked?: boolean;
  deviceSensors?: DeviceSensorsRecord;
  activeConnections?: EndpointConnectionRecord[];
  processTree?: ProcessNodeRecord[];
  loginEvents?: LoginEventRecord[];
  fimSummary?: FimSummaryRecord;
  installedApps?: NexInstalledAppRecord[];
  nexState?: NexEndpointStateRecord;
  updateStatus?: EndpointUpdateStatusRecord;
  screenMonitorState?: ScreenMonitorStateRecord;
  latestMetrics?: {
    cpuPercent: number;
    memoryPercent: number;
    memoryUsedMb: number;
    memoryTotalMb: number;
    diskPercent: number;
    diskFreeGb: number;
    diskTotalGb: number;
    processCount: number;
    networkTxBytesPerSec: number;
    networkRxBytesPerSec: number;
  };
}

export interface EndpointAlertRecord {
  id: string;
  endpointId: string;
  ruleId: string;
  ruleVersion: string;
  severity: "low" | "medium" | "high" | "critical";
  eventTime: Date;
  reason: string;
  confidenceNotes?: string;
  enforced: boolean;
  status: string;
  evidence?: Record<string, string>;
}

export interface FirewallPolicyAck {
  id: string;
  policyId: string;
  endpointId: string;
  state: "received" | "applied" | "rejected" | "expired" | "failed";
  message: string;
  acknowledgedAt: Date;
}

export function deriveEndpointStatus(
  lastSeenAt: Date | null | undefined,
  healthState?: string,
  hasMetrics = false,
  revoked = false
): EndpointComputedStatus {
  if (revoked) {
    return "revoked";
  }
  if (healthState === "auth_failure" || healthState === "unhealthy" || healthState === "error") {
    return "error";
  }
  if (!lastSeenAt || !hasMetrics) return "enrolled";

  const ageSeconds = (Date.now() - lastSeenAt.getTime()) / 1000;
  if (ageSeconds <= 120) return "online";
  if (ageSeconds <= 300) return "stale";
  return "offline";
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const hashBuffer = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function generateRandomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function createEndpointEnrollment(
  ownerUid: string,
  label = "Windows Endpoint",
  ttlMinutes = 15
): Promise<{ pairingToken: string; expiresAt: Date; ownerUid: string }> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  const safeTtlMinutes = Math.max(5, Math.min(43200, ttlMinutes));
  const pairingToken = generateRandomToken(24);
  const tokenHash = await sha256Hex(pairingToken);
  const expiresAt = new Date(Date.now() + safeTtlMinutes * 60 * 1000);

  await setDoc(doc(db, "enrollments", tokenHash), {
    ownerUid,
    createdAt: serverTimestamp(),
    expiresAt: Timestamp.fromDate(expiresAt),
    used: false,
    claimedByAgentUid: null,
    claimedEndpointId: null,
    label: label.slice(0, 128),
  });

  return { pairingToken, expiresAt, ownerUid };
}

export function subscribeEndpoints(
  ownerUid: string,
  onUpdate: (endpoints: EndpointRecord[]) => void,
  onError?: (err: Error) => void
): Unsubscribe {
  if (!db) {
    return () => {};
  }
  const q = collection(db, "users", ownerUid, "endpoints");
  return onSnapshot(
    q,
    (snapshot) => {
      const list: EndpointRecord[] = snapshot.docs.map((d) => {
        const data = d.data();
        const lastSeenAt = data.lastSeenAt?.toDate ? data.lastSeenAt.toDate() : null;
        return {
          id: d.id,
          endpointId: data.endpointId || d.id,
          hostname: data.hostname || "Unknown Host",
          osVersion: data.osVersion || "Windows",
          osBuild: data.osBuild,
          agentVersion: data.agentVersion || "1.0.0",
          agentIntegrityHash: data.agentIntegrityHash,
          lastSeenAt,
          uptimeSeconds: data.uptimeSeconds,
          computedStatus: deriveEndpointStatus(
            lastSeenAt,
            data.healthState,
            Boolean(data.latestMetrics),
            Boolean(data.revoked)
          ),
          syncState: data.syncState || "unknown",
          pendingQueueCount: data.pendingQueueCount ?? 0,
          firewallEnabled: data.firewallEnabled,
          revoked: Boolean(data.revoked),
          deviceSensors: data.deviceSensors
            ? {
                batteryPercent:
                  data.deviceSensors.batteryPercent !== undefined && data.deviceSensors.batteryPercent !== null
                    ? Number(data.deviceSensors.batteryPercent)
                    : null,
                isCharging:
                  data.deviceSensors.isCharging !== undefined && data.deviceSensors.isCharging !== null
                    ? Boolean(data.deviceSensors.isCharging)
                    : null,
                powerSource: data.deviceSensors.powerSource ? String(data.deviceSensors.powerSource) : undefined,
                cameraInUse: Boolean(data.deviceSensors.cameraInUse),
                cameraApp: data.deviceSensors.cameraApp ? String(data.deviceSensors.cameraApp) : undefined,
                microphoneInUse: Boolean(data.deviceSensors.microphoneInUse),
                microphoneApp: data.deviceSensors.microphoneApp ? String(data.deviceSensors.microphoneApp) : undefined,
                locationStatus: data.deviceSensors.locationStatus ? String(data.deviceSensors.locationStatus) : undefined,
                firewallProfilesSummary: data.deviceSensors.firewallProfilesSummary
                  ? String(data.deviceSensors.firewallProfilesSummary)
                  : undefined,
                hostIsolated: Boolean(data.deviceSensors.hostIsolated),
              }
            : undefined,
          activeConnections: Array.isArray(data.activeConnections)
            ? data.activeConnections.map((c: Record<string, unknown>) => ({
                protocol: String(c.protocol || "TCP"),
                localAddress: String(c.localAddress || ""),
                localPort: Number(c.localPort || 0),
                remoteAddress: String(c.remoteAddress || ""),
                remotePort: Number(c.remotePort || 0),
                remoteHost: c.remoteHost ? String(c.remoteHost) : undefined,
                state: String(c.state || ""),
                processId: c.processId !== undefined ? Number(c.processId) : undefined,
                processName: c.processName ? String(c.processName) : undefined,
              }))
            : [],
          processTree: Array.isArray(data.processTree)
            ? data.processTree.map((p: Record<string, unknown>) => ({
                pid: Number(p.pid || 0),
                parentPid: Number(p.parentPid || 0),
                name: String(p.name || "unknown"),
                parentName: p.parentName ? String(p.parentName) : undefined,
                executablePath: p.executablePath ? String(p.executablePath) : undefined,
                commandLine: p.commandLine ? String(p.commandLine) : undefined,
                sessionId: p.sessionId !== undefined ? Number(p.sessionId) : undefined,
                memoryMb: p.memoryMb !== undefined ? Number(p.memoryMb) : undefined,
                riskLevel: String(p.riskLevel || "clean"),
                riskReason: p.riskReason ? String(p.riskReason) : undefined,
              }))
            : [],
          loginEvents: Array.isArray(data.loginEvents)
            ? data.loginEvents.map((le: Record<string, unknown>) => {
                const rawTs = le.eventTime as { toDate?: () => Date } | string | undefined;
                const parsedTime =
                  rawTs && typeof rawTs === "object" && typeof rawTs.toDate === "function"
                    ? rawTs.toDate()
                    : typeof rawTs === "string"
                      ? new Date(rawTs)
                      : new Date();
                return {
                  eventId: Number(le.eventId || 0),
                  eventTime: parsedTime,
                  username: String(le.username || "unknown"),
                  logonType: Number(le.logonType || 0),
                  logonTypeLabel: String(le.logonTypeLabel || ""),
                  sourceIp: String(le.sourceIp || "-"),
                  status: String(le.status || "Success"),
                  anomalyRule: le.anomalyRule ? String(le.anomalyRule) : undefined,
                  severity: le.severity ? String(le.severity) : undefined,
                };
              })
            : [],
          fimSummary: data.fimSummary
            ? {
                monitoredDirectories: Array.isArray(data.fimSummary.monitoredDirectories)
                  ? data.fimSummary.monitoredDirectories.map((m: unknown) => String(m))
                  : [],
                trackedFileCount: Number(data.fimSummary.trackedFileCount || 0),
                lastScanAt: data.fimSummary.lastScanAt?.toDate
                  ? data.fimSummary.lastScanAt.toDate()
                  : undefined,
                driftCount: Number(data.fimSummary.driftCount || 0),
                recentChanges: Array.isArray(data.fimSummary.recentChanges)
                  ? data.fimSummary.recentChanges.map((fc: Record<string, unknown>) => {
                      const rawDet = fc.detectedAt as { toDate?: () => Date } | string | undefined;
                      const dt =
                        rawDet && typeof rawDet === "object" && typeof rawDet.toDate === "function"
                          ? rawDet.toDate()
                          : typeof rawDet === "string"
                            ? new Date(rawDet)
                            : new Date();
                      return {
                        filePath: String(fc.filePath || ""),
                        changeType: String(fc.changeType || "modified"),
                        previousSha256: fc.previousSha256 ? String(fc.previousSha256) : undefined,
                        currentSha256: fc.currentSha256 ? String(fc.currentSha256) : undefined,
                        fileSize: fc.fileSize !== undefined ? Number(fc.fileSize) : undefined,
                        detectedAt: dt,
                      };
                    })
                  : [],
              }
            : undefined,
          installedApps: Array.isArray(data.installedApps)
            ? data.installedApps.map((app: Record<string, unknown>) => ({
                packageId: String(app.packageId || ""),
                name: String(app.name || app.packageId || "Application"),
                version: String(app.version || ""),
                publisher: String(app.publisher || ""),
                category: String(app.category || "Application"),
                executablePath: String(app.executablePath || ""),
                installLocation: String(app.installLocation || ""),
                platform: String(app.platform || "windows"),
                isSystemApp: Boolean(app.isSystemApp),
                launchable: app.launchable !== undefined ? Boolean(app.launchable) : Boolean(app.executablePath || app.packageId),
                iconBase64: app.iconBase64 ? String(app.iconBase64) : undefined,
              }))
            : [],
          nexState: data.nexState
            ? (() => {
                const rawTrans = data.nexState.lastTransitionAt as
                  | { toDate?: () => Date }
                  | string
                  | undefined;
                const transDate =
                  rawTrans && typeof rawTrans === "object" && typeof rawTrans.toDate === "function"
                    ? rawTrans.toDate()
                    : typeof rawTrans === "string"
                      ? new Date(rawTrans)
                      : null;
                const rawInvUpd = data.nexState.inventoryUpdatedAt as
                  | { toDate?: () => Date }
                  | string
                  | undefined;
                const invDate =
                  rawInvUpd && typeof rawInvUpd === "object" && typeof rawInvUpd.toDate === "function"
                    ? rawInvUpd.toDate()
                    : typeof rawInvUpd === "string"
                      ? new Date(rawInvUpd)
                      : null;
                const cap = data.nexState.capabilities as Record<string, unknown> | undefined;
                return {
                  mode: String(data.nexState.mode || "normal"),
                  requestedMode: data.nexState.requestedMode ? String(data.nexState.requestedMode) : undefined,
                  activePolicyId: String(data.nexState.activePolicyId || ""),
                  activePolicyVersion: Number(data.nexState.activePolicyVersion || 0),
                  lastDeploymentId: String(data.nexState.lastDeploymentId || ""),
                  enforcementStatus: String(data.nexState.enforcementStatus || "normal"),
                  enforcementMethod: String(data.nexState.enforcementMethod || ""),
                  complianceDetail: String(data.nexState.complianceDetail || ""),
                  appCount: data.nexState.appCount !== undefined ? Number(data.nexState.appCount) : undefined,
                  inventoryHash: data.nexState.inventoryHash ? String(data.nexState.inventoryHash) : undefined,
                  inventoryUpdatedAt: invDate,
                  lastTransitionAt: transDate,
                  capabilities: cap
                    ? {
                        platform: String(cap.platform || "unknown"),
                        windowsEdition: cap.windowsEdition ? String(cap.windowsEdition) : undefined,
                        editionFamily: String(cap.editionFamily || "Standard"),
                        isElevatedService: Boolean(cap.isElevatedService),
                        appLockerSupported: Boolean(cap.appLockerSupported),
                        appIdSvcRunning: Boolean(cap.appIdSvcRunning),
                        shellLauncherSupported: Boolean(cap.shellLauncherSupported),
                        registryPoliciesSupported: Boolean(cap.registryPoliciesSupported),
                        processGuardSupported: Boolean(cap.processGuardSupported),
                        isDeviceOwner: Boolean(cap.isDeviceOwner),
                        isProfileOwner: Boolean(cap.isProfileOwner),
                        isDeviceAdmin: Boolean(cap.isDeviceAdmin),
                        lockTaskPermitted: Boolean(cap.lockTaskPermitted),
                        packageSuspensionSupported: Boolean(cap.packageSuspensionSupported),
                        persistentHomeSupported: Boolean(cap.persistentHomeSupported),
                        summaryNote: String(cap.summaryNote || ""),
                      }
                    : undefined,
                };
              })()
            : undefined,
          updateStatus: data.updateStatus
            ? {
                availableVersion: data.updateStatus.availableVersion
                  ? String(data.updateStatus.availableVersion)
                  : undefined,
                updateState: String(data.updateStatus.updateState || "up_to_date"),
                lastCheckedAt: data.updateStatus.lastCheckedAt?.toDate
                  ? data.updateStatus.lastCheckedAt.toDate()
                  : null,
                errorMessage: data.updateStatus.errorMessage
                  ? String(data.updateStatus.errorMessage)
                  : undefined,
              }
            : undefined,
          screenMonitorState: data.screenMonitorState
            ? {
                active: Boolean(data.screenMonitorState.active),
                sessionId: data.screenMonitorState.sessionId
                  ? String(data.screenMonitorState.sessionId)
                  : undefined,
                mode: data.screenMonitorState.mode ? String(data.screenMonitorState.mode) : undefined,
                consentGranted:
                  data.screenMonitorState.consentGranted !== undefined
                    ? Boolean(data.screenMonitorState.consentGranted)
                    : undefined,
                intervalSeconds:
                  data.screenMonitorState.intervalSeconds !== undefined
                    ? Number(data.screenMonitorState.intervalSeconds)
                    : 5,
                frameWidth:
                  data.screenMonitorState.frameWidth !== undefined
                    ? Number(data.screenMonitorState.frameWidth)
                    : undefined,
                frameHeight:
                  data.screenMonitorState.frameHeight !== undefined
                    ? Number(data.screenMonitorState.frameHeight)
                    : undefined,
                frameUpdatedAt: data.screenMonitorState.frameUpdatedAt?.toDate
                  ? data.screenMonitorState.frameUpdatedAt.toDate()
                  : null,
                lastScreenshotAt: data.screenMonitorState.lastScreenshotAt?.toDate
                  ? data.screenMonitorState.lastScreenshotAt.toDate()
                  : null,
                telegramStatus: data.screenMonitorState.telegramStatus
                  ? String(data.screenMonitorState.telegramStatus)
                  : undefined,
                telegramDeliveredCount:
                  data.screenMonitorState.telegramDeliveredCount !== undefined
                    ? Number(data.screenMonitorState.telegramDeliveredCount)
                    : 0,
                telegramError: data.screenMonitorState.telegramError
                  ? String(data.screenMonitorState.telegramError)
                  : undefined,
                lastError: data.screenMonitorState.lastError
                  ? String(data.screenMonitorState.lastError)
                  : undefined,
              }
            : undefined,
          latestMetrics: data.latestMetrics,
        };
      });
      onUpdate(list);
    },
    (err) => onError?.(err)
  );
}

export function subscribeEndpointAlerts(
  ownerUid: string,
  endpointId: string,
  onUpdate: (alerts: EndpointAlertRecord[]) => void
): Unsubscribe {
  if (!db) {
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "alerts"),
    orderBy("eventTime", "desc"),
    limit(50)
  );
  return onSnapshot(q, (snapshot) => {
    const alerts: EndpointAlertRecord[] = snapshot.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        endpointId: data.endpointId || endpointId,
        ruleId: data.ruleId || "UNKNOWN",
        ruleVersion: data.ruleVersion || "1.0.0",
        severity: data.severity || "medium",
        eventTime: data.eventTime?.toDate ? data.eventTime.toDate() : new Date(),
        reason: data.reason || "",
        confidenceNotes: data.confidenceNotes,
        enforced: Boolean(data.enforced),
        status: data.status || "open",
        evidence: data.evidence || {},
      };
    });
    onUpdate(alerts);
  });
}

export type EndpointPolicyAction =
  | "block_ip"
  | "unblock_ip"
  | "block_port"
  | "unblock_port"
  | "block_app"
  | "unblock_app"
  | "enable_rule"
  | "disable_rule"
  | "enable_firewall_profile"
  | "isolate_host"
  | "unisolate_host"
  | "query_status"
  | "sync_now"
  | "unenroll_agent"
  | "lock_screen"
  | "configure_telegram"
  | "run_fim_scan"
  | "update_fim_paths"
  | "configure_nex_key"
  | "refresh_inventory"
  | "update_agent"
  | "start_screen_monitor"
  | "stop_screen_monitor"
  | "capture_screenshot_now";

export async function createSafeFirewallPolicy(params: {
  ownerUid: string;
  endpointId: string;
  action: EndpointPolicyAction;
  targetIp?: string;
  targetPort?: number;
  protocol?: "TCP" | "UDP" | "ANY";
  programPath?: string;
  profileName?: "domain" | "private" | "public" | "all";
  ruleName?: string;
  direction?: "Inbound" | "Outbound" | "Both";
  reason: string;
  ttlMinutes?: number;
  captureUnlockPhotos?: boolean;
  photoCount?: number;
  intervalSeconds?: number;
  telegramBotToken?: string;
  telegramChatId?: string;
  targetPaths?: string[];
}): Promise<string> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  const policyId = `pol_${Date.now()}_${generateRandomToken(4)}`;
  const expiresAt = new Date(Date.now() + (params.ttlMinutes ?? 60) * 60 * 1000);

  await setDoc(
    doc(db, "users", params.ownerUid, "endpoints", params.endpointId, "policies", policyId),
    {
      targetEndpointId: params.endpointId,
      action: params.action,
      targetIp: params.targetIp || null,
      targetPort: params.targetPort ?? null,
      protocol: params.protocol || null,
      programPath: params.programPath || null,
      profileName: params.profileName || null,
      ruleName: params.ruleName || null,
      direction: params.direction || "Outbound",
      reason: params.reason.slice(0, 500),
      createdBy: params.ownerUid,
      approved: true,
      version: 1,
      captureUnlockPhotos: Boolean(params.captureUnlockPhotos),
      photoCount: params.photoCount ?? (params.captureUnlockPhotos ? 3 : 0),
      intervalSeconds: params.intervalSeconds ?? null,
      // Never store raw Telegram bot tokens in Firestore policy documents
      telegramBotToken: null,
      telegramChatId: null,
      targetPaths: params.targetPaths?.length ? params.targetPaths : null,
      createdAt: serverTimestamp(),
      expiresAt: Timestamp.fromDate(expiresAt),
    }
  );

  await setDoc(doc(db, "users", params.ownerUid, "audit", `aud_${policyId}`), {
    actorUid: params.ownerUid,
    targetEndpointId: params.endpointId,
    policyId,
    action: params.action,
    targetIp: params.targetIp || null,
    reason: params.reason.slice(0, 500),
    createdAt: serverTimestamp(),
  });

  return policyId;
}

export async function dispatchRemoteScreenLock(params: {
  ownerUid: string;
  endpointId: string;
  reason?: string;
  telegramOverride?: OwnerTelegramSettingsRecord | null;
}): Promise<{ policyId: string; unlockCaptureArmed: boolean }> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  let tg = params.telegramOverride ?? null;
  if (!tg) {
    const snap = await getDoc(doc(db, "users", params.ownerUid, "settings", "telegram"));
    if (snap.exists()) {
      const d = snap.data();
      tg = {
        botToken: String(d.botToken || ""),
        chatId: String(d.chatId || ""),
        captureOnUnlock: d.captureOnUnlock !== false,
        photoCount: Number(d.photoCount || 3),
      };
    }
  }
  const hasTg = Boolean(tg?.botToken?.trim() && tg?.chatId?.trim());
  const armed = Boolean((tg?.captureOnUnlock ?? true) && hasTg);
  const policyId = await createSafeFirewallPolicy({
    ownerUid: params.ownerUid,
    endpointId: params.endpointId,
    action: "lock_screen",
    reason: params.reason || "Remote screen lock with unlock photo protection",
    ttlMinutes: 15,
    captureUnlockPhotos: tg?.captureOnUnlock ?? true,
    photoCount: tg?.photoCount ?? 3,
    // Never embed botToken in Firestore policy payloads; server-side relay holds secrets
    telegramBotToken: undefined,
    telegramChatId: undefined,
  });
  return { policyId, unlockCaptureArmed: armed };
}

export function subscribeOwnerAiSettings(
  ownerUid: string,
  onUpdate: (settings: OwnerAiSettingsRecord | null) => void
): Unsubscribe {
  if (!db) return () => {};
  return onSnapshot(doc(db, "users", ownerUid, "settings", "ai"), (snap) => {
    if (!snap.exists()) {
      onUpdate(null);
      return;
    }
    const d = snap.data();
    onUpdate({
      provider: (d.provider as "groq" | "openai" | "custom") || "groq",
      apiKey: String(d.apiKey || ""),
      model: String(d.model || "llama-3.3-70b-versatile"),
      customBaseUrl: d.customBaseUrl ? String(d.customBaseUrl) : undefined,
      updatedAt: d.updatedAt?.toDate ? d.updatedAt.toDate() : undefined,
    });
  });
}

export async function saveOwnerAiSettings(
  ownerUid: string,
  settings: OwnerAiSettingsRecord | null
): Promise<void> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  const ref = doc(db, "users", ownerUid, "settings", "ai");
  if (!settings || !settings.apiKey.trim()) {
    await deleteDoc(ref);
    return;
  }
  await setDoc(ref, {
    provider: settings.provider,
    apiKey: settings.apiKey.trim(),
    model: settings.model.trim() || "llama-3.3-70b-versatile",
    customBaseUrl: settings.customBaseUrl?.trim() || null,
    updatedAt: serverTimestamp(),
  });
}

export function subscribeOwnerTelegramSettings(
  ownerUid: string,
  onUpdate: (settings: OwnerTelegramSettingsRecord | null) => void
): Unsubscribe {
  if (!db) return () => {};
  return onSnapshot(doc(db, "users", ownerUid, "settings", "telegram"), (snap) => {
    if (!snap.exists()) {
      onUpdate(null);
      return;
    }
    const d = snap.data();
    onUpdate({
      botToken: String(d.botToken || ""),
      chatId: String(d.chatId || ""),
      captureOnUnlock: d.captureOnUnlock !== false,
      photoCount: Number(d.photoCount || 3),
      screenshotIntervalSeconds: Number(d.screenshotIntervalSeconds || 5),
      updatedAt: d.updatedAt?.toDate ? d.updatedAt.toDate() : undefined,
    });
  });
}

export async function saveOwnerTelegramSettings(
  ownerUid: string,
  settings: OwnerTelegramSettingsRecord | null
): Promise<void> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  const ref = doc(db, "users", ownerUid, "settings", "telegram");
  if (!settings || (!settings.botToken.trim() && !settings.chatId.trim())) {
    await deleteDoc(ref);
    return;
  }
  await setDoc(ref, {
    botToken: settings.botToken.trim(),
    chatId: settings.chatId.trim(),
    captureOnUnlock: settings.captureOnUnlock !== false,
    photoCount: Math.max(1, Math.min(5, Number(settings.photoCount || 3))),
    screenshotIntervalSeconds: Math.max(3, Math.min(300, Number(settings.screenshotIntervalSeconds || 5))),
    updatedAt: serverTimestamp(),
  });
}

export async function setEndpointRevoked(
  ownerUid: string,
  endpointId: string,
  revoked: boolean
): Promise<void> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  await updateDoc(doc(db, "users", ownerUid, "endpoints", endpointId), { revoked });

  const auditId = `aud_${revoked ? "revoke" : "resume"}_${Date.now()}_${generateRandomToken(3)}`;
  await setDoc(doc(db, "users", ownerUid, "audit", auditId), {
    actorUid: ownerUid,
    targetEndpointId: endpointId,
    action: revoked ? "revoke_endpoint" : "resume_endpoint",
    targetIp: null,
    reason: revoked
      ? "Owner paused/revoked agent access from EDR console"
      : "Owner resumed agent access from EDR console",
    createdAt: serverTimestamp(),
  });
}

async function deleteSubcollectionDocs(ownerUid: string, endpointId: string, subcollection: string) {
  if (!db) return;
  const colRef = collection(db, "users", ownerUid, "endpoints", endpointId, subcollection);
  const snap = await getDocs(colRef);
  if (snap.empty) return;

  for (let i = 0; i < snap.docs.length; i += 350) {
    const batch = writeBatch(db);
    snap.docs.slice(i, i + 350).forEach((d) => batch.delete(d.ref));
    await batch.commit();
  }
}

export async function removeEndpointCompletely(
  ownerUid: string,
  endpointId: string,
  hostname: string
): Promise<void> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }

  for (const sub of [
    "alerts",
    "telemetry",
    "policies",
    "policyAcks",
    "nexDeployments",
    "nexAcks",
    "inventory",
    "screenStream",
    "screenCaptures",
  ]) {
    await deleteSubcollectionDocs(ownerUid, endpointId, sub);
  }

  await deleteDoc(doc(db, "users", ownerUid, "endpoints", endpointId));

  const auditId = `aud_remove_${Date.now()}_${generateRandomToken(3)}`;
  await setDoc(doc(db, "users", ownerUid, "audit", auditId), {
    actorUid: ownerUid,
    targetEndpointId: endpointId,
    action: "remove_endpoint",
    targetIp: null,
    reason: `Removed endpoint ${hostname} (${endpointId.slice(0, 12)}) and its subcollections from console`,
    createdAt: serverTimestamp(),
  });
}

export interface AuditLogRecord {
  id: string;
  actorUid: string;
  targetEndpointId?: string;
  policyId?: string;
  action: string;
  targetIp?: string | null;
  reason: string;
  createdAt: Date;
}

export interface TelemetrySampleRecord {
  id: string;
  endpointId: string;
  capturedAt: Date;
  cpuPercent: number;
  memoryPercent: number;
  diskPercent?: number;
  networkTxBytesPerSec?: number;
  networkRxBytesPerSec?: number;
}

export async function acknowledgeEndpointAlert(
  ownerUid: string,
  endpointId: string,
  alertId: string
): Promise<void> {
  if (!db) {
    throw new Error("Sentinel backend storage is not configured.");
  }
  await updateDoc(
    doc(db, "users", ownerUid, "endpoints", endpointId, "alerts", alertId),
    { status: "acknowledged" }
  );
}

export function subscribeUserAuditLogs(
  ownerUid: string,
  onUpdate: (records: AuditLogRecord[]) => void,
  onError?: (err: Error) => void
): Unsubscribe {
  if (!db) {
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "audit"),
    orderBy("createdAt", "desc"),
    limit(100)
  );
  return onSnapshot(
    q,
    (snapshot) => {
      const records: AuditLogRecord[] = snapshot.docs.map((d) => {
        const data = d.data();
        return {
          id: d.id,
          actorUid: data.actorUid || ownerUid,
          targetEndpointId: data.targetEndpointId,
          policyId: data.policyId,
          action: data.action || "event",
          targetIp: data.targetIp ?? null,
          reason: data.reason || "",
          createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : new Date(),
        };
      });
      onUpdate(records);
    },
    (err) => onError?.(err)
  );
}

export function subscribeEndpointTelemetry(
  ownerUid: string,
  endpointId: string,
  onUpdate: (samples: TelemetrySampleRecord[]) => void
): Unsubscribe {
  if (!db) {
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "telemetry"),
    orderBy("capturedAt", "desc"),
    limit(30)
  );
  return onSnapshot(q, (snapshot) => {
    const samples: TelemetrySampleRecord[] = snapshot.docs
      .map((d) => {
        const data = d.data();
        return {
          id: d.id,
          endpointId: data.endpointId || endpointId,
          capturedAt: data.capturedAt?.toDate ? data.capturedAt.toDate() : new Date(),
          cpuPercent: Number(data.cpuPercent ?? 0),
          memoryPercent: Number(data.memoryPercent ?? 0),
          diskPercent: data.diskPercent !== undefined ? Number(data.diskPercent) : undefined,
          networkTxBytesPerSec:
            data.networkTxBytesPerSec !== undefined ? Number(data.networkTxBytesPerSec) : undefined,
          networkRxBytesPerSec:
            data.networkRxBytesPerSec !== undefined ? Number(data.networkRxBytesPerSec) : undefined,
        };
      })
      .reverse();
    onUpdate(samples);
  });
}

export function subscribeEndpointPolicies(
  ownerUid: string,
  endpointId: string,
  onUpdate: (policies: DesiredFirewallPolicyRecord[]) => void
): Unsubscribe {
  if (!db) {
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "policies"),
    orderBy("createdAt", "desc"),
    limit(25)
  );
  return onSnapshot(q, (snapshot) => {
    const list: DesiredFirewallPolicyRecord[] = snapshot.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        targetEndpointId: String(data.targetEndpointId || endpointId),
        action: String(data.action || ""),
        targetIp: data.targetIp ? String(data.targetIp) : null,
        targetPort: data.targetPort !== undefined && data.targetPort !== null ? Number(data.targetPort) : null,
        protocol: data.protocol ? String(data.protocol) : null,
        programPath: data.programPath ? String(data.programPath) : null,
        profileName: data.profileName ? String(data.profileName) : null,
        direction: data.direction ? String(data.direction) : "Outbound",
        reason: String(data.reason || ""),
        approved: Boolean(data.approved),
        createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : new Date(),
        expiresAt: data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(),
      };
    });
    onUpdate(list);
  });
}

export function subscribePolicyAcks(
  ownerUid: string,
  endpointId: string,
  onUpdate: (acks: FirewallPolicyAck[]) => void
): Unsubscribe {
  if (!db) {
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "policyAcks"),
    orderBy("acknowledgedAt", "desc"),
    limit(20)
  );
  return onSnapshot(q, (snapshot) => {
    const acks: FirewallPolicyAck[] = snapshot.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        policyId: data.policyId,
        endpointId: data.endpointId,
        state: data.state,
        message: data.message || "",
        acknowledgedAt: data.acknowledgedAt?.toDate ? data.acknowledgedAt.toDate() : new Date(),
      };
    });
    onUpdate(acks);
  });
}

export function subscribeSecurityIncidents(
  ownerUid: string,
  onUpdate: (incidents: SecurityIncidentRecord[]) => void,
  onError?: (err: Error) => void
): Unsubscribe {
  if (!db) return () => {};
  const q = query(
    collection(db, "users", ownerUid, "incidents"),
    orderBy("updatedAt", "desc"),
    limit(100)
  );
  return onSnapshot(
    q,
    (snap) => {
      const list: SecurityIncidentRecord[] = snap.docs.map((d) => {
        const data = d.data();
        return {
          id: d.id,
          title: String(data.title || "Untitled Incident"),
          description: String(data.description || ""),
          status: (data.status as IncidentStatus) || "open",
          severity: (data.severity as SecurityIncidentRecord["severity"]) || "medium",
          category: String(data.category || "Detection"),
          endpointId: data.endpointId ? String(data.endpointId) : undefined,
          endpointHostname: data.endpointHostname ? String(data.endpointHostname) : undefined,
          mitreTechniques: Array.isArray(data.mitreTechniques)
            ? data.mitreTechniques.map((m: unknown) => String(m))
            : [],
          linkedAlertIds: Array.isArray(data.linkedAlertIds)
            ? data.linkedAlertIds.map((a: unknown) => String(a))
            : [],
          sourceIps: Array.isArray(data.sourceIps)
            ? data.sourceIps.map((ip: unknown) => String(ip))
            : [],
          assignedTo: String(data.assignedTo || "Unassigned"),
          timeline: Array.isArray(data.timeline)
            ? data.timeline.map((t: Record<string, unknown>) => ({
                timestamp: String(t.timestamp || new Date().toISOString()),
                actor: String(t.actor || "Analyst"),
                action: String(t.action || "note"),
                note: String(t.note || ""),
              }))
            : [],
          createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : new Date(),
          updatedAt: data.updatedAt?.toDate ? data.updatedAt.toDate() : new Date(),
        };
      });
      onUpdate(list);
    },
    (err) => onError?.(err)
  );
}

export async function createSecurityIncident(
  ownerUid: string,
  input: {
    title: string;
    description: string;
    severity: "low" | "medium" | "high" | "critical";
    category: string;
    endpointId?: string;
    endpointHostname?: string;
    mitreTechniques?: string[];
    linkedAlertIds?: string[];
    sourceIps?: string[];
    actorEmail?: string;
  }
): Promise<string> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  const incidentId = `inc_${Date.now()}_${generateRandomToken(3)}`;
  const actor = input.actorEmail || "SOC Analyst";
  const initialEntry: IncidentTimelineEntry = {
    timestamp: new Date().toISOString(),
    actor,
    action: "created",
    note: `Incident opened (${input.severity.toUpperCase()} · ${input.category}).`,
  };

  await setDoc(doc(db, "users", ownerUid, "incidents", incidentId), {
    title: input.title.trim().slice(0, 180),
    description: input.description.trim().slice(0, 2000),
    status: "open",
    severity: input.severity,
    category: input.category,
    endpointId: input.endpointId || null,
    endpointHostname: input.endpointHostname || null,
    mitreTechniques: input.mitreTechniques || [],
    linkedAlertIds: input.linkedAlertIds || [],
    sourceIps: input.sourceIps || [],
    assignedTo: actor,
    timeline: [initialEntry],
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });

  await setDoc(doc(db, "users", ownerUid, "audit", `aud_${incidentId}`), {
    actorUid: ownerUid,
    targetEndpointId: input.endpointId || null,
    action: "create_incident",
    reason: `Opened security incident: ${input.title.slice(0, 120)}`,
    createdAt: serverTimestamp(),
  });

  return incidentId;
}

export async function updateSecurityIncident(
  ownerUid: string,
  incidentId: string,
  currentTimeline: IncidentTimelineEntry[],
  updates: {
    status?: IncidentStatus;
    severity?: "low" | "medium" | "high" | "critical";
    assignedTo?: string;
    noteAction: string;
    noteText: string;
    actorEmail?: string;
    targetEndpointId?: string;
  }
): Promise<void> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  const entry: IncidentTimelineEntry = {
    timestamp: new Date().toISOString(),
    actor: updates.actorEmail || "SOC Analyst",
    action: updates.noteAction,
    note: updates.noteText.trim().slice(0, 1000),
  };

  const patch: Record<string, unknown> = {
    timeline: [...currentTimeline, entry],
    updatedAt: serverTimestamp(),
  };
  if (updates.status) patch.status = updates.status;
  if (updates.severity) patch.severity = updates.severity;
  if (updates.assignedTo !== undefined) patch.assignedTo = updates.assignedTo;

  await updateDoc(doc(db, "users", ownerUid, "incidents", incidentId), patch);

  await setDoc(doc(db, "users", ownerUid, "audit", `aud_inc_${Date.now()}_${generateRandomToken(3)}`), {
    actorUid: ownerUid,
    targetEndpointId: updates.targetEndpointId || null,
    action: `incident_${updates.noteAction}`,
    reason: updates.noteText.slice(0, 240),
    createdAt: serverTimestamp(),
  });
}

export async function promoteAlertToIncident(
  ownerUid: string,
  endpoint: Pick<EndpointRecord, "endpointId" | "hostname"> | null | undefined,
  alert: EndpointAlertRecord,
  actorEmail?: string
): Promise<string> {
  const mitre = alert.evidence?.mitre ? [alert.evidence.mitre] : [];
  const srcIps = [alert.evidence?.sourceIp, alert.evidence?.remoteAddress].filter(
    (x): x is string => Boolean(x && x !== "-" && x !== "localhost")
  );
  return createSecurityIncident(ownerUid, {
    title: `[${alert.ruleId}] ${endpoint?.hostname || alert.endpointId.slice(0, 10)} — ${alert.reason.slice(0, 80)}`,
    description: `${alert.reason}\n\nRule: ${alert.ruleId} (v${alert.ruleVersion})\nEvidence: ${JSON.stringify(alert.evidence || {}, null, 2)}`,
    severity: alert.severity,
    category: alert.ruleId.startsWith("FIM")
      ? "File Integrity"
      : alert.ruleId.startsWith("AUTH") || alert.ruleId.includes("4625")
        ? "Login Anomaly"
        : alert.ruleId.startsWith("NET")
          ? "Network C2"
          : alert.ruleId.includes("UNLOCK")
            ? "Physical / Unlock"
            : "Execution & Process",
    endpointId: alert.endpointId,
    endpointHostname: endpoint?.hostname,
    mitreTechniques: mitre,
    linkedAlertIds: [alert.id],
    sourceIps: srcIps,
    actorEmail,
  });
}

export async function correlateOpenAlertsToIncident(
  ownerUid: string,
  endpoint: Pick<EndpointRecord, "endpointId" | "hostname">,
  openAlerts: EndpointAlertRecord[],
  actorEmail?: string
): Promise<string> {
  const severityRank: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
  const topSeverity = openAlerts.reduce<"low" | "medium" | "high" | "critical">(
    (best, cur) => (severityRank[cur.severity] > severityRank[best] ? cur.severity : best),
    "medium"
  );
  const mitres = Array.from(
    new Set(openAlerts.map((a) => a.evidence?.mitre).filter((m): m is string => Boolean(m)))
  );
  const ips = Array.from(
    new Set(
      openAlerts
        .flatMap((a) => [a.evidence?.sourceIp, a.evidence?.remoteAddress])
        .filter((ip): ip is string => Boolean(ip && ip !== "-"))
    )
  );
  const rulesSummary = Array.from(new Set(openAlerts.map((a) => a.ruleId))).join(", ");
  return createSecurityIncident(ownerUid, {
    title: `Correlated Threat Cluster on ${endpoint.hostname} (${openAlerts.length} alerts)`,
    description: `Auto-correlated ${openAlerts.length} open security alert(s) on ${endpoint.hostname}.\nTriggered Rules: ${rulesSummary}\n\nLatest Event: ${openAlerts[0]?.reason || ""}`,
    severity: topSeverity,
    category: "Correlated Detection",
    endpointId: endpoint.endpointId,
    endpointHostname: endpoint.hostname,
    mitreTechniques: mitres,
    linkedAlertIds: openAlerts.map((a) => a.id),
    sourceIps: ips,
    actorEmail,
  });
}

export interface CapturedPacketRecord {
  packetNo: number;
  capturedAt: Date;
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  protocol: string;
  transportLayer: string;
  lengthBytes: number;
  processId: number;
  processName: string;
  interfaceName: string;
  tcpFlags: string;
  connectionState: string;
  seqNum: number;
  ackNum: number;
  ttl: number;
  dnsQuery: string;
  dnsAnswers: string;
  tlsSni: string;
  tlsVersion: string;
  browserUrl: string;
  browserDomain: string;
  urlSource: string;
  payloadPreview: string;
  rawFrameBase64: string;
}

export interface PacketStreamSnapshot {
  endpointId: string;
  captureMode: string;
  interfaceName: string;
  totalCapturedCount: number;
  droppedCount: number;
  updatedAt: Date;
  packets: CapturedPacketRecord[];
}

export interface CaptureSessionMetadataRecord {
  id: string;
  sessionId: string;
  endpointId: string;
  endpointHostname: string;
  startedAt: Date;
  stoppedAt: Date;
  durationSec: number;
  packetCount: number;
  fileSizeBytes: number;
  status: "completed" | "interrupted";
}

export function subscribeEndpointPacketStream(
  ownerUid: string,
  endpointId: string,
  onUpdate: (stream: PacketStreamSnapshot | null) => void
): Unsubscribe {
  if (!db) return () => {};
  return onSnapshot(doc(db, "users", ownerUid, "endpoints", endpointId, "packetStream", "latest"), (snap) => {
    if (!snap.exists()) {
      onUpdate(null);
      return;
    }
    const d = snap.data();
    const rawPkts = Array.isArray(d.packets) ? d.packets : [];
    const packets: CapturedPacketRecord[] = rawPkts.map((p: Record<string, unknown>, idx: number) => ({
      packetNo: Number(p.packetNo || idx + 1),
      capturedAt: (p.capturedAt as { toDate?: () => Date } | undefined)?.toDate?.() || new Date(),
      srcIp: String(p.srcIp || ""),
      dstIp: String(p.dstIp || ""),
      srcPort: Number(p.srcPort || 0),
      dstPort: Number(p.dstPort || 0),
      protocol: String(p.protocol || "TCP"),
      transportLayer: String(p.transportLayer || "TCP"),
      lengthBytes: Number(p.lengthBytes || 0),
      processId: Number(p.processId || 0),
      processName: String(p.processName || ""),
      interfaceName: String(p.interfaceName || ""),
      tcpFlags: String(p.tcpFlags || ""),
      connectionState: String(p.connectionState || ""),
      seqNum: Number(p.seqNum || 0),
      ackNum: Number(p.ackNum || 0),
      ttl: Number(p.ttl || 64),
      dnsQuery: String(p.dnsQuery || ""),
      dnsAnswers: String(p.dnsAnswers || ""),
      tlsSni: String(p.tlsSni || ""),
      tlsVersion: String(p.tlsVersion || ""),
      browserUrl: String(p.browserUrl || "UNKNOWN"),
      browserDomain: String(p.browserDomain || ""),
      urlSource: String(p.urlSource || "unavailable"),
      payloadPreview: String(p.payloadPreview || ""),
      rawFrameBase64: String(p.rawFrameBase64 || ""),
    }));
    onUpdate({
      endpointId: String(d.endpointId || endpointId),
      captureMode: String(d.captureMode || "unknown"),
      interfaceName: String(d.interfaceName || ""),
      totalCapturedCount: Number(d.totalCapturedCount || packets.length),
      droppedCount: Number(d.droppedCount || 0),
      updatedAt: d.updatedAt?.toDate ? d.updatedAt.toDate() : new Date(),
      packets,
    });
  });
}

export async function saveCaptureSessionMetadata(
  ownerUid: string,
  session: Omit<CaptureSessionMetadataRecord, "id">
): Promise<void> {
  if (!db) return;
  await setDoc(doc(db, "users", ownerUid, "endpoints", session.endpointId, "captureSessions", session.sessionId), {
    sessionId: session.sessionId,
    endpointId: session.endpointId,
    endpointHostname: session.endpointHostname,
    startedAt: Timestamp.fromDate(session.startedAt),
    stoppedAt: Timestamp.fromDate(session.stoppedAt),
    durationSec: session.durationSec,
    packetCount: session.packetCount,
    fileSizeBytes: session.fileSizeBytes,
    status: session.status,
  });
}

export function subscribeCaptureSessions(
  ownerUid: string,
  endpointId: string,
  onUpdate: (sessions: CaptureSessionMetadataRecord[]) => void
): Unsubscribe {
  if (!db) return () => {};
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "captureSessions"),
    orderBy("startedAt", "desc"),
    limit(20)
  );
  return onSnapshot(q, (snap) => {
    onUpdate(
      snap.docs.map((docSnap) => {
        const d = docSnap.data();
        return {
          id: docSnap.id,
          sessionId: String(d.sessionId || docSnap.id),
          endpointId: String(d.endpointId || endpointId),
          endpointHostname: String(d.endpointHostname || ""),
          startedAt: d.startedAt?.toDate ? d.startedAt.toDate() : new Date(),
          stoppedAt: d.stoppedAt?.toDate ? d.stoppedAt.toDate() : new Date(),
          durationSec: Number(d.durationSec || 0),
          packetCount: Number(d.packetCount || 0),
          fileSizeBytes: Number(d.fileSizeBytes || 0),
          status: d.status === "interrupted" ? "interrupted" : "completed",
        };
      })
    );
  });
}

export interface AutoCaptureConfigRecord {
  enabled: boolean;
  segmentMaxMb: number; // 1..25 MB, default 10
  scheduledExportMinutes: number; // default 15
  maxLocalStorageMb: number; // default 200
  relayUrl: string; // Authenticated server-side Telegram relay URL (no secrets!)
  updatedAt?: Date;
}

export interface EvidenceExportRecord {
  id: string;
  captureId: string;
  endpointId: string;
  endpointName: string;
  segmentSeq: number;
  startedAt: Date;
  stoppedAt: Date;
  durationSec: number;
  fileSizeBytes: number;
  packetCount: number;
  droppedCount: number;
  protocols: string;
  sha256: string;
  deliveryStatus: "Pending" | "Sending" | "Delivered" | "Failed";
  telegramMessageId?: string;
  errorMessage?: string;
  rotationReason: string;
}

export function subscribeAutoCaptureConfig(
  ownerUid: string,
  endpointId: string,
  onUpdate: (cfg: AutoCaptureConfigRecord) => void
): Unsubscribe {
  if (!db || !endpointId) return () => {};
  const ref = doc(db, "users", ownerUid, "endpoints", endpointId, "autoCaptureConfig", "current");
  return onSnapshot(ref, (snap) => {
    if (!snap.exists()) {
      onUpdate({
        enabled: true,
        segmentMaxMb: 10,
        scheduledExportMinutes: 15,
        maxLocalStorageMb: 200,
        relayUrl: "http://127.0.0.1:8787/api/v1/evidence/pcapng",
      });
      return;
    }
    const d = snap.data();
    onUpdate({
      enabled: d.enabled !== false,
      segmentMaxMb: Math.min(25, Math.max(1, Number(d.segmentMaxMb || 10))),
      scheduledExportMinutes: Math.min(1440, Math.max(1, Number(d.scheduledExportMinutes || 15))),
      maxLocalStorageMb: Math.min(2048, Math.max(25, Number(d.maxLocalStorageMb || 200))),
      relayUrl: String(d.relayUrl || "http://127.0.0.1:8787/api/v1/evidence/pcapng"),
      updatedAt: d.updatedAt?.toDate ? d.updatedAt.toDate() : undefined,
    });
  });
}

export async function saveAutoCaptureConfig(
  ownerUid: string,
  endpointId: string,
  cfg: AutoCaptureConfigRecord
): Promise<void> {
  if (!db || !endpointId) return;
  const ref = doc(db, "users", ownerUid, "endpoints", endpointId, "autoCaptureConfig", "current");
  await setDoc(ref, {
    enabled: Boolean(cfg.enabled),
    segmentMaxMb: Math.min(25, Math.max(1, Math.round(Number(cfg.segmentMaxMb) || 10))),
    scheduledExportMinutes: Math.min(1440, Math.max(1, Math.round(Number(cfg.scheduledExportMinutes) || 15))),
    maxLocalStorageMb: Math.min(2048, Math.max(25, Math.round(Number(cfg.maxLocalStorageMb) || 200))),
    relayUrl: cfg.relayUrl.trim(),
    updatedAt: serverTimestamp(),
  });
}

export function subscribeEvidenceExports(
  ownerUid: string,
  endpointId: string,
  onUpdate: (items: EvidenceExportRecord[]) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate([]);
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "evidenceExports"),
    orderBy("stoppedAt", "desc"),
    limit(25)
  );
  return onSnapshot(q, (snap) => {
    onUpdate(
      snap.docs.map((docSnap) => {
        const d = docSnap.data();
        return {
          id: docSnap.id,
          captureId: String(d.captureId || docSnap.id),
          endpointId: String(d.endpointId || endpointId),
          endpointName: String(d.endpointName || ""),
          segmentSeq: Number(d.segmentSeq || 0),
          startedAt: d.startedAt?.toDate ? d.startedAt.toDate() : new Date(),
          stoppedAt: d.stoppedAt?.toDate ? d.stoppedAt.toDate() : new Date(),
          durationSec: Number(d.durationSec || 0),
          fileSizeBytes: Number(d.fileSizeBytes || 0),
          packetCount: Number(d.packetCount || 0),
          droppedCount: Number(d.droppedCount || 0),
          protocols: String(d.protocols || "IPv4"),
          sha256: String(d.sha256 || ""),
          deliveryStatus: (d.deliveryStatus as EvidenceExportRecord["deliveryStatus"]) || "Pending",
          telegramMessageId: d.telegramMessageId ? String(d.telegramMessageId) : undefined,
          errorMessage: d.errorMessage ? String(d.errorMessage) : undefined,
          rotationReason: String(d.rotationReason || "scheduled"),
        };
      })
    );
  });
}

export type AdminBroadcastMediaType = "text" | "image" | "audio" | "video";

export interface AdminBroadcastRecord {
  broadcastId: string;
  endpointId: string;
  mediaType: AdminBroadcastMediaType;
  title: string;
  message: string;
  mediaBase64?: string;
  mediaMimeType?: string;
  mediaUrl?: string;
  fileName?: string;
  status: "active" | "dismissed";
  sentAt: Date;
  acknowledgedAt?: Date | null;
}

export function subscribeAdminBroadcast(
  ownerUid: string,
  endpointId: string,
  onUpdate: (rec: AdminBroadcastRecord | null) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate(null);
    return () => {};
  }
  const ref = doc(db, "users", ownerUid, "endpoints", endpointId, "adminBroadcast", "current");
  return onSnapshot(ref, (snap) => {
    if (!snap.exists()) {
      onUpdate(null);
      return;
    }
    const d = snap.data();
    onUpdate({
      broadcastId: String(d.broadcastId || ""),
      endpointId: String(d.endpointId || endpointId),
      mediaType: (d.mediaType as AdminBroadcastMediaType) || "text",
      title: String(d.title || "SENTINEL SYSTEM ALERT"),
      message: String(d.message || ""),
      mediaBase64: d.mediaBase64 ? String(d.mediaBase64) : undefined,
      mediaMimeType: d.mediaMimeType ? String(d.mediaMimeType) : undefined,
      mediaUrl: d.mediaUrl ? String(d.mediaUrl) : undefined,
      fileName: d.fileName ? String(d.fileName) : undefined,
      status: d.status === "dismissed" ? "dismissed" : "active",
      sentAt: d.sentAt?.toDate ? d.sentAt.toDate() : new Date(),
      acknowledgedAt: d.acknowledgedAt?.toDate ? d.acknowledgedAt.toDate() : null,
    });
  });
}

export async function sendAdminBroadcast(params: {
  ownerUid: string;
  endpointId: string;
  mediaType: AdminBroadcastMediaType;
  title: string;
  message: string;
  mediaBase64?: string;
  mediaMimeType?: string;
  mediaUrl?: string;
  fileName?: string;
}): Promise<string> {
  if (!db) throw new Error("Firebase is not configured.");
  const broadcastId = `bcast_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const ref = doc(db, "users", params.ownerUid, "endpoints", params.endpointId, "adminBroadcast", "current");
  await setDoc(ref, {
    broadcastId,
    endpointId: params.endpointId,
    mediaType: params.mediaType,
    title: params.title,
    message: params.message,
    mediaBase64: params.mediaBase64 || null,
    mediaMimeType: params.mediaMimeType || null,
    mediaUrl: params.mediaUrl || null,
    fileName: params.fileName || null,
    status: "active",
    sentAt: serverTimestamp(),
    acknowledgedAt: null,
  });
  await writeAuditEvent(params.ownerUid, {
    action: "admin_broadcast_sent",
    targetEndpointId: params.endpointId,
    details: `${params.mediaType}: ${params.title}`,
  });
  return broadcastId;
}

export async function dismissAdminBroadcast(
  ownerUid: string,
  endpointId: string,
  broadcastId?: string
): Promise<void> {
  if (!db) return;
  const ref = doc(db, "users", ownerUid, "endpoints", endpointId, "adminBroadcast", "current");
  await setDoc(
    ref,
    {
      broadcastId: broadcastId || `dismiss_${Date.now()}`,
      endpointId,
      status: "dismissed",
      dismissedAt: serverTimestamp(),
    },
    { merge: true }
  );
  await writeAuditEvent(ownerUid, {
    action: "admin_broadcast_dismissed",
    targetEndpointId: endpointId,
    details: `Dismissed active broadcast (${broadcastId || "current"})`,
  });
}
