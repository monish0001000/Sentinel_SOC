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
  | "configure_telegram";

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
  telegramBotToken?: string;
  telegramChatId?: string;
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
      telegramBotToken: params.telegramBotToken?.trim() || null,
      telegramChatId: params.telegramChatId?.trim() || null,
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
    telegramBotToken: hasTg ? tg?.botToken?.trim() : undefined,
    telegramChatId: hasTg ? tg?.chatId?.trim() : undefined,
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

  for (const sub of ["alerts", "telemetry", "policies", "policyAcks"]) {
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
