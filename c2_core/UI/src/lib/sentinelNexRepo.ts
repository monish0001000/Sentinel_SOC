import {
  collection,
  deleteDoc,
  doc,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  Unsubscribe,
  updateDoc,
} from "firebase/firestore";
import { db } from "./firebase";
import {
  createSafeFirewallPolicy,
  EndpointRecord,
  NexInstalledAppRecord,
  OwnerTelegramSettingsRecord,
} from "./sentinelFirebaseRepo";

export type NexMode = "normal" | "protected";
export type NexPlatform = "windows" | "android" | "all";

export interface NexAppRuleRecord {
  packageId: string;
  name: string;
  executablePath: string;
  category: string;
  visible: boolean;
  allowed: boolean;
  blocked: boolean;
  order: number;
  scheduleEnabled: boolean;
  scheduleDays: number[]; // 0=Sun..6=Sat
  scheduleStartHHmm: string;
  scheduleEndHHmm: string;
}

export interface NexSystemRestrictionsRecord {
  disableTaskManager: boolean;
  disableControlPanel: boolean;
  disableRegistryTools: boolean;
  disableRunDialog: boolean;
  blockUsbStorage: boolean;
  restrictBrowser: boolean;
  kioskTitle: string;
  bannerMessage: string;
  allowLocalRecovery: boolean;
}

export interface NexPolicyTemplate {
  id: string;
  name: string;
  description: string;
  version: number;
  targetPlatform: NexPlatform;
  mode: NexMode;
  assignedEndpointIds: string[];
  deviceGroup: string;
  apps: NexAppRuleRecord[];
  restrictions: NexSystemRestrictionsRecord;
  recoveryPinSha256: string;
  expirationMinutes: number;
  active: boolean;
  createdBy: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface NexDeploymentRecord {
  id: string;
  policyId: string;
  policyVersion: number;
  rollbackAuthorized: boolean;
  targetEndpointId: string;
  mode: NexMode;
  nonce: string;
  payloadSha256: string;
  signatureHmac: string;
  canonicalPayload: string;
  expiresAt: Date;
  createdAt: Date;
  createdBy: string;
}

export interface NexComplianceAckRecord {
  id: string;
  deploymentId: string;
  endpointId: string;
  policyId: string;
  policyVersion: number;
  mode: string;
  state:
    | "pending_offline"
    | "received"
    | "enforced"
    | "partial"
    | "rejected"
    | "expired"
    | "failed"
    | "rolled_back"
    | string;
  enforcementMethod: string;
  message: string;
  blockedAppCount: number;
  allowedAppCount: number;
  acknowledgedAt: Date;
}

export interface OwnerNexSecurityConfig {
  hmacSigningKeyHex: string;
  updatedAt?: Date;
}

export const DEFAULT_NEX_RESTRICTIONS: NexSystemRestrictionsRecord = {
  disableTaskManager: true,
  disableControlPanel: true,
  disableRegistryTools: true,
  disableRunDialog: true,
  blockUsbStorage: false,
  restrictBrowser: false,
  kioskTitle: "Sentinel NEX Protected Workspace",
  bannerMessage: "Managed by Sentinel NEX. Only administrator-approved applications are permitted.",
  allowLocalRecovery: true,
};

function bytesToHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexOrUtf8ToBytes(key: string): Uint8Array {
  const clean = key.trim();
  if (clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) {
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  return new TextEncoder().encode(clean);
}

export function generateRandomHex(bytesLen = 16): string {
  const arr = new Uint8Array(bytesLen);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

export async function sha256HexWeb(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(digest);
}

export async function hmacSha256HexWeb(keyHexOrUtf8: string, dataStr: string): Promise<string> {
  const keyBytes = hexOrUtf8ToBytes(keyHexOrUtf8);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    keyBytes.buffer as ArrayBuffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(dataStr));
  return bytesToHex(sig);
}

export function detectEndpointPlatform(ep: Pick<EndpointRecord, "osVersion" | "nexState">): "windows" | "android" {
  const plat = ep.nexState?.capabilities?.platform?.toLowerCase();
  if (plat === "android") return "android";
  if (plat === "windows") return "windows";
  return ep.osVersion.toLowerCase().includes("android") ? "android" : "windows";
}

export function subscribeOwnerNexConfig(
  ownerUid: string,
  onUpdate: (cfg: OwnerNexSecurityConfig | null) => void
): Unsubscribe {
  if (!db) return () => {};
  const ref = doc(db, "users", ownerUid, "settings", "nex");
  return onSnapshot(ref, (snap) => {
    if (!snap.exists()) {
      onUpdate(null);
      return;
    }
    const d = snap.data();
    onUpdate({
      hmacSigningKeyHex: String(d.hmacSigningKeyHex || ""),
      updatedAt: d.updatedAt?.toDate ? d.updatedAt.toDate() : undefined,
    });
  });
}

export async function saveOwnerNexHmacKey(ownerUid: string, hmacSigningKeyHex: string): Promise<void> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  const clean = hmacSigningKeyHex.trim();
  await setDoc(doc(db, "users", ownerUid, "settings", "nex"), {
    hmacSigningKeyHex: clean,
    updatedAt: serverTimestamp(),
  });
}

export async function provisionEndpointNexSigningKey(
  ownerUid: string,
  endpointId: string,
  hmacSigningKeyHex: string
): Promise<string> {
  return createSafeFirewallPolicy({
    ownerUid,
    endpointId,
    action: "configure_nex_key",
    ruleName: "Sentinel NEX HMAC Key Sync",
    reason: "Provisioned Sentinel NEX canonical HMAC-SHA256 verification key",
    targetPaths: [hmacSigningKeyHex.trim()],
    ttlMinutes: 120,
  });
}

export function subscribeNexPolicies(
  ownerUid: string,
  onUpdate: (policies: NexPolicyTemplate[]) => void
): Unsubscribe {
  if (!db) return () => {};
  const q = query(collection(db, "users", ownerUid, "nexPolicies"), orderBy("updatedAt", "desc"), limit(50));
  return onSnapshot(q, (snap) => {
    const items: NexPolicyTemplate[] = snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        name: String(data.name || "Untitled Policy"),
        description: String(data.description || ""),
        version: Number(data.version || 1),
        targetPlatform: (data.targetPlatform as NexPlatform) || "all",
        mode: data.mode === "protected" ? "protected" : "normal",
        assignedEndpointIds: Array.isArray(data.assignedEndpointIds)
          ? data.assignedEndpointIds.map(String)
          : [],
        deviceGroup: String(data.deviceGroup || "Default Group"),
        apps: Array.isArray(data.apps)
          ? data.apps.map((a: Record<string, unknown>, idx: number) => ({
              packageId: String(a.packageId || ""),
              name: String(a.name || "App"),
              executablePath: String(a.executablePath || ""),
              category: String(a.category || "Application"),
              visible: a.visible !== false,
              allowed: a.allowed !== false,
              blocked: Boolean(a.blocked),
              order: Number(a.order ?? idx),
              scheduleEnabled: Boolean(a.scheduleEnabled),
              scheduleDays: Array.isArray(a.scheduleDays) ? a.scheduleDays.map(Number) : [1, 2, 3, 4, 5],
              scheduleStartHHmm: String(a.scheduleStartHHmm || "08:00"),
              scheduleEndHHmm: String(a.scheduleEndHHmm || "18:00"),
            }))
          : [],
        restrictions: {
          ...DEFAULT_NEX_RESTRICTIONS,
          ...(data.restrictions || {}),
        },
        recoveryPinSha256: String(data.recoveryPinSha256 || ""),
        expirationMinutes: Number(data.expirationMinutes || 43200),
        active: data.active !== false,
        createdBy: String(data.createdBy || ownerUid),
        createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : new Date(),
        updatedAt: data.updatedAt?.toDate ? data.updatedAt.toDate() : new Date(),
      };
    });
    onUpdate(items);
  });
}

export async function createOrSaveNexPolicy(
  ownerUid: string,
  policy: Omit<NexPolicyTemplate, "id" | "createdAt" | "updatedAt" | "createdBy"> & { id?: string }
): Promise<string> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  const policyId = policy.id || `nexpol_${Date.now()}_${generateRandomHex(3)}`;
  const ref = doc(db, "users", ownerUid, "nexPolicies", policyId);

  await setDoc(ref, {
    name: policy.name.trim(),
    description: policy.description.trim(),
    version: Math.max(1, Math.floor(policy.version || 1)),
    targetPlatform: policy.targetPlatform,
    mode: policy.mode,
    assignedEndpointIds: policy.assignedEndpointIds,
    deviceGroup: policy.deviceGroup || "Default Group",
    apps: policy.apps,
    restrictions: policy.restrictions,
    recoveryPinSha256: policy.recoveryPinSha256 || "",
    expirationMinutes: Math.max(5, Number(policy.expirationMinutes || 43200)),
    active: policy.active,
    createdBy: ownerUid,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });

  await setDoc(doc(db, "users", ownerUid, "audit", `aud_nexpol_${Date.now()}_${generateRandomHex(2)}`), {
    actorUid: ownerUid,
    policyId,
    action: policy.id ? "nex_policy_updated" : "nex_policy_created",
    reason: `NEX policy '${policy.name}' (v${policy.version}, mode=${policy.mode}, apps=${policy.apps.length}) saved`,
    createdAt: serverTimestamp(),
  });

  return policyId;
}

export async function bumpAndUpdateNexPolicy(
  ownerUid: string,
  policyId: string,
  updates: Partial<Omit<NexPolicyTemplate, "id" | "createdAt" | "createdBy">>
): Promise<void> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  await updateDoc(doc(db, "users", ownerUid, "nexPolicies", policyId), {
    ...updates,
    updatedAt: serverTimestamp(),
  });
}

export async function duplicateNexPolicy(ownerUid: string, source: NexPolicyTemplate): Promise<string> {
  return createOrSaveNexPolicy(ownerUid, {
    ...source,
    id: undefined,
    name: `${source.name} (Copy)`,
    version: 1,
    active: true,
  });
}

export async function deleteNexPolicy(ownerUid: string, policy: NexPolicyTemplate): Promise<void> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  await deleteDoc(doc(db, "users", ownerUid, "nexPolicies", policy.id));
  await setDoc(doc(db, "users", ownerUid, "audit", `aud_nexdel_${Date.now()}_${generateRandomHex(2)}`), {
    actorUid: ownerUid,
    policyId: policy.id,
    action: "nex_policy_deleted",
    reason: `Deleted NEX policy '${policy.name}' (v${policy.version})`,
    createdAt: serverTimestamp(),
  });
}

export async function deployNexPolicyToEndpoint(params: {
  ownerUid: string;
  endpoint: EndpointRecord;
  policyId: string;
  policyName: string;
  policyVersion: number;
  rollbackAuthorized?: boolean;
  mode: NexMode;
  apps: NexAppRuleRecord[];
  restrictions: NexSystemRestrictionsRecord;
  recoveryPinSha256?: string;
  expirationMinutes?: number;
  hmacSigningKeyHex?: string;
}): Promise<string> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");

  const currentActiveVersion = params.endpoint.nexState?.activePolicyVersion ?? 0;
  const effectiveVersion =
    params.rollbackAuthorized
      ? Math.max(1, Math.floor(params.policyVersion))
      : Math.max(currentActiveVersion + 1, Math.floor(params.policyVersion || 1));

  const nonce = generateRandomHex(16);
  const now = new Date();
  const ttlMinutes = Math.max(5, params.expirationMinutes ?? 43200);
  const expiresAt = new Date(now.getTime() + ttlMinutes * 60 * 1000);
  const platform = detectEndpointPlatform(params.endpoint);

  // Build strict canonical payload matching Windows & Android parsers identically
  const canonicalObj = {
    policyId: params.policyId,
    policyVersion: effectiveVersion,
    rollbackAuthorized: Boolean(params.rollbackAuthorized),
    targetEndpointId: params.endpoint.endpointId,
    targetPlatform: platform,
    mode: params.mode,
    nonce,
    issuedAtIso: now.toISOString(),
    expiresAtIso: expiresAt.toISOString(),
    recoveryPinSha256: (params.recoveryPinSha256 || "").trim().toLowerCase(),
    apps: params.apps.map((a, idx) => ({
      packageId: a.packageId,
      name: a.name,
      executablePath: a.executablePath,
      category: a.category,
      visible: Boolean(a.visible),
      allowed: Boolean(a.allowed) && !a.blocked,
      blocked: Boolean(a.blocked),
      order: Number(a.order ?? idx),
      scheduleEnabled: Boolean(a.scheduleEnabled),
      scheduleDays: a.scheduleDays,
      scheduleStartHHmm: a.scheduleStartHHmm,
      scheduleEndHHmm: a.scheduleEndHHmm,
    })),
    restrictions: {
      disableTaskManager: Boolean(params.restrictions.disableTaskManager),
      disableControlPanel: Boolean(params.restrictions.disableControlPanel),
      disableRegistryTools: Boolean(params.restrictions.disableRegistryTools),
      disableRunDialog: Boolean(params.restrictions.disableRunDialog),
      blockUsbStorage: Boolean(params.restrictions.blockUsbStorage),
      restrictBrowser: Boolean(params.restrictions.restrictBrowser),
      kioskTitle: params.restrictions.kioskTitle || "Sentinel NEX Protected Workspace",
      bannerMessage:
        params.restrictions.bannerMessage ||
        "Managed by Sentinel NEX. Only approved applications are permitted.",
      allowLocalRecovery: params.restrictions.allowLocalRecovery !== false,
    },
  };

  const canonicalPayload = JSON.stringify(canonicalObj);
  const payloadSha256 = await sha256HexWeb(canonicalPayload);
  const signatureHmac = params.hmacSigningKeyHex?.trim()
    ? await hmacSha256HexWeb(params.hmacSigningKeyHex.trim(), canonicalPayload)
    : "";

  const deploymentId = `nexdep_${Date.now()}_${generateRandomHex(4)}`;
  await setDoc(
    doc(
      db,
      "users",
      params.ownerUid,
      "endpoints",
      params.endpoint.endpointId,
      "nexDeployments",
      deploymentId
    ),
    {
      policyId: params.policyId,
      policyVersion: effectiveVersion,
      rollbackAuthorized: Boolean(params.rollbackAuthorized),
      targetEndpointId: params.endpoint.endpointId,
      mode: params.mode,
      nonce,
      payloadSha256,
      signatureHmac,
      canonicalPayload,
      createdBy: params.ownerUid,
      createdAt: serverTimestamp(),
      expiresAt: Timestamp.fromDate(expiresAt),
    }
  );

  await setDoc(doc(db, "users", params.ownerUid, "audit", `aud_${deploymentId}`), {
    actorUid: params.ownerUid,
    targetEndpointId: params.endpoint.endpointId,
    policyId: params.policyId,
    action: `nex_deploy_${params.mode}`,
    reason: `Deployed NEX policy '${params.policyName}' (v${effectiveVersion}, mode=${params.mode}) to ${params.endpoint.hostname} (awaiting endpoint verification)`,
    createdAt: serverTimestamp(),
  });

  return deploymentId;
}

export function subscribeNexDeployments(
  ownerUid: string,
  endpointId: string,
  onUpdate: (deps: NexDeploymentRecord[]) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate([]);
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "nexDeployments"),
    orderBy("createdAt", "desc"),
    limit(20)
  );
  return onSnapshot(q, (snap) => {
    const list: NexDeploymentRecord[] = snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        policyId: String(data.policyId || ""),
        policyVersion: Number(data.policyVersion || 1),
        rollbackAuthorized: Boolean(data.rollbackAuthorized),
        targetEndpointId: String(data.targetEndpointId || endpointId),
        mode: data.mode === "protected" ? "protected" : "normal",
        nonce: String(data.nonce || ""),
        payloadSha256: String(data.payloadSha256 || ""),
        signatureHmac: String(data.signatureHmac || ""),
        canonicalPayload: String(data.canonicalPayload || ""),
        expiresAt: data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(),
        createdAt: data.createdAt?.toDate ? data.createdAt.toDate() : new Date(),
        createdBy: String(data.createdBy || ownerUid),
      };
    });
    onUpdate(list);
  });
}

export function subscribeNexAcks(
  ownerUid: string,
  endpointId: string,
  onUpdate: (acks: NexComplianceAckRecord[]) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate([]);
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "nexAcks"),
    orderBy("acknowledgedAt", "desc"),
    limit(25)
  );
  return onSnapshot(q, (snap) => {
    const list: NexComplianceAckRecord[] = snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        deploymentId: String(data.deploymentId || ""),
        endpointId: String(data.endpointId || endpointId),
        policyId: String(data.policyId || ""),
        policyVersion: Number(data.policyVersion || 1),
        mode: String(data.mode || "normal"),
        state: String(data.state || "received"),
        enforcementMethod: String(data.enforcementMethod || ""),
        message: String(data.message || ""),
        blockedAppCount: Number(data.blockedAppCount || 0),
        allowedAppCount: Number(data.allowedAppCount || 0),
        acknowledgedAt: data.acknowledgedAt?.toDate ? data.acknowledgedAt.toDate() : new Date(),
      };
    });
    onUpdate(list);
  });
}

export interface EndpointInventorySnapshot {
  apps: NexInstalledAppRecord[];
  inventoryHash: string;
  updatedAt: Date | null;
}

export function subscribeEndpointInventory(
  ownerUid: string,
  endpointId: string,
  onUpdate: (inv: EndpointInventorySnapshot) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate({ apps: [], inventoryHash: "", updatedAt: null });
    return () => {};
  }
  const ref = doc(db, "users", ownerUid, "endpoints", endpointId, "inventory", "apps");
  return onSnapshot(ref, (snap) => {
    if (!snap.exists()) {
      onUpdate({ apps: [], inventoryHash: "", updatedAt: null });
      return;
    }
    const data = snap.data();
    const rawApps = Array.isArray(data.apps) ? data.apps : [];
    const apps: NexInstalledAppRecord[] = rawApps.map((a: Record<string, unknown>) => ({
      packageId: String(a.packageId || ""),
      name: String(a.name || a.packageId || "Application"),
      version: String(a.version || ""),
      publisher: String(a.publisher || ""),
      category: String(a.category || "Application"),
      executablePath: String(a.executablePath || ""),
      installLocation: String(a.installLocation || ""),
      platform: String(a.platform || "windows"),
      isSystemApp: Boolean(a.isSystemApp),
      launchable: a.launchable !== undefined ? Boolean(a.launchable) : Boolean(a.executablePath || a.packageId),
      iconBase64: a.iconBase64 ? String(a.iconBase64) : undefined,
    }));
    onUpdate({
      apps,
      inventoryHash: String(data.inventoryHash || ""),
      updatedAt: data.updatedAt?.toDate ? data.updatedAt.toDate() : null,
    });
  });
}

export interface AgentReleaseManifest {
  id: string;
  platform: "windows" | "android";
  version: string;
  buildNumber: number;
  fileName: string;
  fileSizeBytes: number;
  fileSizeLabel: string;
  sha256: string;
  signatureInfo: string;
  downloadUrl: string;
  releaseNotes: string;
  publishedAt: Date;
  publishedBy: string;
}

export function compareSemver(a: string, b: string): number {
  const cleanA = (a || "0").replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const cleanB = (b || "0").replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(cleanA.length, cleanB.length, 3);
  for (let i = 0; i < len; i++) {
    const x = cleanA[i] || 0;
    const y = cleanB[i] || 0;
    if (x !== y) return x > y ? 1 : -1;
  }
  return 0;
}

export function subscribeReleaseManifests(
  onUpdate: (releases: { windows: AgentReleaseManifest | null; android: AgentReleaseManifest | null }) => void
): Unsubscribe {
  if (!db) {
    onUpdate({ windows: null, android: null });
    return () => {};
  }
  const q = query(collection(db, "releases"), limit(10));
  return onSnapshot(q, (snap) => {
    let windows: AgentReleaseManifest | null = null;
    let android: AgentReleaseManifest | null = null;
    snap.docs.forEach((d) => {
      const data = d.data();
      const plat = d.id === "android" || data.platform === "android" ? "android" : "windows";
      const rec: AgentReleaseManifest = {
        id: d.id,
        platform: plat,
        version: String(data.version || ""),
        buildNumber: Number(data.buildNumber || 0),
        fileName: String(data.fileName || (plat === "android" ? "SentinelAgent.apk" : "SentinelAgentSetup.exe")),
        fileSizeBytes: Number(data.fileSizeBytes || 0),
        fileSizeLabel: String(data.fileSizeLabel || ""),
        sha256: String(data.sha256 || ""),
        signatureInfo: String(data.signatureInfo || ""),
        downloadUrl: String(data.downloadUrl || ""),
        releaseNotes: String(data.releaseNotes || ""),
        publishedAt: data.publishedAt?.toDate ? data.publishedAt.toDate() : new Date(),
        publishedBy: String(data.publishedBy || ""),
      };
      if (plat === "android") android = rec;
      else windows = rec;
    });
    onUpdate({ windows, android });
  });
}

export async function publishReleaseManifest(
  ownerUid: string,
  manifest: Omit<AgentReleaseManifest, "id" | "publishedAt" | "publishedBy">
): Promise<void> {
  if (!db) throw new Error("Sentinel backend storage is not configured.");
  const ref = doc(db, "releases", manifest.platform);
  await setDoc(ref, {
    platform: manifest.platform,
    version: manifest.version.trim(),
    buildNumber: Math.max(1, Math.floor(manifest.buildNumber)),
    fileName: manifest.fileName.trim(),
    fileSizeBytes: Math.max(0, Math.floor(manifest.fileSizeBytes)),
    fileSizeLabel: manifest.fileSizeLabel.trim(),
    sha256: manifest.sha256.trim().toLowerCase(),
    signatureInfo: manifest.signatureInfo.trim(),
    downloadUrl: manifest.downloadUrl.trim(),
    releaseNotes: manifest.releaseNotes.trim(),
    publishedBy: ownerUid,
    publishedAt: serverTimestamp(),
  });

  await setDoc(doc(db, "users", ownerUid, "audit", `aud_rel_${manifest.platform}_${Date.now()}`), {
    actorUid: ownerUid,
    action: `release_published_${manifest.platform}`,
    reason: `Published ${manifest.platform} v${manifest.version} (build ${manifest.buildNumber}, sha256=${manifest.sha256.slice(0, 12)}…)`,
    createdAt: serverTimestamp(),
  });
}

export interface ScreenStreamFrameRecord {
  endpointId: string;
  sessionId: string;
  seq: number;
  frameBase64: string;
  width: number;
  height: number;
  updatedAt: Date;
}

export interface ScreenCaptureRecord {
  id: string;
  endpointId: string;
  sessionId: string;
  triggerType: "periodic" | "on_demand" | string;
  capturedAt: Date;
  telegramDeliveryState:
    | "pending"
    | "delivering"
    | "delivered"
    | "retrying"
    | "failed"
    | "unconfigured"
    | string;
  retryCount: number;
  telegramMessageId?: string;
  errorMessage?: string;
  deliveredAt?: Date | null;
}

export function subscribeEndpointScreenStream(
  ownerUid: string,
  endpointId: string,
  onUpdate: (frame: ScreenStreamFrameRecord | null) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate(null);
    return () => {};
  }
  const ref = doc(db, "users", ownerUid, "endpoints", endpointId, "screenStream", "current");
  return onSnapshot(ref, (snap) => {
    if (!snap.exists()) {
      onUpdate(null);
      return;
    }
    const d = snap.data();
    if (!d.frameBase64) {
      onUpdate(null);
      return;
    }
    onUpdate({
      endpointId: String(d.endpointId || endpointId),
      sessionId: String(d.sessionId || ""),
      seq: Number(d.seq || 0),
      frameBase64: String(d.frameBase64 || ""),
      width: Number(d.width || 0),
      height: Number(d.height || 0),
      updatedAt: d.updatedAt?.toDate ? d.updatedAt.toDate() : new Date(),
    });
  });
}

export function subscribeEndpointScreenCaptures(
  ownerUid: string,
  endpointId: string,
  onUpdate: (captures: ScreenCaptureRecord[]) => void
): Unsubscribe {
  if (!db || !endpointId) {
    onUpdate([]);
    return () => {};
  }
  const q = query(
    collection(db, "users", ownerUid, "endpoints", endpointId, "screenCaptures"),
    orderBy("capturedAt", "desc"),
    limit(25)
  );
  return onSnapshot(q, (snap) => {
    const list: ScreenCaptureRecord[] = snap.docs.map((docSnap) => {
      const d = docSnap.data();
      return {
        id: docSnap.id,
        endpointId: String(d.endpointId || endpointId),
        sessionId: String(d.sessionId || ""),
        triggerType: String(d.triggerType || "periodic"),
        capturedAt: d.capturedAt?.toDate ? d.capturedAt.toDate() : new Date(),
        telegramDeliveryState: String(d.telegramDeliveryState || "pending"),
        retryCount: Number(d.retryCount || 0),
        telegramMessageId: d.telegramMessageId ? String(d.telegramMessageId) : undefined,
        errorMessage: d.errorMessage ? String(d.errorMessage) : undefined,
        deliveredAt: d.deliveredAt?.toDate ? d.deliveredAt.toDate() : null,
      };
    });
    onUpdate(list);
  });
}

export async function startScreenMonitorSession(params: {
  ownerUid: string;
  endpointId: string;
  intervalSeconds: number;
  telegramConfig: OwnerTelegramSettingsRecord | null;
}): Promise<string> {
  const safeInterval = Math.max(3, Math.min(300, Math.round(params.intervalSeconds || 5)));
  return createSafeFirewallPolicy({
    ownerUid: params.ownerUid,
    endpointId: params.endpointId,
    action: "start_screen_monitor",
    intervalSeconds: safeInterval,
    telegramBotToken: params.telegramConfig?.botToken?.trim() || undefined,
    telegramChatId: params.telegramConfig?.chatId?.trim() || undefined,
    reason: `Started live screen monitoring session (periodic screenshot interval ${safeInterval}s)`,
    ttlMinutes: 180,
  });
}

export async function stopScreenMonitorSession(params: {
  ownerUid: string;
  endpointId: string;
}): Promise<string> {
  return createSafeFirewallPolicy({
    ownerUid: params.ownerUid,
    endpointId: params.endpointId,
    action: "stop_screen_monitor",
    reason: "Administrator stopped live screen monitoring session",
    ttlMinutes: 30,
  });
}

export async function captureScreenshotNow(params: {
  ownerUid: string;
  endpointId: string;
  telegramConfig: OwnerTelegramSettingsRecord | null;
}): Promise<string> {
  return createSafeFirewallPolicy({
    ownerUid: params.ownerUid,
    endpointId: params.endpointId,
    action: "capture_screenshot_now",
    telegramBotToken: params.telegramConfig?.botToken?.trim() || undefined,
    telegramChatId: params.telegramConfig?.chatId?.trim() || undefined,
    reason: "Administrator requested immediate on-demand screenshot capture",
    ttlMinutes: 15,
  });
}
