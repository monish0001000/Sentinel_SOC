// Integration check verifying firestore.rules enforcement against Firebase Firestore Emulator (REST API)
const BASE = "http://127.0.0.1:8185/v1/projects/monix-soc/databases/(default)/documents";

function fakeJwt(sub, signInProvider = "password") {
  const b64url = (obj) =>
    Buffer.from(JSON.stringify(obj)).toString("base64").replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const header = b64url({ alg: "none", typ: "JWT" });
  const payload = b64url({
    iss: "https://securetoken.google.com/monix-soc",
    aud: "monix-soc",
    sub,
    user_id: sub,
    auth_time: Math.floor(Date.now() / 1000),
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 3600,
    firebase: { sign_in_provider: signInProvider },
  });
  return `${header}.${payload}.`;
}

async function req(method, path, token, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  return res.status;
}

function assertStatus(name, actual, expectedArr) {
  if (!expectedArr.includes(actual)) {
    throw new Error(`[FAIL] ${name}: expected ${expectedArr.join("/")}, got ${actual}`);
  }
  console.log(`[PASS] ${name}: HTTP ${actual}`);
}

async function main() {
  const ownerJwt = fakeJwt("owner-1", "password");
  const otherJwt = fakeJwt("owner-2", "password");
  const agentJwt = fakeJwt("agent-uid-1", "anonymous");

  // Seed endpoint doc as owner-1 so isEnrolledAgent resolves
  const seedStatus = await req("POST", "/users/owner-1/endpoints?documentId=ep-1", ownerJwt, {
    fields: {
      endpointId: { stringValue: "ep-1" },
      ownerUid: { stringValue: "owner-1" },
      agentUid: { stringValue: "agent-uid-1" },
      hostname: { stringValue: "WIN-LAB" },
      osVersion: { stringValue: "Windows 11 Pro" },
      agentVersion: { stringValue: "1.4.0" },
      revoked: { booleanValue: false },
    },
  });
  assertStatus("Owner creates endpoint ep-1", seedStatus, [200]);

  const unauthRead = await req("GET", "/users/owner-1/endpoints/ep-1", null);
  assertStatus("Unauthenticated read endpoint blocked", unauthRead, [403]);

  const ownerDeploy = await req("POST", "/users/owner-1/endpoints/ep-1/nexDeployments?documentId=dep-1", ownerJwt, {
    fields: {
      targetEndpointId: { stringValue: "ep-1" },
      mode: { stringValue: "protected" },
      policyVersion: { integerValue: "1" },
      nonce: { stringValue: "abcdef1234567890" },
      payloadSha256: { stringValue: "00".repeat(32) },
      createdBy: { stringValue: "owner-1" },
      expiresAt: { timestampValue: new Date(Date.now() + 3600_000).toISOString() },
    },
  });
  assertStatus("Owner writes signed nexDeployment", ownerDeploy, [200]);

  const agentReadDeploy = await req("GET", "/users/owner-1/endpoints/ep-1/nexDeployments/dep-1", agentJwt);
  assertStatus("Enrolled agent reads its nexDeployment", agentReadDeploy, [200]);

  const otherReadDeploy = await req("GET", "/users/owner-1/endpoints/ep-1/nexDeployments/dep-1", otherJwt);
  assertStatus("Cross-tenant owner cannot read ep-1 deployment", otherReadDeploy, [403]);

  const agentWriteDeploy = await req("POST", "/users/owner-1/endpoints/ep-1/nexDeployments?documentId=dep-fake", agentJwt, {
    fields: {
      targetEndpointId: { stringValue: "ep-1" },
      mode: { stringValue: "normal" },
      policyVersion: { integerValue: "99" },
      nonce: { stringValue: "badnonce123456" },
      payloadSha256: { stringValue: "ff".repeat(32) },
      createdBy: { stringValue: "agent-uid-1" },
      expiresAt: { timestampValue: new Date(Date.now() + 3600_000).toISOString() },
    },
  });
  assertStatus("Enrolled agent cannot forge nexDeployments", agentWriteDeploy, [403]);

  const agentWriteInv = await req("PATCH", "/users/owner-1/endpoints/ep-1/inventory/apps", agentJwt, {
    fields: {
      endpointId: { stringValue: "ep-1" },
      updatedAt: { timestampValue: new Date().toISOString() },
      inventoryHash: { stringValue: "abc123" },
    },
  });
  assertStatus("Enrolled agent writes inventory/apps subcollection", agentWriteInv, [200]);

  const agentAck = await req("POST", "/users/owner-1/endpoints/ep-1/nexAcks?documentId=ack-1", agentJwt, {
    fields: {
      endpointId: { stringValue: "ep-1" },
      deploymentId: { stringValue: "dep-1" },
      state: { stringValue: "enforced" },
      acknowledgedAt: { timestampValue: new Date().toISOString() },
    },
  });
  assertStatus("Enrolled agent creates nexAck", agentAck, [200]);

  const ownerReleaseWrite = await req("PATCH", "/releases/windows", ownerJwt, {
    fields: {
      platform: { stringValue: "windows" },
      version: { stringValue: "1.4.0" },
      buildNumber: { integerValue: "140" },
      sha256: { stringValue: "aa".repeat(32) },
      downloadUrl: { stringValue: "https://github.com/monish0001000/Sentinel_SOC/releases/download/v1.4.0/SentinelAgentSetup.exe" },
      publishedAt: { timestampValue: new Date().toISOString() },
    },
  });
  assertStatus("Non-anonymous operator writes /releases/windows", ownerReleaseWrite, [200]);

  const agentReleaseWrite = await req("PATCH", "/releases/windows", agentJwt, {
    fields: {
      platform: { stringValue: "windows" },
      version: { stringValue: "9.9.9" },
      buildNumber: { integerValue: "999" },
      sha256: { stringValue: "bb".repeat(32) },
      downloadUrl: { stringValue: "https://evil.example/a.exe" },
      publishedAt: { timestampValue: new Date().toISOString() },
    },
  });
  assertStatus("Anonymous enrolled agent blocked from modifying /releases/*", agentReleaseWrite, [403]);

  const agentReleaseRead = await req("GET", "/releases/windows", agentJwt);
  assertStatus("Enrolled agent reads /releases/windows manifest", agentReleaseRead, [200]);

  const agentStreamWrite = await req("PATCH", "/users/owner-1/endpoints/ep-1/screenStream/current", agentJwt, {
    fields: {
      endpointId: { stringValue: "ep-1" },
      updatedAt: { timestampValue: new Date().toISOString() },
      streamTransport: { stringValue: "firestore" },
      seq: { integerValue: "1" },
      frameBase64: { stringValue: "ZmFrZQ==" },
    },
  });
  assertStatus("Enrolled agent writes screenStream/current", agentStreamWrite, [200]);

  const tokenInConfigBlocked = await req("PATCH", "/users/owner-1/endpoints/ep-1/autoCaptureConfig/current", ownerJwt, {
    fields: {
      enabled: { booleanValue: true },
      botToken: { stringValue: "should-be-blocked" },
    },
  });
  assertStatus("Bot token blocked in Firestore autoCaptureConfig", tokenInConfigBlocked, [403]);

  const otherStreamRead = await req("GET", "/users/owner-1/endpoints/ep-1/screenStream/current", otherJwt);
  assertStatus("Cross-tenant owner blocked from screenStream/current", otherStreamRead, [403]);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
