import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createRelayServer } from "./server.mjs";

function makeValidIpv4Pcapng() {
  const shb = Buffer.alloc(28);
  shb.writeUInt32LE(0x0a0d0d0a, 0);
  shb.writeUInt32LE(28, 4);
  shb.writeUInt32LE(0x1a2b3c4d, 8);
  shb.writeUInt16LE(1, 12);
  shb.writeUInt16LE(0, 14);
  shb.writeUInt32LE(0xffffffff, 16);
  shb.writeUInt32LE(0xffffffff, 20);
  shb.writeUInt32LE(28, 24);

  const idb = Buffer.alloc(32);
  idb.writeUInt32LE(0x00000001, 0);
  idb.writeUInt32LE(32, 4);
  idb.writeUInt16LE(228, 8); // LINKTYPE_IPV4
  idb.writeUInt32LE(65535, 12);
  idb.writeUInt16LE(9, 16);
  idb.writeUInt16LE(1, 18);
  idb.writeUInt8(6, 20);
  idb.writeUInt32LE(32, 28);

  const ipv4 = Buffer.from("4500001c00010000401100000a0000010a00000204d2003500080000", "hex");
  const epb = Buffer.alloc(32 + ipv4.length);
  epb.writeUInt32LE(0x00000006, 0);
  epb.writeUInt32LE(epb.length, 4);
  epb.writeUInt32LE(ipv4.length, 20);
  epb.writeUInt32LE(ipv4.length, 24);
  ipv4.copy(epb, 28);
  epb.writeUInt32LE(epb.length, epb.length - 4);

  return Buffer.concat([shb, idb, epb]);
}

function buildMultipart(fields, fileBuf) {
  const boundary = "----SentinelTestBoundary123";
  const parts = [];
  for (const [k, v] of Object.entries(fields)) {
    parts.push(
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`)
    );
  }
  parts.push(
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="pcapng"; filename="test.pcapng"\r\nContent-Type: application/vnd.tcpdump.pcap\r\n\r\n`
    )
  );
  parts.push(fileBuf);
  parts.push(Buffer.from(`\r\n--${boundary}--\r\n`));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(parts),
  };
}

test("Relay hides bot token, enforces auth, validates LINKTYPE_IPV4 + SHA-256, and deduplicates", async () => {
  let telegramCalls = 0;
  const server = createRelayServer({
    env: {
      TELEGRAM_BOT_TOKEN: "secret-test-bot-token-999",
      TELEGRAM_ALLOWED_CHAT_ID: "123456789",
    },
    maxFramesPerMin: 3,
    verifyToken: async (token) => (token === "valid-token" ? { ok: true, uid: "uid-1" } : { ok: false, error: "Invalid" }),
    verifyOwnership: async (uid, epId) => (uid === "uid-1" && epId === "ep-1" ? { ok: true } : { ok: false, status: 403, error: "Not owner" }),
    fetchImpl: async () => {
      telegramCalls++;
      return new Response(JSON.stringify({ ok: true, result: { message_id: 777 } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  try {
    // 1. Status endpoint must NEVER expose bot token
    const statusRes = await fetch(`${base}/api/v1/telegram/status`);
    const statusText = await statusRes.text();
    assert.equal(statusRes.status, 200);
    assert.ok(!statusText.includes("secret-test-bot-token-999"));
    assert.match(statusText, /••••6789/);

    // 2. Unauthenticated upload rejected
    const pcap = makeValidIpv4Pcapng();
    const sha = crypto.createHash("sha256").update(pcap).digest("hex");
    const mp = buildMultipart({ captureId: "cap-1", endpointId: "ep-1", sha256: sha }, pcap);

    const unauth = await fetch(`${base}/api/v1/evidence/pcapng`, {
      method: "POST",
      headers: { "Content-Type": mp.contentType },
      body: mp.body,
    });
    assert.equal(unauth.status, 401);

    // 3. Valid upload delivers & returns Telegram message_id
    const okRes = await fetch(`${base}/api/v1/evidence/pcapng`, {
      method: "POST",
      headers: {
        Authorization: "Bearer valid-token",
        "Content-Type": mp.contentType,
      },
      body: mp.body,
    });
    const okJson = await okRes.json();
    assert.equal(okRes.status, 200);
    assert.equal(okJson.status, "Delivered");
    assert.equal(okJson.telegramMessageId, "777");
    assert.equal(telegramCalls, 1);

    // 4. Retry with same captureId is idempotent (no duplicate Telegram upload)
    const retryRes = await fetch(`${base}/api/v1/evidence/pcapng`, {
      method: "POST",
      headers: {
        Authorization: "Bearer valid-token",
        "Content-Type": mp.contentType,
      },
      body: mp.body,
    });
    const retryJson = await retryRes.json();
    assert.equal(retryRes.status, 200);
    assert.equal(retryJson.deduplicated, true);
    assert.equal(telegramCalls, 1);

    // 5. Screen frame streaming enforces uid tenant isolation
    const postFrame = await fetch(`${base}/api/v1/screen/frame`, {
      method: "POST",
      headers: { Authorization: "Bearer valid-token", "Content-Type": "application/json" },
      body: JSON.stringify({ endpointId: "ep-1", sessionId: "s1", seq: 1, width: 1280, height: 720, frameBase64: "AAAA" }),
    });
    assert.equal(postFrame.status, 200);
    const getFrame = await fetch(`${base}/api/v1/screen/frame?endpointId=ep-1`, {
      headers: { Authorization: "Bearer valid-token" },
    });
    assert.equal(getFrame.status, 200);
    const frameJson = await getFrame.json();
    assert.equal(frameJson.frameBase64, "AAAA");

    // 6. Cross-tenant endpointId rejected with 403
    const crossTenant = await fetch(`${base}/api/v1/screen/frame`, {
      method: "POST",
      headers: { Authorization: "Bearer valid-token", "Content-Type": "application/json" },
      body: JSON.stringify({ endpointId: "ep-other", sessionId: "s1", seq: 1, frameBase64: "AAAA" }),
    });
    assert.equal(crossTenant.status, 403);

    // 7. Rate limiter returns 429 after maxFramesPerMin (3)
    await fetch(`${base}/api/v1/screen/frame`, {
      method: "POST",
      headers: { Authorization: "Bearer valid-token", "Content-Type": "application/json" },
      body: JSON.stringify({ endpointId: "ep-1", sessionId: "s1", seq: 2, frameBase64: "AAAA" }),
    });
    const rateLimited = await fetch(`${base}/api/v1/screen/frame`, {
      method: "POST",
      headers: { Authorization: "Bearer valid-token", "Content-Type": "application/json" },
      body: JSON.stringify({ endpointId: "ep-1", sessionId: "s1", seq: 3, frameBase64: "AAAA" }),
    });
    assert.equal(rateLimited.status, 429);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
