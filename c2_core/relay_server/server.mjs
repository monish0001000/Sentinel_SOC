import http from "node:http";
import crypto from "node:crypto";

export const MAX_PCAPNG_BYTES = 25 * 1024 * 1024; // 25 MB hard application limit

export function maskChatId(chatId) {
  const s = String(chatId || "").trim();
  if (!s) return "";
  return s.length <= 4 ? "••••" : `••••${s.slice(-4)}`;
}

export function validatePcapngBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 60) {
    return { valid: false, reason: "PCAPNG buffer too small (< 60 bytes)." };
  }
  const shbType = buf.readUInt32LE(0);
  const magic = buf.readUInt32LE(8);
  const idbType = buf.readUInt32LE(28);
  const linkType = buf.readUInt16LE(36);
  if (shbType !== 0x0a0d0d0a || magic !== 0x1a2b3c4d) {
    return { valid: false, reason: "Invalid PCAPNG Section Header Block." };
  }
  if (idbType !== 1 || linkType !== 228) {
    return { valid: false, reason: `Expected LINKTYPE_IPV4 (228) in IDB, got ${linkType}.` };
  }
  return { valid: true, linkType };
}

export async function defaultVerifyFirebaseToken(idToken, env = process.env) {
  if (!idToken) return { ok: false, error: "Missing Bearer token." };
  const emuHost = env.FIREBASE_AUTH_EMULATOR_HOST;
  const apiKey = env.FIREBASE_WEB_API_KEY || "fake-api-key";
  const baseUrl = emuHost
    ? `http://${emuHost}/identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`
    : `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(apiKey)}`;

  const res = await fetch(baseUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idToken }),
  });
  if (!res.ok) {
    return { ok: false, error: `Firebase Auth verification failed (${res.status}).` };
  }
  const data = await res.json();
  const uid = data?.users?.[0]?.localId;
  if (!uid) return { ok: false, error: "Token has no valid uid." };
  return { ok: true, uid };
}

function parseMultipart(bodyBuf, contentType) {
  const m = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType || "");
  if (!m) throw new Error("Missing multipart boundary.");
  const boundary = m[1] || m[2];
  const sep = Buffer.from(`--${boundary}`);

  const fields = {};
  let file = null;

  let pos = bodyBuf.indexOf(sep);
  while (pos !== -1) {
    const start = pos + sep.length;
    if (bodyBuf.slice(start, start + 2).toString() === "--") break;
    const headerStart = start + 2; // skip \r\n
    const headerEnd = bodyBuf.indexOf(Buffer.from("\r\n\r\n"), headerStart);
    if (headerEnd === -1) break;

    const rawHeaders = bodyBuf.slice(headerStart, headerEnd).toString("utf8");
    const nextPos = bodyBuf.indexOf(sep, headerEnd + 4);
    if (nextPos === -1) break;

    // Strip trailing \r\n before next boundary
    const partData = bodyBuf.slice(headerEnd + 4, nextPos - 2);
    const nameMatch = /name="([^"]+)"/i.exec(rawHeaders);
    const fileMatch = /filename="([^"]+)"/i.exec(rawHeaders);

    if (nameMatch) {
      if (fileMatch) {
        file = { fieldName: nameMatch[1], filename: fileMatch[1], buffer: partData };
      } else {
        fields[nameMatch[1]] = partData.toString("utf8");
      }
    }
    pos = nextPos;
  }

  return { fields, file };
}

export function isValidEndpointId(id) {
  return typeof id === "string" && /^[a-zA-Z0-9_-]{3,128}$/.test(id.trim());
}

export async function defaultVerifyEndpointOwnership(uid, endpointId, idToken, env = process.env, fetchImpl = fetch) {
  if (!isValidEndpointId(endpointId)) {
    return { ok: false, status: 400, error: "Invalid endpointId format." };
  }
  const emu = env.FIRESTORE_EMULATOR_HOST;
  const projectId = env.FIREBASE_PROJECT_ID || (emu ? "demo-no-project" : "");
  if (!projectId) {
    // Without Firestore verification configured, rely on uid-bound token + endpointId format validation
    return { ok: true };
  }
  const base = emu ? `http://${emu}` : "https://firestore.googleapis.com";
  const url = `${base}/v1/projects/${encodeURIComponent(projectId)}/databases/(default)/documents/users/${encodeURIComponent(uid)}/endpoints/${encodeURIComponent(endpointId)}`;
  const res = await fetchImpl(url, { headers: { Authorization: `Bearer ${idToken}` } });
  if (!res.ok) {
    return { ok: false, status: 403, error: `Endpoint ${endpointId} is not owned by authenticated tenant.` };
  }
  return { ok: true };
}

export function createRelayServer(options = {}) {
  const env = options.env || process.env;
  const verifyToken = options.verifyToken || ((t) => defaultVerifyFirebaseToken(t, env));
  const verifyOwnership = options.verifyOwnership || ((uid, epId, tok) => defaultVerifyEndpointOwnership(uid, epId, tok, env, options.fetchImpl || fetch));
  const fetchImpl = options.fetchImpl || fetch;
  const maxPcapPerMin = Math.max(1, Number(options.maxPcapPerMin ?? env.RELAY_MAX_PCAP_PER_MIN ?? 30));
  const maxFramesPerMin = Math.max(1, Number(options.maxFramesPerMin ?? env.RELAY_MAX_FRAMES_PER_MIN ?? 120));
  const deliveredCache = new Map(); // captureId -> { telegramMessageId, sha256, deliveredAt }
  // NOTE: Single-instance in-memory screen frame cache (120s TTL). NOT horizontally scalable across replicas.
  const screenFrames = new Map();
  const rateBuckets = new Map();

  function checkRateLimit(bucketKey, limitPerMin) {
    const now = Date.now();
    const entry = rateBuckets.get(bucketKey);
    if (!entry || now - entry.windowStart > 60_000) {
      rateBuckets.set(bucketKey, { windowStart: now, count: 1 });
      return true;
    }
    entry.count++;
    return entry.count <= limitPerMin;
  }

  const server = http.createServer(async (req, res) => {
    const corsHeaders = {
      "Access-Control-Allow-Origin": env.RELAY_CORS_ORIGIN || "*",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Content-Type": "application/json",
    };

    if (req.method === "OPTIONS") {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    const botToken = (env.TELEGRAM_BOT_TOKEN || "").trim();
    const allowedChatId = (env.TELEGRAM_ALLOWED_CHAT_ID || "").trim();
    const configured = Boolean(botToken && allowedChatId);

    if (req.method === "GET" && (req.url === "/api/v1/health" || req.url === "/api/v1/telegram/status")) {
      res.writeHead(200, corsHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          configured,
          chatIdMasked: maskChatId(allowedChatId),
          maxSegmentBytes: MAX_PCAPNG_BYTES,
          mode: "server_side_secret_relay",
        })
      );
      return;
    }

    if (req.method === "POST" && req.url === "/api/v1/screen/frame") {
      try {
        const authHeader = req.headers.authorization || "";
        const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
        const auth = await verifyToken(token);
        if (!auth.ok) {
          res.writeHead(401, corsHeaders);
          res.end(JSON.stringify({ ok: false, error: auth.error || "Unauthorized" }));
          return;
        }
        if (!checkRateLimit(`frame:${auth.uid}`, maxFramesPerMin)) {
          res.writeHead(429, corsHeaders);
          res.end(JSON.stringify({ ok: false, error: "Screen frame rate limit exceeded." }));
          return;
        }
        const chunks = [];
        let len = 0;
        for await (const ch of req) {
          len += ch.length;
          if (len > 1024 * 1024) {
            res.writeHead(413, corsHeaders);
            res.end(JSON.stringify({ ok: false, error: "Screen frame exceeds 1 MB limit." }));
            return;
          }
          chunks.push(ch);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const endpointId = String(body.endpointId || "").trim();
        const frameBase64 = String(body.frameBase64 || "");
        if (!isValidEndpointId(endpointId) || !frameBase64 || frameBase64.length > 980_000) {
          res.writeHead(400, corsHeaders);
          res.end(JSON.stringify({ ok: false, error: "Invalid endpointId or frameBase64." }));
          return;
        }
        const ownCheck = await verifyOwnership(auth.uid, endpointId, token);
        if (!ownCheck.ok) {
          res.writeHead(ownCheck.status || 403, corsHeaders);
          res.end(JSON.stringify({ ok: false, error: ownCheck.error || "Forbidden" }));
          return;
        }
        screenFrames.set(`${auth.uid}:${endpointId}`, {
          uid: auth.uid,
          endpointId,
          sessionId: String(body.sessionId || ""),
          seq: Number(body.seq || 0),
          width: Number(body.width || 0),
          height: Number(body.height || 0),
          frameBase64,
          updatedAtMs: Date.now(),
        });
        res.writeHead(200, corsHeaders);
        res.end(JSON.stringify({ ok: true }));
      } catch (err) {
        res.writeHead(400, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : "Bad request" }));
      }
      return;
    }

    if (req.method === "GET" && req.url?.startsWith("/api/v1/screen/frame")) {
      const authHeader = req.headers.authorization || "";
      const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
      const auth = await verifyToken(token);
      if (!auth.ok) {
        res.writeHead(401, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: auth.error || "Unauthorized" }));
        return;
      }
      const u = new URL(req.url, "http://localhost");
      const endpointId = String(u.searchParams.get("endpointId") || "").trim();
      const entry = screenFrames.get(`${auth.uid}:${endpointId}`);
      if (!entry || Date.now() - entry.updatedAtMs > 120_000) {
        res.writeHead(404, corsHeaders);
        res.end(JSON.stringify({ ok: false, error: "No active screen frame." }));
        return;
      }
      res.writeHead(200, corsHeaders);
      res.end(JSON.stringify({ ok: true, ...entry }));
      return;
    }

    if (req.method === "POST" && req.url === "/api/v1/evidence/pcapng") {
      try {
        const authHeader = req.headers.authorization || "";
        const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
        const auth = await verifyToken(token);
        if (!auth.ok) {
          res.writeHead(401, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: auth.error || "Unauthorized" }));
          return;
        }
        if (!checkRateLimit(`pcap:${auth.uid}`, maxPcapPerMin)) {
          res.writeHead(429, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: "PCAPNG upload rate limit exceeded." }));
          return;
        }

        const chunks = [];
        let totalLen = 0;
        for await (const chunk of req) {
          totalLen += chunk.length;
          if (totalLen > MAX_PCAPNG_BYTES + 256 * 1024) {
            res.writeHead(413, corsHeaders);
            res.end(JSON.stringify({ ok: false, status: "Failed", error: "Upload exceeds 25 MB application limit." }));
            return;
          }
          chunks.push(chunk);
        }

        const bodyBuf = Buffer.concat(chunks);
        const { fields, file } = parseMultipart(bodyBuf, req.headers["content-type"]);

        if (!file || !file.buffer || file.buffer.length === 0) {
          res.writeHead(400, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: "Missing pcapng file." }));
          return;
        }

        if (file.buffer.length > MAX_PCAPNG_BYTES) {
          res.writeHead(413, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: "PCAPNG exceeds 25 MB limit; never truncated." }));
          return;
        }

        const check = validatePcapngBuffer(file.buffer);
        if (!check.valid) {
          res.writeHead(400, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: check.reason }));
          return;
        }

        const actualSha256 = crypto.createHash("sha256").update(file.buffer).digest("hex");
        const submittedSha = (fields.sha256 || "").trim().toLowerCase();
        if (submittedSha && submittedSha !== actualSha256) {
          res.writeHead(400, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: "SHA-256 verification mismatch." }));
          return;
        }

        const captureId = (fields.captureId || "").trim();
        const endpointId = (fields.endpointId || "").trim();
        if (!captureId || !isValidEndpointId(endpointId)) {
          res.writeHead(400, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: "Valid captureId and endpointId are required." }));
          return;
        }
        const ownCheck = await verifyOwnership(auth.uid, endpointId, token);
        if (!ownCheck.ok) {
          res.writeHead(ownCheck.status || 403, corsHeaders);
          res.end(JSON.stringify({ ok: false, status: "Failed", error: ownCheck.error || "Forbidden" }));
          return;
        }

        if (deliveredCache.has(captureId)) {
          const prev = deliveredCache.get(captureId);
          res.writeHead(200, corsHeaders);
          res.end(
            JSON.stringify({
              ok: true,
              status: "Delivered",
              deduplicated: true,
              telegramMessageId: prev.telegramMessageId,
              sha256: prev.sha256,
            })
          );
          return;
        }

        if (!configured) {
          res.writeHead(503, corsHeaders);
          res.end(
            JSON.stringify({
              ok: false,
              status: "Failed",
              error: "Server-side TELEGRAM_BOT_TOKEN or TELEGRAM_ALLOWED_CHAT_ID is not configured.",
            })
          );
          return;
        }

        const caption = [
          "Sentinel SOC Automated Network Evidence",
          `Endpoint: ${fields.endpointName || "Unknown"} (${fields.endpointId || "-"})`,
          `Capture ID: ${captureId}`,
          `Window: ${fields.startedAt || "-"} -> ${fields.stoppedAt || "-"} (${fields.durationSec || 0}s)`,
          `Size: ${file.buffer.length} bytes · Packets: ${fields.packetCount || 0} · Dropped: ${fields.droppedCount || 0}`,
          `Protocols: ${fields.protocols || "IPv4"}`,
          `SHA-256: ${actualSha256}`,
        ].join("\n");

        const form = new FormData();
        form.append("chat_id", allowedChatId);
        form.append("caption", caption);
        form.append("document", new Blob([file.buffer], { type: "application/vnd.tcpdump.pcap" }), file.filename || `${captureId}.pcapng`);

        const tgRes = await fetchImpl(`https://api.telegram.org/bot${encodeURIComponent(botToken)}/sendDocument`, {
          method: "POST",
          body: form,
        });
        const tgJson = await tgRes.json();
        const messageId = tgJson?.result?.message_id ? String(tgJson.result.message_id) : "";

        if (!tgRes.ok || !tgJson?.ok || !messageId) {
          res.writeHead(502, corsHeaders);
          res.end(
            JSON.stringify({
              ok: false,
              status: "Failed",
              error: tgJson?.description || `Telegram API returned HTTP ${tgRes.status}`,
            })
          );
          return;
        }

        deliveredCache.set(captureId, {
          telegramMessageId: messageId,
          sha256: actualSha256,
          deliveredAt: new Date().toISOString(),
        });

        // Log metadata ONLY (never log secrets)
        console.log(
          JSON.stringify({
            event: "pcapng_telegram_delivered",
            uid: auth.uid,
            endpointId: fields.endpointId || "",
            captureId,
            fileSizeBytes: file.buffer.length,
            sha256: actualSha256,
            telegramMessageId: messageId,
          })
        );

        res.writeHead(200, corsHeaders);
        res.end(
          JSON.stringify({
            ok: true,
            status: "Delivered",
            telegramMessageId: messageId,
            sha256: actualSha256,
          })
        );
      } catch (err) {
        res.writeHead(500, corsHeaders);
        res.end(
          JSON.stringify({
            ok: false,
            status: "Failed",
            error: err instanceof Error ? err.message : "Relay error",
          })
        );
      }
      return;
    }

    res.writeHead(404, corsHeaders);
    res.end(JSON.stringify({ ok: false, error: "Not found" }));
  });

  return server;
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, "/")}` || process.argv[1]?.endsWith("server.mjs")) {
  const port = Number(process.env.PORT || 8787);
  const host = (process.env.RELAY_BIND_HOST || "127.0.0.1").trim();
  const isLoopback = host === "127.0.0.1" || host === "::1" || host === "localhost";
  if (!isLoopback && process.env.ALLOW_REVERSE_PROXY_HTTP !== "true") {
    console.error("Refusing to bind insecure HTTP on non-loopback address without TLS reverse proxy (set ALLOW_REVERSE_PROXY_HTTP=true behind HTTPS proxy).");
    process.exit(1);
  }
  const srv = createRelayServer();
  srv.listen(port, host, () => {
    console.log(`Sentinel Evidence Telegram Relay listening on http://${host}:${port}`);
  });
}
