/**
 * Local PCAPNG (Next Generation Capture File Format) writer + IndexedDB chunk store.
 * Stores raw packet bytes ONLY locally in IndexedDB and exports valid .pcapng files
 * directly to the administrator's computer (never uploads raw PCAPNG to Firebase).
 */

const DB_NAME = "SentinelPcapngDB";
const DB_VERSION = 1;
const STORE_CHUNKS = "chunks";

export interface PcapngPacketInput {
  packetNo: number;
  capturedAt: Date;
  rawFrameBase64: string;
}

export interface StoredPcapngChunk {
  id?: number;
  sessionId: string;
  epbBytes: Uint8Array;
  packetNo: number;
  byteLength: number;
}

function openPcapDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_CHUNKS)) {
        const store = db.createObjectStore(STORE_CHUNKS, { keyPath: "id", autoIncrement: true });
        store.createIndex("by_session", "sessionId", { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export function decodeBase64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

/**
 * Ensures bytes written to LINKTYPE_IPV4 (228) are genuine raw IPv4 packets ((b[0] >> 4) === 4).
 * If a legacy pre-v1.5.4 agent prepended a 14-byte Ethernet II header (EtherType 0x0800 at [12..13]),
 * strip those 14 bytes; otherwise reject non-IPv4 frames so Wireshark never sees "Bogus IPv4 version".
 */
export function normalizeRawIpv4ForPcapng(frameBytes: Uint8Array): Uint8Array | null {
  if (frameBytes.length >= 20 && (frameBytes[0] >> 4) === 4) {
    const ihl = (frameBytes[0] & 0x0f) * 4;
    if (ihl >= 20 && frameBytes.length >= ihl) return frameBytes;
  }
  if (
    frameBytes.length >= 34 &&
    frameBytes[12] === 0x08 &&
    frameBytes[13] === 0x00 &&
    (frameBytes[14] >> 4) === 4
  ) {
    const stripped = frameBytes.slice(14);
    const ihl = (stripped[0] & 0x0f) * 4;
    if (ihl >= 20 && stripped.length >= ihl) return stripped;
  }
  return null;
}

function pad4(len: number): number {
  return (4 - (len % 4)) % 4;
}

export function buildSectionHeaderBlock(): Uint8Array {
  // SHB: Type(4)=0x0A0D0D0A, TotalLen(4)=28, ByteOrderMagic(4)=0x1A2B3C4D, Major(2)=1, Minor(2)=0, SectionLen(8)=-1, TotalLen(4)=28
  const buf = new ArrayBuffer(28);
  const dv = new DataView(buf);
  dv.setUint32(0, 0x0a0d0d0a, true);
  dv.setUint32(4, 28, true);
  dv.setUint32(8, 0x1a2b3c4d, true);
  dv.setUint16(12, 1, true);
  dv.setUint16(14, 0, true);
  dv.setUint32(16, 0xffffffff, true);
  dv.setUint32(20, 0xffffffff, true);
  dv.setUint32(24, 28, true);
  return new Uint8Array(buf);
}

export function buildInterfaceDescriptionBlock(ifName = "Sentinel-IPv4"): Uint8Array {
  // IDB: Type(4)=1, TotalLen(4)=32, LinkType(2)=228 (LINKTYPE_IPV4 - raw IPv4 without fabricated L2/MAC headers),
  // Reserved(2)=0, SnapLen(4)=65535, Option if_tsresol(9, len 1, val 6 = 10^-6s), opt_endofopt
  void ifName;
  const totalLen = 32;
  const buf = new ArrayBuffer(totalLen);
  const dv = new DataView(buf);
  dv.setUint32(0, 0x00000001, true);
  dv.setUint32(4, totalLen, true);
  dv.setUint16(8, 228, true); // LINKTYPE_IPV4
  dv.setUint16(10, 0, true);
  dv.setUint32(12, 65535, true);
  // Option: if_tsresol = 6 (microseconds)
  dv.setUint16(16, 9, true);
  dv.setUint16(18, 1, true);
  dv.setUint8(20, 6);
  // End of options
  dv.setUint16(24, 0, true);
  dv.setUint16(26, 0, true);
  dv.setUint32(28, totalLen, true);
  return new Uint8Array(buf);
}

export function buildEnhancedPacketBlock(frameBytes: Uint8Array, timestampMs: number): Uint8Array {
  const capLen = frameBytes.length;
  const padding = pad4(capLen);
  const totalLen = 32 + capLen + padding;
  const buf = new ArrayBuffer(totalLen);
  const dv = new DataView(buf);
  const u8 = new Uint8Array(buf);

  const micros = BigInt(Math.max(0, Math.floor(timestampMs))) * 1000n;
  const tsHigh = Number((micros >> 32n) & 0xffffffffn);
  const tsLow = Number(micros & 0xffffffffn);

  dv.setUint32(0, 0x00000006, true); // EPB type
  dv.setUint32(4, totalLen, true);
  dv.setUint32(8, 0, true); // Interface ID 0
  dv.setUint32(12, tsHigh, true);
  dv.setUint32(16, tsLow, true);
  dv.setUint32(20, capLen, true);
  dv.setUint32(24, capLen, true);
  u8.set(frameBytes, 28);
  dv.setUint32(totalLen - 4, totalLen, true);
  return u8;
}

export async function appendPacketsToIndexedDb(
  sessionId: string,
  packets: PcapngPacketInput[]
): Promise<{ addedCount: number; addedBytes: number; skippedNoRaw: number }> {
  const valid = packets.filter((p) => Boolean(p.rawFrameBase64));
  let skippedNoRaw = packets.length - valid.length;
  if (valid.length === 0) return { addedCount: 0, addedBytes: 0, skippedNoRaw };

  const db = await openPcapDb();
  let addedBytes = 0;
  let addedCount = 0;

  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_CHUNKS, "readwrite");
    const store = tx.objectStore(STORE_CHUNKS);
    for (const pkt of valid) {
      const decoded = decodeBase64ToBytes(pkt.rawFrameBase64);
      const frame = normalizeRawIpv4ForPcapng(decoded);
      if (!frame) {
        skippedNoRaw++;
        continue;
      }
      const epb = buildEnhancedPacketBlock(frame, pkt.capturedAt.getTime());
      addedBytes += epb.byteLength;
      addedCount++;
      store.add({
        sessionId,
        epbBytes: epb,
        packetNo: pkt.packetNo,
        byteLength: epb.byteLength,
      } satisfies StoredPcapngChunk);
    }
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });

  db.close();
  return { addedCount, addedBytes, skippedNoRaw };
}

export async function exportSessionAsPcapngBlob(sessionId: string): Promise<{ blob: Blob; packetCount: number; fileSizeBytes: number }> {
  const db = await openPcapDb();
  const chunks: StoredPcapngChunk[] = await new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_CHUNKS, "readonly");
    const idx = tx.objectStore(STORE_CHUNKS).index("by_session");
    const req = idx.getAll(IDBKeyRange.only(sessionId));
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
  db.close();

  const shb = buildSectionHeaderBlock();
  const idb = buildInterfaceDescriptionBlock();
  const parts: BlobPart[] = [shb.buffer as ArrayBuffer, idb.buffer as ArrayBuffer];
  let totalBytes = shb.byteLength + idb.byteLength;

  for (const ch of chunks) {
    parts.push(ch.epbBytes.buffer as ArrayBuffer);
    totalBytes += ch.epbBytes.byteLength;
  }

  const blob = new Blob(parts, { type: "application/vnd.tcpdump.pcap" });
  return { blob, packetCount: chunks.length, fileSizeBytes: totalBytes };
}

export async function clearSessionFromIndexedDb(sessionId: string): Promise<void> {
  const db = await openPcapDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_CHUNKS, "readwrite");
    const idx = tx.objectStore(STORE_CHUNKS).index("by_session");
    const req = idx.openCursor(IDBKeyRange.only(sessionId));
    req.onsuccess = () => {
      const cursor = req.result;
      if (cursor) {
        cursor.delete();
        cursor.continue();
      }
    };
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

export function buildPcapngBlobFromPackets(packets: PcapngPacketInput[]): { blob: Blob; packetCount: number; fileSizeBytes: number } {
  const shb = buildSectionHeaderBlock();
  const idb = buildInterfaceDescriptionBlock();
  const parts: BlobPart[] = [shb.buffer as ArrayBuffer, idb.buffer as ArrayBuffer];
  let totalBytes = shb.byteLength + idb.byteLength;
  let count = 0;

  for (const pkt of packets) {
    if (!pkt.rawFrameBase64) continue;
    const frame = normalizeRawIpv4ForPcapng(decodeBase64ToBytes(pkt.rawFrameBase64));
    if (!frame) continue;
    const epb = buildEnhancedPacketBlock(frame, pkt.capturedAt.getTime());
    parts.push(epb.buffer as ArrayBuffer);
    totalBytes += epb.byteLength;
    count++;
  }
  return {
    blob: new Blob(parts, { type: "application/vnd.tcpdump.pcap" }),
    packetCount: count,
    fileSizeBytes: totalBytes,
  };
}

export async function downloadBlobToComputer(blob: Blob, fileName: string): Promise<void> {
  const w = window as unknown as {
    showSaveFilePicker?: (opts: unknown) => Promise<{
      createWritable: () => Promise<{ write: (b: Blob) => Promise<void>; close: () => Promise<void> }>;
    }>;
  };
  if (typeof w.showSaveFilePicker === "function") {
    try {
      const handle = await w.showSaveFilePicker({
        suggestedName: fileName,
        types: [{ description: "PCAPNG Packet Capture", accept: { "application/vnd.tcpdump.pcap": [".pcapng"] } }],
      });
      const writable = await handle.createWritable();
      await writable.write(blob);
      await writable.close();
      return;
    } catch (err) {
      if ((err as { name?: string })?.name === "AbortError") return;
    }
  }

  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
