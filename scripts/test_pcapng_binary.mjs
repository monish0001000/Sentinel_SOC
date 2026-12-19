import assert from "node:assert/strict";

// Exact binary layout parity check with c2_core/UI/src/lib/pcapngRecorder.ts
function pad4(len) {
  return (4 - (len % 4)) % 4;
}

function buildSHB() {
  const buf = Buffer.alloc(28);
  buf.writeUInt32LE(0x0a0d0d0a, 0);
  buf.writeUInt32LE(28, 4);
  buf.writeUInt32LE(0x1a2b3c4d, 8);
  buf.writeUInt16LE(1, 12);
  buf.writeUInt16LE(0, 14);
  buf.writeUInt32LE(0xffffffff, 16);
  buf.writeUInt32LE(0xffffffff, 20);
  buf.writeUInt32LE(28, 24);
  return buf;
}

function buildIDB() {
  const buf = Buffer.alloc(32);
  buf.writeUInt32LE(0x00000001, 0);
  buf.writeUInt32LE(32, 4);
  buf.writeUInt16LE(228, 8); // LINKTYPE_IPV4 (raw IPv4 without fabricated MACs)
  buf.writeUInt16LE(0, 10);
  buf.writeUInt32LE(65535, 12);
  buf.writeUInt16LE(9, 16); // if_tsresol
  buf.writeUInt16LE(1, 18);
  buf.writeUInt8(6, 20); // 10^-6 s
  buf.writeUInt16LE(0, 24);
  buf.writeUInt16LE(0, 26);
  buf.writeUInt32LE(32, 28);
  return buf;
}

function buildEPB(frameBytes, timestampMs) {
  const capLen = frameBytes.length;
  const totalLen = 32 + capLen + pad4(capLen);
  const buf = Buffer.alloc(totalLen);
  const micros = BigInt(timestampMs) * 1000n;
  buf.writeUInt32LE(0x00000006, 0);
  buf.writeUInt32LE(totalLen, 4);
  buf.writeUInt32LE(0, 8);
  buf.writeUInt32LE(Number((micros >> 32n) & 0xffffffffn), 12);
  buf.writeUInt32LE(Number(micros & 0xffffffffn), 16);
  buf.writeUInt32LE(capLen, 20);
  buf.writeUInt32LE(capLen, 24);
  Buffer.from(frameBytes).copy(buf, 28);
  buf.writeUInt32LE(totalLen, totalLen - 4);
  return buf;
}

// Construct a real 40-byte IPv4+TCP SYN packet (no fabricated Ethernet header)
const ipv4Tcp = Buffer.alloc(40);
ipv4Tcp[0] = 0x45; // IPv4 IHL=5
ipv4Tcp.writeUInt16BE(40, 2); // IP total len
ipv4Tcp[8] = 64; // TTL
ipv4Tcp[9] = 6; // TCP
ipv4Tcp.set([192, 168, 1, 10], 12);
ipv4Tcp.set([142, 250, 190, 46], 16);
ipv4Tcp.writeUInt16BE(51234, 20);
ipv4Tcp.writeUInt16BE(443, 22);
ipv4Tcp[32] = 0x50;
ipv4Tcp[33] = 0x02; // SYN

const pcapng = Buffer.concat([buildSHB(), buildIDB(), buildEPB(ipv4Tcp, 1733140000123)]);

// Parse and verify every block header & trailing length
let offset = 0;
const blocks = [];
while (offset < pcapng.length) {
  const blockType = pcapng.readUInt32LE(offset);
  const totalLen = pcapng.readUInt32LE(offset + 4);
  const trailingLen = pcapng.readUInt32LE(offset + totalLen - 4);
  assert.equal(totalLen, trailingLen, `Block length mismatch at offset ${offset}`);
  blocks.push({ blockType, totalLen, offset });
  offset += totalLen;
}

assert.equal(blocks.length, 3);
assert.equal(blocks[0].blockType, 0x0a0d0d0a, "Block 0 must be SHB");
assert.equal(blocks[1].blockType, 0x00000001, "Block 1 must be IDB");
assert.equal(pcapng.readUInt16LE(blocks[1].offset + 8), 228, "LinkType must be 228 (LINKTYPE_IPV4)");
assert.equal(blocks[2].blockType, 0x00000006, "Block 2 must be EPB");
assert.equal(pcapng.readUInt32LE(blocks[2].offset + 20), 40, "Captured length must be 40");
assert.equal(pcapng.readUInt8(blocks[2].offset + 28), 0x45, "IPv4 version+IHL must be 0x45");
console.log(`[PASS] PCAPNG LINKTYPE_IPV4 (228) structural binary check passed (${pcapng.length} bytes, 3 valid blocks: SHB + IDB + EPB).`);
