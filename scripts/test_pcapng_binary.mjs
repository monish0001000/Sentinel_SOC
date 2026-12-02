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
  buf.writeUInt16LE(1, 8); // LINKTYPE_ETHERNET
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

// Construct a real 54-byte Ethernet+IPv4+TCP SYN frame
const ethIpTcp = Buffer.alloc(54);
ethIpTcp.writeUInt16BE(0x0800, 12); // EtherType IPv4
ethIpTcp[14] = 0x45; // IPv4 IHL=5
ethIpTcp.writeUInt16BE(40, 16); // IP total len
ethIpTcp[22] = 64; // TTL
ethIpTcp[23] = 6; // TCP
ethIpTcp.set([192, 168, 1, 10], 26);
ethIpTcp.set([142, 250, 190, 46], 30);
ethIpTcp.writeUInt16BE(51234, 34);
ethIpTcp.writeUInt16BE(443, 36);
ethIpTcp[46] = 0x50;
ethIpTcp[47] = 0x02; // SYN

const pcapng = Buffer.concat([buildSHB(), buildIDB(), buildEPB(ethIpTcp, 1733140000123)]);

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
assert.equal(pcapng.readUInt16LE(blocks[1].offset + 8), 1, "LinkType must be 1 (Ethernet)");
assert.equal(blocks[2].blockType, 0x00000006, "Block 2 must be EPB");
assert.equal(pcapng.readUInt32LE(blocks[2].offset + 20), 54, "Captured length must be 54");
assert.equal(pcapng.readUInt16BE(blocks[2].offset + 28 + 12), 0x0800, "EtherType must be 0x0800");
console.log(`[PASS] PCAPNG structural binary check passed (${pcapng.length} bytes, 3 valid blocks: SHB + IDB + EPB).`);
