import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

// Simulated RADIUS constants (RFC 2865 style). No real network traffic is
// generated anywhere in this project; packets are plain in-memory objects
// that may optionally be encoded to a RADIUS-like binary buffer.

export const CODE = Object.freeze({
  ACCESS_REQUEST: 1,
  ACCESS_ACCEPT: 2,
  ACCESS_REJECT: 3,
  ACCESS_CHALLENGE: 11,
});

export const ATTR = Object.freeze({
  USER_NAME: 1,
  USER_PASSWORD: 2,
  NAS_IP_ADDRESS: 4,
  FRAMED_IP_ADDRESS: 8,
  REPLY_MESSAGE: 18,
  NAS_IDENTIFIER: 32,
  PROXY_STATE: 33,
  ACCT_STATUS_TYPE: 40,
});

const CODE_NAMES = {
  [CODE.ACCESS_REQUEST]: 'Access-Request',
  [CODE.ACCESS_ACCEPT]: 'Access-Accept',
  [CODE.ACCESS_REJECT]: 'Access-Reject',
  [CODE.ACCESS_CHALLENGE]: 'Access-Challenge',
};

export function codeName(code) {
  return CODE_NAMES[code] ?? `Code(${code})`;
}

// Deterministic 16-byte authenticator used by the simulation. Real RADIUS
// uses MD5-derived Request/Response Authenticators; here we only need stable
// values so retransmitted packets compare equal.
export function simAuthenticator(seed) {
  return createHash('sha256').update(`radius-sim-auth:${seed}`).digest().subarray(0, 16);
}

export function makePacket({ code, identifier, attributes = {}, authenticator, authSeed } = {}) {
  if (!Number.isInteger(code)) {
    throw new Error('makePacket: numeric code is required');
  }
  if (!Number.isInteger(identifier) || identifier < 0 || identifier > 255) {
    throw new Error('makePacket: identifier must be an integer in 0..255');
  }
  const auth = authenticator
    ? (Buffer.isBuffer(authenticator) ? authenticator : Buffer.from(authenticator, 'hex'))
    : simAuthenticator(authSeed ?? `${code}:${identifier}:${JSON.stringify(attributes)}`);
  if (auth.length !== 16) {
    throw new Error('makePacket: RADIUS authenticator must be exactly 16 bytes');
  }
  return { code, identifier, authenticator: Buffer.from(auth), attributes: { ...attributes } };
}

export function getAttrString(packet, type) {
  const value = packet?.attributes?.[type];
  if (value === undefined || value === null) return null;
  if (Buffer.isBuffer(value)) return value.toString('utf8');
  return String(value);
}

export function getUserName(packet) {
  return getAttrString(packet, ATTR.USER_NAME);
}

export function realmFromUserName(userName) {
  if (typeof userName !== 'string') return null;
  const at = userName.lastIndexOf('@');
  if (at <= 0 || at === userName.length - 1) return null;
  return userName.slice(at + 1).trim().toLowerCase();
}

// Minimal RADIUS-like wire codec:
//   0      code (1)
//   1      identifier (1)
//   2..3   length (2, big-endian, includes header)
//   4..19  authenticator (16)
//   20..   attributes TLV (type 1, length 1 incl. T/L, value)
// It exists only to make packet equality / Proxy-State handling concrete in
// tests; it is not a production RADIUS implementation.
export function encodePacket(packet) {
  const chunks = [];
  for (const [typeKey, rawValue] of Object.entries(packet.attributes)) {
    const type = Number(typeKey);
    const value = Buffer.isBuffer(rawValue) ? rawValue : Buffer.from(String(rawValue), 'utf8');
    if (type < 1 || type > 255) throw new Error(`encodePacket: bad attribute type ${type}`);
    if (value.length > 253) throw new Error(`encodePacket: attribute ${type} value exceeds 253 bytes`);
    chunks.push(Buffer.from([type, value.length + 2]), value);
  }
  const attributesBody = Buffer.concat(chunks);
  const length = 20 + attributesBody.length;
  const header = Buffer.alloc(20);
  header.writeUInt8(packet.code, 0);
  header.writeUInt8(packet.identifier, 1);
  header.writeUInt16BE(length, 2);
  packet.authenticator.copy(header, 4);
  return Buffer.concat([header, attributesBody]);
}

export function decodePacket(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  if (buf.length < 20) throw new Error('decodePacket: truncated RADIUS header');
  const code = buf.readUInt8(0);
  const identifier = buf.readUInt8(1);
  const length = buf.readUInt16BE(2);
  if (length < 20 || length > buf.length) {
    throw new Error('decodePacket: declared length is out of range');
  }
  const authenticator = Buffer.from(buf.subarray(4, 20));
  const attributes = {};
  let offset = 20;
  while (offset < length) {
    const type = buf.readUInt8(offset);
    const attributeLength = buf.readUInt8(offset + 1);
    if (attributeLength < 2 || offset + attributeLength > length) {
      throw new Error('decodePacket: malformed attribute TLV');
    }
    attributes[type] = Buffer.from(buf.subarray(offset + 2, offset + attributeLength));
    offset += attributeLength;
  }
  return { code, identifier, authenticator, attributes };
}

// Content fingerprint used to recognise identical client retransmissions.
// The authenticator is deterministic for our simulated packets, so identical
// requests encode to identical bytes.
export function packetFingerprint(packet) {
  return createHash('sha256').update(encodePacket(packet)).digest('hex');
}

// ---------------------------------------------------------------------------
// Simulated Proxy-State correlation token.
//
// In a real proxy chain the proxy appends its own Proxy-State attribute and
// the upstream echoes it unchanged. Here the Proxy-State value is an opaque
// signed token that names the exact client transaction / upstream leg /
// routing epoch that created it. The HMAC only protects the simulation token
// from accidental tampering; it is NOT a security boundary.
// ---------------------------------------------------------------------------

const TOKEN_PREFIX = 'rps1';
const TOKEN_SECRET = 'radius-proxy-simulated-proxy-state-only';

export function encodeProxyState(payload) {
  const body = Buffer.from(JSON.stringify({ ...payload, v: 1 }), 'utf8').toString('base64url');
  const signature = createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  return `${TOKEN_PREFIX}.${body}.${signature}`;
}

export function decodeProxyState(token) {
  if (typeof token !== 'string' || !token.startsWith(`${TOKEN_PREFIX}.`)) {
    throw new Error('Proxy-State: unsupported token format');
  }
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1] || !parts[2]) {
    throw new Error('Proxy-State: malformed token');
  }
  const [prefix, body, signature] = parts;
  if (prefix !== TOKEN_PREFIX) throw new Error('Proxy-State: bad token prefix');
  const expected = createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length || !timingSafeEqual(actualBuffer, expectedBuffer)) {
    throw new Error('Proxy-State: signature verification failed');
  }
  return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
}

export function truncateToken(token, max = 28) {
  if (typeof token !== 'string') return token;
  return token.length <= max ? token : `${token.slice(0, max - 1)}…`;
}
