import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  ATTR,
  makePacket,
  encodePacket,
  decodePacket,
  getAttrString,
  realmFromUserName,
  packetFingerprint,
  encodeProxyState,
  decodeProxyState,
  simAuthenticator,
} from '../src/radius.js';

test('simulated RADIUS-like codec round-trips header and TLV attributes', () => {
  const packet = makePacket({
    code: CODE.ACCESS_REQUEST,
    identifier: 7,
    attributes: {
      [ATTR.USER_NAME]: 'alice@corp.example',
      [ATTR.PROXY_STATE]: 'rps1.body.sig',
      [ATTR.REPLY_MESSAGE]: 'hello',
    },
  });
  const wire = encodePacket(packet);
  assert.equal(wire.readUInt8(0), CODE.ACCESS_REQUEST);
  assert.equal(wire.readUInt8(1), 7);
  assert.equal(wire.readUInt16BE(2), wire.length);
  assert.equal(wire.subarray(4, 20).equals(packet.authenticator), true);

  const decoded = decodePacket(wire);
  assert.equal(decoded.code, CODE.ACCESS_REQUEST);
  assert.equal(decoded.identifier, 7);
  assert.equal(getAttrString(decoded, ATTR.USER_NAME), 'alice@corp.example');
  assert.equal(getAttrString(decoded, ATTR.PROXY_STATE), 'rps1.body.sig');
  assert.equal(getAttrString(decoded, ATTR.REPLY_MESSAGE), 'hello');
});

test('codec rejects truncated headers and malformed attribute lengths', () => {
  assert.throws(() => decodePacket(Buffer.from([1, 2, 0])), /truncated/);
  const bad = Buffer.alloc(24);
  bad.writeUInt8(1, 0);
  bad.writeUInt8(1, 1);
  bad.writeUInt16BE(24, 2);
  bad.writeUInt8(33, 20);
  bad.writeUInt8(200, 21); // attribute length beyond packet
  assert.throws(() => decodePacket(bad), /malformed attribute/);
});

test('makePacket validates Identifier range and authenticator length', () => {
  assert.throws(() => makePacket({ code: 1, identifier: 256 }), /identifier/);
  assert.throws(
    () => makePacket({ code: 1, identifier: 1, authenticator: Buffer.alloc(15) }),
    /authenticator/,
  );
  const auth = simAuthenticator('stable-seed');
  assert.equal(auth.length, 16);
  assert.ok(simAuthenticator('stable-seed').equals(auth));
});

test('realm is extracted from the last @ in User-Name and normalised', () => {
  assert.equal(realmFromUserName('alice@Corp.Example'), 'corp.example');
  assert.equal(realmFromUserName('bob@sub.corp.example'), 'sub.corp.example');
  assert.equal(realmFromUserName('no-at-sign'), null);
  assert.equal(realmFromUserName('@empty'), null);
  assert.equal(realmFromUserName(null), null);
});

test('identical packets have equal fingerprints; identifier changes fingerprint', () => {
  const attrs = { [ATTR.USER_NAME]: 'alice@corp.example', [ATTR.PROXY_STATE]: 'PS' };
  const first = makePacket({ code: 1, identifier: 7, attributes: attrs });
  const retransmit = makePacket({ code: 1, identifier: 7, attributes: { ...attrs } });
  assert.equal(packetFingerprint(first), packetFingerprint(retransmit));
  const otherId = makePacket({ code: 1, identifier: 8, attributes: attrs });
  assert.notEqual(packetFingerprint(first), packetFingerprint(otherId));
});

test('Proxy-State token round-trips its correlation payload', () => {
  const token = encodeProxyState({
    txn: 'txn-1',
    leg: 'leg-1',
    realm: 'corp.example',
    u: 'u-a',
    e: 1,
    c: 'nas-1',
    i: 7,
    g: 1,
  });
  assert.match(token, /^rps1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const payload = decodeProxyState(token);
  assert.equal(payload.v, 1);
  assert.equal(payload.txn, 'txn-1');
  assert.equal(payload.leg, 'leg-1');
  assert.equal(payload.u, 'u-a');
  assert.equal(payload.e, 1);
  assert.equal(payload.i, 7);
});

test('Proxy-State token rejects bad format, tampered signature and tampered body', () => {
  const token = encodeProxyState({ txn: 'txn-1', leg: 'leg-1', u: 'u-a', e: 1 });
  assert.throws(() => decodeProxyState('not-a-token'), /format/);
  assert.throws(() => decodeProxyState('rps1.only-two-parts'), /malformed/);

  const flippedSignature = `${token.slice(0, -2)}AA`;
  assert.throws(() => decodeProxyState(flippedSignature), /signature/);

  const [prefix, body, signature] = token.split('.');
  const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  payload.txn = 'txn-attacker';
  const tamperedBody = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  assert.throws(
    () => decodeProxyState(`${prefix}.${tamperedBody}.${signature}`),
    /signature/,
  );
});
