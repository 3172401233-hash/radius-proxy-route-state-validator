import { test } from 'node:test';
import assert from 'node:assert/strict';
import { RadiusProxyStateMachine } from '../src/machine.js';
import {
  CODE,
  ATTR,
  makePacket,
  encodePacket,
  decodePacket,
  getAttrString,
  decodeProxyState,
  encodeProxyState,
  simAuthenticator,
} from '../src/radius.js';

const ROUTING_CORP = { 'corp.example': { primary: 'u-a', backups: ['u-b'] } };

function clientRequestEvent(overrides = {}) {
  const identifier = overrides.identifier ?? 7;
  const proxyState = overrides.proxyState ?? null;
  const packet = makePacket({
    code: CODE.ACCESS_REQUEST,
    identifier,
    attributes: {
      [ATTR.USER_NAME]: overrides.userName ?? 'alice@corp.example',
      ...(proxyState != null ? { [ATTR.PROXY_STATE]: proxyState } : {}),
      ...(overrides.extraAttributes ?? {}),
    },
    authenticator: overrides.authenticator,
  });
  return {
    type: 'access-request',
    seq: overrides.seq ?? 0,
    clientId: overrides.clientId ?? 'nas-1',
    identifier,
    realm: overrides.realm ?? 'corp.example',
    proxyState,
    packet,
  };
}

function upstreamResponseEvent(leg, { upstream, code = CODE.ACCESS_ACCEPT, seed = 'resp', extraAttributes = {} } = {}) {
  const packet = makePacket({
    code,
    identifier: leg.upstreamIdentifier,
    attributes: {
      [ATTR.USER_NAME]: 'alice@corp.example',
      [ATTR.PROXY_STATE]: leg.proxyState,
      ...extraAttributes,
    },
    authenticator: simAuthenticator(`upstream-response:${seed}:${leg.legId}`),
  });
  return { type: 'upstream-response', upstream: upstream ?? leg.upstreamId, packet };
}

test('first request routes by realm and mints a signed per-leg Proxy-State token', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  const actions = proxy.handle(clientRequestEvent({ proxyState: 'CLIENT-PS-A' }));

  const decided = actions.find((action) => action.kind === 'route-decided');
  assert.ok(decided);
  assert.equal(decided.upstream, 'u-a');
  assert.equal(decided.epoch, 1);
  assert.equal(decided.upstreamIdentifier, 1);
  assert.equal(decided.via, 'realm-table');

  const payload = decodeProxyState(decided.proxyState);
  assert.equal(payload.txnId, 'txn-1');
  assert.equal(payload.legId, 'leg-1');
  assert.equal(payload.realm, 'corp.example');
  assert.equal(payload.upstream, 'u-a');
  assert.equal(payload.epoch, 1);
  assert.equal(payload.clientId, 'nas-1');
  assert.equal(payload.clientIdentifier, 7);
  assert.equal(payload.upstreamIdentifier, 1);

  const forward = actions.find((action) => action.kind === 'forward-request');
  assert.equal(forward.packet.code, CODE.ACCESS_REQUEST);
  assert.equal(forward.packet.identifier, 1);
  assert.equal(getAttrString(forward.packet, ATTR.PROXY_STATE), decided.proxyState);

  const wire = encodePacket(forward.packet);
  const decoded = decodePacket(wire);
  assert.equal(getAttrString(decoded, ATTR.PROXY_STATE), decided.proxyState);
});

test('retransmission after realm switch stays on the original sticky binding', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  const firstEvent = clientRequestEvent({ proxyState: 'CLIENT-PS-A' });
  proxy.handle(firstEvent);
  const firstForward = proxy.actionsByKind('forward-request')[0];
  const originalWire = encodePacket(firstForward.packet);

  proxy.handle({ type: 'route-switch', realm: 'corp.example', to: 'u-b' });
  assert.equal(proxy.routes.get('corp.example').primary, 'u-b');
  assert.equal(proxy.routes.get('corp.example').epoch, 2);

  const retransmitActions = proxy.handle({
    type: 'retransmit',
    clientId: 'nas-1',
    identifier: 7,
    packet: firstEvent.packet,
  });
  const retransmit = retransmitActions.find((action) => action.kind === 'retransmit-upstream');
  assert.ok(retransmit);
  assert.equal(retransmit.upstream, 'u-a');
  assert.equal(retransmit.legId, 'leg-1');
  assert.equal(retransmit.proxyState, firstForward.proxyState);
  assert.equal(retransmit.upstreamIdentifier, 1);
  assert.equal(retransmit.boundRouteEpoch, 1);
  assert.equal(retransmit.currentRouteEpoch, 2);
  assert.equal(retransmit.stickyBinding, true);
  assert.ok(encodePacket(retransmit.packet).equals(originalWire));

  assert.equal(proxy.actionsByKind('forward-request').length, 1);
  const txn = proxy.txns.get('txn-1');
  assert.equal(txn.retransmissions, 1);
  assert.equal(txn.activeLegId, 'leg-1');
  assert.equal(txn.legs[0].routeEpoch, 1);
});

test('old upstream response on a still-active sticky leg is delivered legally with restored Proxy-State', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  proxy.handle(clientRequestEvent({ proxyState: 'CLIENT-PS-A' }));
  proxy.handle({ type: 'route-switch', realm: 'corp.example', to: 'u-b' });

  const leg = proxy.txns.get('txn-1').legs[0];
  const responseActions = proxy.handle(
    upstreamResponseEvent(leg, { seed: 'after-switch', extraAttributes: { [ATTR.REPLY_MESSAGE]: 'old u-a answer' } }),
  );
  const matched = responseActions.find((action) => action.kind === 'response-matched');
  const deliver = responseActions.find((action) => action.kind === 'deliver-client');
  assert.ok(matched);
  assert.equal(matched.correlation, 'proxy-state-token');
  assert.ok(deliver);
  assert.equal(deliver.clientId, 'nas-1');
  assert.equal(deliver.identifier, 7);
  assert.equal(deliver.response.code, CODE.ACCESS_ACCEPT);
  assert.equal(getAttrString(deliver.response, ATTR.PROXY_STATE), 'CLIENT-PS-A');
  assert.equal(getAttrString(deliver.response, ATTR.REPLY_MESSAGE), 'old u-a answer');
  assert.equal(proxy.txns.get('txn-1').status, 'answered');
  assert.equal(proxy.actionsByKind('stale-response-quarantined').length, 0);
});

test('failover creates a new leg; late old-leg response is quarantined and new-leg answer is delivered', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  proxy.handle(clientRequestEvent({ identifier: 9, proxyState: 'CLIENT-REC' }));
  const legOne = proxy.txns.get('txn-1').legs[0];

  const failureActions = proxy.handle({ type: 'upstream-failure', upstream: 'u-a', reason: 'unreachable' });
  assert.ok(failureActions.find((action) => action.kind === 'upstream-down'));
  assert.ok(failureActions.find((action) => action.kind === 'leg-failed'));
  const failover = failureActions.find((action) => action.kind === 'failover');
  assert.ok(failover);
  assert.equal(failover.fromLegId, 'leg-1');
  assert.equal(failover.fromUpstream, 'u-a');
  assert.equal(failover.toLegId, 'leg-2');
  assert.equal(failover.toUpstream, 'u-b');

  const txn = proxy.txns.get('txn-1');
  const legTwo = txn.legs[1];
  assert.equal(legOne.status, 'superseded');
  assert.equal(legTwo.upstreamId, 'u-b');
  assert.equal(txn.activeLegId, 'leg-2');
  assert.equal(txn.hadFailover, true);

  const lateActions = proxy.handle(upstreamResponseEvent(legOne, { seed: 'late-old' }));
  const quarantine = lateActions.find((action) => action.kind === 'stale-response-quarantined');
  assert.ok(quarantine);
  assert.equal(quarantine.reason, 'leg-superseded-by-failover');
  assert.equal(lateActions.find((action) => action.kind === 'deliver-client'), undefined);

  const answerActions = proxy.handle(upstreamResponseEvent(legTwo, { seed: 'new-leg' }));
  const deliver = answerActions.find((action) => action.kind === 'deliver-client');
  assert.ok(deliver);
  assert.equal(deliver.recovery, true);
  assert.equal(deliver.fromUpstream, 'u-b');
  assert.equal(deliver.identifier, 9);
  assert.equal(getAttrString(deliver.response, ATTR.PROXY_STATE), 'CLIENT-REC');
  assert.equal(proxy.actionsByKind('deliver-client').length, 1);
  assert.equal(proxy.actionsByKind('stale-response-quarantined').length, 1);
});

test('concurrent requests from different clients with the same Identifier stay isolated', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  proxy.handle(clientRequestEvent({ clientId: 'nas-a', identifier: 7, userName: 'alice@corp.example', proxyState: 'PS-A' }));
  proxy.handle(clientRequestEvent({ clientId: 'nas-b', identifier: 7, userName: 'bob@corp.example', proxyState: 'PS-B' }));

  const aliceTxn = proxy.txns.get('txn-1');
  const bobTxn = proxy.txns.get('txn-2');
  assert.equal(aliceTxn.clientIdentifier, 7);
  assert.equal(bobTxn.clientIdentifier, 7);
  const aliceLeg = aliceTxn.legs[0];
  const bobLeg = bobTxn.legs[0];
  assert.notEqual(aliceLeg.proxyState, bobLeg.proxyState);
  assert.equal(aliceLeg.upstreamIdentifier, 1);
  assert.equal(bobLeg.upstreamIdentifier, 2);

  const aliceAnswer = proxy.handle(upstreamResponseEvent(aliceLeg, { code: CODE.ACCESS_ACCEPT, seed: 'alice' }));
  const aliceDeliver = aliceAnswer.find((action) => action.kind === 'deliver-client');
  assert.equal(aliceDeliver.clientId, 'nas-a');
  assert.equal(aliceDeliver.response.code, CODE.ACCESS_ACCEPT);
  assert.equal(getAttrString(aliceDeliver.response, ATTR.PROXY_STATE), 'PS-A');

  const bobAnswer = proxy.handle(upstreamResponseEvent(bobLeg, { code: CODE.ACCESS_REJECT, seed: 'bob' }));
  const bobDeliver = bobAnswer.find((action) => action.kind === 'deliver-client');
  assert.equal(bobDeliver.clientId, 'nas-b');
  assert.equal(bobDeliver.response.code, CODE.ACCESS_REJECT);
  assert.equal(getAttrString(bobDeliver.response, ATTR.PROXY_STATE), 'PS-B');
});

test('equal upstream Identifiers on different upstreams do not cross-match', () => {
  const proxy = new RadiusProxyStateMachine({
    routing: {
      'a.example': { primary: 'u-a' },
      'b.example': { primary: 'u-b' },
    },
  });
  proxy.handle(clientRequestEvent({ clientId: 'nas-x', realm: 'a.example', userName: 'x@a.example', identifier: 1 }));
  proxy.handle(clientRequestEvent({ clientId: 'nas-y', realm: 'b.example', userName: 'y@b.example', identifier: 1 }));

  const legA = proxy.txns.get('txn-1').legs[0];
  const legB = proxy.txns.get('txn-2').legs[0];
  assert.equal(legA.upstreamId, 'u-a');
  assert.equal(legB.upstreamId, 'u-b');
  assert.equal(legA.upstreamIdentifier, 1);
  assert.equal(legB.upstreamIdentifier, 1);

  const answerB = proxy.handle(upstreamResponseEvent(legB, { seed: 'b-first' }));
  const deliverB = answerB.find((action) => action.kind === 'deliver-client');
  assert.equal(deliverB.clientId, 'nas-y');
  assert.equal(deliverB.txnId, 'txn-2');

  const answerA = proxy.handle(upstreamResponseEvent(legA, { seed: 'a-later' }));
  const deliverA = answerA.find((action) => action.kind === 'deliver-client');
  assert.equal(deliverA.clientId, 'nas-x');
  assert.equal(deliverA.txnId, 'txn-1');
});

test('responses without usable Proxy-State are unmatched and never delivered', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  proxy.handle(clientRequestEvent({ proxyState: 'PS' }));
  const leg = proxy.txns.get('txn-1').legs[0];

  const noState = proxy.handle({
    type: 'upstream-response',
    upstream: 'u-a',
    packet: makePacket({ code: 2, identifier: leg.upstreamIdentifier, attributes: {} }),
  });
  assert.equal(noState[0].kind, 'unmatched-response');
  assert.equal(noState[0].reason, 'missing-proxy-state');

  const badToken = proxy.handle({
    type: 'upstream-response',
    upstream: 'u-a',
    packet: makePacket({ code: 2, identifier: leg.upstreamIdentifier, attributes: { [ATTR.PROXY_STATE]: 'garbage' } }),
  });
  assert.equal(badToken[0].reason, 'invalid-proxy-state');

  const unknownToken = proxy.handle({
    type: 'upstream-response',
    upstream: 'u-a',
    packet: makePacket({
      code: 2,
      identifier: leg.upstreamIdentifier,
      attributes: { [ATTR.PROXY_STATE]: encodeProxyState({ txn: 'txn-999', leg: 'leg-999', u: 'u-a', e: 1 }) },
    }),
  });
  assert.equal(unknownToken[0].reason, 'unknown-proxy-state');
  assert.equal(proxy.actionsByKind('deliver-client').length, 0);
});

test('duplicate request after answer re-delivers the cached response without new forwarding', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  const event = clientRequestEvent({ proxyState: 'PS-CACHED' });
  proxy.handle(event);
  const leg = proxy.txns.get('txn-1').legs[0];
  proxy.handle(upstreamResponseEvent(leg, { seed: 'answer' }));
  assert.equal(proxy.actionsByKind('forward-request').length, 1);

  const redeliverActions = proxy.handle({ type: 'retransmit', clientId: 'nas-1', identifier: 7, packet: event.packet });
  const cached = redeliverActions.find((action) => action.kind === 'cache-redeliver');
  assert.ok(cached);
  assert.equal(getAttrString(cached.response, ATTR.PROXY_STATE), 'PS-CACHED');
  assert.equal(proxy.actionsByKind('forward-request').length, 1);
  assert.equal(proxy.actionsByKind('deliver-client').length, 1);
});

test('upstream failure with no healthy alternate produces a simulated Access-Reject', () => {
  const proxy = new RadiusProxyStateMachine({ routing: { 'corp.example': { primary: 'u-a', backups: [] } } });
  proxy.handle(clientRequestEvent({ identifier: 3, proxyState: 'PS-ONLY' }));
  const actions = proxy.handle({ type: 'upstream-failure', upstream: 'u-a', reason: 'total outage' });
  const deliver = actions.find((action) => action.kind === 'deliver-client');
  assert.ok(deliver);
  assert.equal(deliver.synthetic, true);
  assert.equal(deliver.response.code, CODE.ACCESS_REJECT);
  assert.equal(deliver.identifier, 3);
  assert.equal(getAttrString(deliver.response, ATTR.PROXY_STATE), 'PS-ONLY');
  assert.match(getAttrString(deliver.response, ATTR.REPLY_MESSAGE), /no healthy upstream/);
  assert.equal(proxy.txns.get('txn-1').status, 'failed');
});

test('flat event fields (identifier/proxyState/code) are accepted end to end', () => {
  const proxy = new RadiusProxyStateMachine({ routing: { 'corp.example': { primary: 'u-a' } } });
  const requestActions = proxy.handle({
    type: 'access-request',
    clientId: 'nas-flat',
    realm: 'corp.example',
    identifier: 4,
    proxyState: 'FLAT-PS',
    userName: 'flat@corp.example',
  });
  const forward = requestActions.find((action) => action.kind === 'forward-request');
  assert.equal(forward.upstreamIdentifier, 1);

  const responseActions = proxy.handle({
    type: 'upstream-response',
    upstream: 'u-a',
    identifier: forward.upstreamIdentifier,
    proxyState: forward.proxyState,
    code: CODE.ACCESS_ACCEPT,
    attributes: { [ATTR.REPLY_MESSAGE]: 'flat ok' },
  });
  const deliver = responseActions.find((action) => action.kind === 'deliver-client');
  assert.ok(deliver);
  assert.equal(deliver.clientId, 'nas-flat');
  assert.equal(deliver.identifier, 4);
  assert.equal(getAttrString(deliver.response, ATTR.PROXY_STATE), 'FLAT-PS');
  assert.equal(getAttrString(deliver.response, ATTR.REPLY_MESSAGE), 'flat ok');
});

test('upstream recovery restores health and a later switch can restore the route', () => {
  const proxy = new RadiusProxyStateMachine({ routing: ROUTING_CORP });
  proxy.handle(clientRequestEvent({ identifier: 11 }));
  proxy.handle({ type: 'upstream-failure', upstream: 'u-a', reason: 'down' });
  assert.equal(proxy.upstreams.get('u-a').healthy, false);
  const recoverActions = proxy.handle({ type: 'upstream-recover', upstream: 'u-a' });
  assert.ok(recoverActions.find((action) => action.kind === 'upstream-up'));
  assert.equal(proxy.upstreams.get('u-a').healthy, true);
  const switchActions = proxy.handle({ type: 'route-switch', realm: 'corp.example', to: 'u-a' });
  assert.equal(switchActions[0].epoch, 2);
  assert.equal(switchActions[0].to, 'u-a');
});
