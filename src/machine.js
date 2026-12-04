import {
  CODE,
  ATTR,
  makePacket,
  getAttrString,
  getUserName,
  realmFromUserName,
  packetFingerprint,
  encodeProxyState,
  decodeProxyState,
  simAuthenticator,
} from './radius.js';

/**
 * RadiusProxyStateMachine
 *
 * The reference (correct) RADIUS proxy state machine for the simulated world.
 *
 * Correlation keys (all composite, never Identifier alone):
 *   - client leg:  `${clientId}|${clientIdentifier}` -> client transaction
 *   - upstream leg: `${upstreamId}|${upstreamIdentifier}` -> upstream leg
 *   - Proxy-State token: signed payload naming txn + leg + routing epoch
 *
 * Invariants enforced:
 *   1. A client request is routed exactly once, using the realm table at the
 *      moment of the first transmission. The resulting upstream leg is the
 *      *sticky binding* for every retransmission of that transaction; a later
 *      realm switch never moves an in-flight transaction.
 *   2. Upstream responses are correlated through the echoed Proxy-State token
 *      to a specific leg. An answer for a superseded/failed leg (the "old
 *      response carrying an expired Proxy-State") is quarantined, never
 *      delivered over a newer leg's result.
 *   3. The client response restores the Proxy-State the client supplied
 *      (previous hop state) and uses the client-facing Identifier; the
 *      proxy's own token is stripped.
 *   4. Concurrent equal Identifiers are isolated by clientId on the client
 *      side and by (upstreamId, upstreamIdentifier, token) on the upstream
 *      side.
 */
export class RadiusProxyStateMachine {
  constructor(options = {}) {
    this.name = options.name ?? 'safe-radius-proxy';
    this.kind = 'safe';
    this.routingConfig = options.routing ?? {};

    this.log = [];
    this.txns = new Map();
    this.txnOrder = [];

    this.clientIndex = new Map();
    this.legIndex = new Map();
    this.tokenIndex = new Map();
    this.upstreams = new Map();
    this.routes = new Map();

    this._actionSeq = 0;
    this._txnSeq = 0;
    this._legSeq = 0;
    this._upIdCounters = new Map();

    for (const [realm, config] of Object.entries(this.routingConfig)) {
      this._initRoute(realm, config);
    }
    for (const [upstreamId, health] of Object.entries(options.upstreamHealth ?? {})) {
      this._ensureUpstream(upstreamId);
      this.upstreams.get(upstreamId).healthy = health !== false;
    }
  }

  // ------------------------------------------------------------------ setup

  _initRoute(realm, config = {}) {
    const normalizedRealm = String(realm).trim().toLowerCase();
    const route = {
      realm: normalizedRealm,
      primary: config.primary ?? config.upstream,
      backups: [...(config.backups ?? [])],
      epoch: Number.isInteger(config.epoch) ? config.epoch : 1,
    };
    if (!route.primary) {
      throw new Error(`routing config for realm ${normalizedRealm} requires primary`);
    }
    this.routes.set(normalizedRealm, route);
    this._ensureUpstream(route.primary);
    for (const backup of route.backups) this._ensureUpstream(backup);
    return route;
  }

  _ensureUpstream(upstreamId) {
    if (!this.upstreams.has(upstreamId)) {
      this.upstreams.set(upstreamId, { id: upstreamId, healthy: true, failCount: 0 });
    }
    return this.upstreams.get(upstreamId);
  }

  _emit(action, out) {
    action.seq = ++this._actionSeq;
    this.log.push(action);
    if (Array.isArray(out)) out.push(action);
    return action;
  }

  _clientKey(clientId, identifier) {
    return `${clientId ?? 'default-nas'}:${identifier}`;
  }

  _allocUpstreamIdentifier(upstreamId) {
    const next = (this._upIdCounters.get(upstreamId) ?? 0) + 1;
    this._upIdCounters.set(upstreamId, next);
    return ((next - 1) % 255) + 1; // RADIUS Identifier is one byte (1..255)
  }

  // ----------------------------------------------------------------- handle

  handle(event) {
    if (!event || typeof event.type !== 'string') {
      throw new Error('RadiusProxyStateMachine.handle: event.type is required');
    }
    switch (event.type) {
      case 'access-request':
      case 'request':
        return this._onRequest(event);
      case 'retransmit':
      case 'retransmission':
        return this._onRetransmit(event);
      case 'route-switch':
      case 'realm-switch':
      case 'switch':
        return this._onRouteSwitch(event);
      case 'upstream-failure':
      case 'failure':
        return this._onUpstreamFailure(event);
      case 'upstream-timeout':
      case 'timeout':
        return this._onUpstreamTimeout(event);
      case 'upstream-recover':
      case 'recover':
        return this._onUpstreamRecover(event);
      case 'upstream-response':
      case 'response':
        return this._onUpstreamResponse(event);
      default:
        throw new Error(`RadiusProxyStateMachine: unknown event type ${event.type}`);
    }
  }

  handleEvents(events) {
    return events.flatMap((event) => this.handle(event));
  }

  actionsByKind(kind) {
    return this.log.filter((action) => action.kind === kind);
  }

  // ------------------------------------------------------------- client leg

  _normalizeClientRequest(event) {
    let packet = event.packet;
    if (!packet) {
      const realm = event.realm ?? 'default-realm';
      const attributes = { [ATTR.USER_NAME]: event.userName ?? `user@${realm}` };
      if (event.proxyState != null) attributes[ATTR.PROXY_STATE] = event.proxyState;
      packet = makePacket({
        code: CODE.ACCESS_REQUEST,
        identifier: event.identifier ?? event.id ?? 1,
        attributes,
        authSeed: `client-request:${event.seq ?? JSON.stringify(attributes)}`,
      });
    }
    const identifier = Number(event.identifier ?? event.id ?? packet.identifier);
    if (packet.code !== CODE.ACCESS_REQUEST) {
      throw new Error('client-facing event must carry an Access-Request');
    }
    return { packet, identifier };
  }

  _onRequest(event) {
    const out = [];
    const clientId = event.clientId ?? 'default-nas';
    const { packet, identifier } = this._normalizeClientRequest(event);
    const key = this._clientKey(clientId, identifier);
    const fingerprint = packetFingerprint(packet);
    const existing = this.clientIndex.get(key) ? this.txns.get(this.clientIndex.get(key)) : null;

    if (existing) {
      if (existing.fingerprint === fingerprint) {
        return this._retransmit(existing, event, out, { duplicateRequest: true });
      }
      this._emit({
        kind: 'identifier-reuse',
        clientId,
        identifier,
        txnId: existing.txnId,
        detail: 'same client+Identifier reused with different request content; a new transaction is created',
      }, out);
    }

    const realm = String(
      event.realm ?? realmFromUserName(getUserName(packet)) ?? 'default-realm',
    ).trim().toLowerCase();
    const clientProxyState = getAttrString(packet, ATTR.PROXY_STATE) ?? event.proxyState ?? null;

    this._txnSeq += 1;
    const txnId = `txn-${this._txnSeq}`;
    const txn = {
      txnId,
      clientId,
      clientIdentifier: identifier,
      realm,
      fingerprint,
      clientProxyState,
      requestPacket: packet,
      status: 'pending', // pending | answered | failed
      retransmissions: 0,
      legs: [],
      activeLegId: null,
      finalResponse: null,
      hadFailover: false,
      createdEventSeq: event.seq ?? null,
    };
    this.txns.set(txnId, txn);
    this.txnOrder.push(txnId);
    this.clientIndex.set(key, txnId);

    const route = this.routes.get(realm) ?? this._initRoute(realm, { primary: event.upstream });
    const upstreamId = this._chooseInitialUpstream(route, event.upstream);
    this._createLeg(txn, route, upstreamId, { reason: 'initial', out });
    return out;
  }

  _onRetransmit(event) {
    const out = [];
    const clientId = event.clientId ?? 'default-nas';
    const { packet, identifier } = this._normalizeClientRequest(event);
    const key = this._clientKey(clientId, identifier);
    const txn = this.clientIndex.get(key) ? this.txns.get(this.clientIndex.get(key)) : null;
    if (!txn) {
      this._emit({
        kind: 'orphan-retransmit',
        clientId,
        identifier,
        detail: 'retransmission without local transaction state; treated as a new Access-Request',
      }, out);
      return this._onRequest({ ...event, type: 'access-request' });
    }
    if (packetFingerprint(packet) !== txn.fingerprint) {
      this._emit({
        kind: 'retransmit-content-mismatch',
        txnId: txn.txnId,
        clientId,
        identifier,
        detail: 'retransmitted packet differs from original; the original bound packet is re-sent',
      }, out);
    }
    return this._retransmit(txn, event, out, { duplicateRequest: false });
  }

  _retransmit(txn, event, out, { duplicateRequest }) {
    if (txn.status === 'answered' && txn.finalResponse) {
      this._emit({
        kind: 'cache-redeliver',
        txnId: txn.txnId,
        clientId: txn.clientId,
        identifier: txn.clientIdentifier,
        response: txn.finalResponse,
        detail: 'duplicate request after answer; cached client response is re-delivered',
      }, out);
      return out;
    }
    if (txn.status === 'failed') {
      this._emit({
        kind: 'retransmit-after-failure',
        txnId: txn.txnId,
        clientId: txn.clientId,
        identifier: txn.clientIdentifier,
        detail: 'transaction already terminated with a simulated Access-Reject; nothing is forwarded',
      }, out);
      return out;
    }

    txn.retransmissions += 1;
    const leg = txn.legs.find((candidate) => candidate.legId === txn.activeLegId) ?? txn.legs[txn.legs.length - 1];
    leg.retransmits += 1;

    if (duplicateRequest) {
      this._emit({
        kind: 'duplicate-request',
        txnId: txn.txnId,
        clientId: txn.clientId,
        identifier: txn.clientIdentifier,
        retransmissions: txn.retransmissions,
      }, out);
    }

    const currentRoute = this.routes.get(txn.realm);
    this._emit({
      kind: 'retransmit-upstream',
      txnId: txn.txnId,
      legId: leg.legId,
      clientId: txn.clientId,
      identifier: txn.clientIdentifier,
      realm: txn.realm,
      upstream: leg.upstreamId,
      upstreamIdentifier: leg.upstreamIdentifier,
      proxyState: leg.proxyState,
      retransmit: leg.retransmits,
      packet: leg.packet,
      boundRouteEpoch: leg.routeEpoch,
      currentRouteEpoch: currentRoute?.epoch ?? null,
      stickyBinding: true,
    }, out);
    return out;
  }

  // --------------------------------------------------------------- routing

  _chooseInitialUpstream(route, explicitUpstream) {
    if (explicitUpstream && this.upstreams.has(explicitUpstream)) return explicitUpstream;
    const candidates = [route.primary, ...route.backups];
    const healthy = candidates.find((id) => this.upstreams.get(id)?.healthy !== false);
    return healthy ?? route.primary;
  }

  _chooseFailoverTarget(route, excludedUpstreamId) {
    if (!route) return null;
    const candidates = [route.primary, ...route.backups];
    for (const upstreamId of candidates) {
      if (upstreamId === excludedUpstreamId) continue;
      const upstream = this._ensureUpstream(upstreamId);
      if (upstream.healthy === false) continue;
      return upstreamId;
    }
    return null;
  }

  _createLeg(txn, route, upstreamId, { reason, out }) {
    this._legSeq += 1;
    const legId = `leg-${this._legSeq}`;
    const upstreamIdentifier = this._allocUpstreamIdentifier(upstreamId);
    const routeEpoch = route.epoch;
    const proxyState = encodeProxyState({
      txnId: txn.txnId,
      legId,
      realm: txn.realm,
      upstream: upstreamId,
      epoch: routeEpoch,
      clientId: txn.clientId,
      clientIdentifier: txn.clientIdentifier,
      upstreamIdentifier,
    });

    const attributes = { ...txn.requestPacket.attributes };
    attributes[ATTR.PROXY_STATE] = proxyState;
    const packet = makePacket({
      code: CODE.ACCESS_REQUEST,
      identifier: upstreamIdentifier,
      authenticator: simAuthenticator(`upstream-auth:${legId}`),
      attributes,
    });

    const leg = {
      legId,
      txnId: txn.txnId,
      upstreamId,
      upstreamIdentifier,
      proxyState,
      routeEpoch,
      status: 'in-flight',
      retransmits: 0,
      reason,
      packet,
    };
    txn.legs.push(leg);
    txn.activeLegId = legId;
    this.legIndex.set(`${upstreamId}|${upstreamIdentifier}`, legId);
    this.tokenIndex.set(proxyState, { txnId: txn.txnId, legId });

    this._emit({
      kind: 'route-decided',
      txnId: txn.txnId,
      legId,
      clientId: txn.clientId,
      identifier: txn.clientIdentifier,
      realm: txn.realm,
      upstream: upstreamId,
      epoch: routeEpoch,
      via: reason === 'failover' ? 'failover' : 'realm-table',
      upstreamIdentifier,
      proxyState,
      upstreamHealthy: this.upstreams.get(upstreamId)?.healthy !== false,
    }, out);
    this._emit({
      kind: 'forward-request',
      txnId: txn.txnId,
      legId,
      realm: txn.realm,
      upstream: upstreamId,
      upstreamIdentifier,
      proxyState,
      packet,
      reason,
      retransmit: false,
      epoch: routeEpoch,
    }, out);
    return leg;
  }

  _onRouteSwitch(event) {
    const out = [];
    const realm = String(event.realm ?? '').trim().toLowerCase();
    if (!realm) throw new Error('route-switch event requires realm');
    const nextPrimary = event.to ?? event.upstream;
    if (!nextPrimary) throw new Error('route-switch event requires `to` upstream');

    let route = this.routes.get(realm);
    const from = route?.primary ?? null;
    if (!route) {
      route = this._initRoute(realm, { primary: nextPrimary, backups: event.backups ?? [] });
    } else {
      route.primary = nextPrimary;
      if (Array.isArray(event.backups)) route.backups = [...event.backups];
      route.epoch += 1;
    }
    this._ensureUpstream(route.primary);
    for (const backup of route.backups) this._ensureUpstream(backup);

    const pendingBindings = this.txnOrder
      .map((txnId) => this.txns.get(txnId))
      .filter((txn) => txn.status === 'pending')
      .map((txn) => {
        const activeLeg = txn.legs.find((leg) => leg.legId === txn.activeLegId);
        return {
          txnId: txn.txnId,
          clientId: txn.clientId,
          identifier: txn.clientIdentifier,
          boundUpstream: activeLeg?.upstreamId ?? null,
          boundEpoch: activeLeg?.routeEpoch ?? null,
          legId: txn.activeLegId,
        };
      });

    this._emit({
      kind: 'route-changed',
      realm,
      from,
      to: route.primary,
      epoch: route.epoch,
      backups: [...route.backups],
      pendingBindings,
    }, out);
    return out;
  }

  // -------------------------------------------------------------- failures

  _activeLegsForUpstream(upstreamId) {
    const legs = [];
    for (const txnId of this.txnOrder) {
      const txn = this.txns.get(txnId);
      for (const leg of txn.legs) {
        if (leg.upstreamId === upstreamId && leg.status === 'in-flight') legs.push(leg);
      }
    }
    return legs;
  }

  _onUpstreamFailure(event) {
    const out = [];
    const upstreamId = event.upstream;
    if (!upstreamId) throw new Error('upstream-failure event requires upstream');
    const upstream = this._ensureUpstream(upstreamId);
    upstream.healthy = false;
    upstream.failCount += 1;
    const reason = event.reason ?? 'simulated-upstream-failure';
    this._emit({ kind: 'upstream-down', upstream: upstreamId, reason }, out);
    for (const leg of this._activeLegsForUpstream(upstreamId)) {
      this._failLeg(leg, reason, out);
    }
    return out;
  }

  _onUpstreamTimeout(event) {
    const out = [];
    let legs;
    if (event.legId) {
      legs = [];
      for (const txnId of this.txnOrder) {
        const txn = this.txns.get(txnId);
        const leg = txn.legs.find((candidate) => candidate.legId === event.legId);
        if (leg) legs.push(leg);
      }
    } else if (event.upstream) {
      legs = this._activeLegsForUpstream(event.upstream);
    } else {
      throw new Error('upstream-timeout event requires upstream or legId');
    }
    const reason = event.reason ?? 'retransmit-exhausted';
    for (const leg of legs) this._failLeg(leg, reason, out);
    return out;
  }

  _onUpstreamRecover(event) {
    const out = [];
    const upstreamId = event.upstream;
    if (!upstreamId) throw new Error('upstream-recover event requires upstream');
    const upstream = this._ensureUpstream(upstreamId);
    upstream.healthy = true;
    this._emit({ kind: 'upstream-up', upstream: upstreamId, reason: event.reason ?? 'simulated-recovery' }, out);
    return out;
  }

  _failLeg(leg, reason, out) {
    if (leg.status !== 'in-flight') return;
    leg.status = 'failed';
    leg.failedReason = reason;
    const txn = this.txns.get(leg.txnId);
    this._emit({
      kind: 'leg-failed',
      txnId: leg.txnId,
      legId: leg.legId,
      upstream: leg.upstreamId,
      reason,
    }, out);
    if (!txn || txn.status !== 'pending') return;

    const route = this.routes.get(txn.realm);
    const targetUpstream = this._chooseFailoverTarget(route, leg.upstreamId);
    if (targetUpstream) {
      const newLeg = this._createLeg(txn, route, targetUpstream, { reason: 'failover', out });
      leg.status = 'superseded';
      txn.hadFailover = true;
      this._emit({
        kind: 'failover',
        txnId: txn.txnId,
        fromLegId: leg.legId,
        fromUpstream: leg.upstreamId,
        toLegId: newLeg.legId,
        toUpstream: newLeg.upstreamId,
        reason,
      }, out);
      return;
    }

    txn.status = 'failed';
    const response = makePacket({
      code: CODE.ACCESS_REJECT,
      identifier: txn.clientIdentifier,
      authenticator: simAuthenticator(`client-reject:${txn.txnId}`),
      attributes: {
        [ATTR.USER_NAME]: getUserName(txn.requestPacket) ?? txn.realm,
        [ATTR.REPLY_MESSAGE]: `simulated: no healthy upstream for realm ${txn.realm} (${reason})`,
        ...(txn.clientProxyState != null ? { [ATTR.PROXY_STATE]: txn.clientProxyState } : {}),
      },
    });
    txn.finalResponse = response;
    this._emit({
      kind: 'deliver-client',
      txnId: txn.txnId,
      clientId: txn.clientId,
      identifier: txn.clientIdentifier,
      response,
      synthetic: true,
      reason: 'upstream-unavailable',
    }, out);
  }

  // ---------------------------------------------------------- upstream leg

  _buildResponsePacket(event) {
    const attributes = { ...(event.attributes ?? {}) };
    if (event.proxyState != null) attributes[ATTR.PROXY_STATE] = event.proxyState;
    return makePacket({
      code: event.code ?? CODE.ACCESS_ACCEPT,
      identifier: event.identifier ?? event.upstreamIdentifier ?? 0,
      attributes,
      authSeed: `upstream-response:${event.seq ?? JSON.stringify(attributes)}`,
    });
  }

  _onUpstreamResponse(event) {
    const out = [];
    const packet = event.packet ?? this._buildResponsePacket(event);
    const declaredUpstream = event.upstream ?? null;
    const token = getAttrString(packet, ATTR.PROXY_STATE);

    if (!token) {
      this._emit({
        kind: 'unmatched-response',
        upstream: declaredUpstream,
        identifier: packet.identifier,
        reason: 'missing-proxy-state',
      }, out);
      return out;
    }

    let payload;
    try {
      payload = decodeProxyState(token);
    } catch (error) {
      this._emit({
        kind: 'unmatched-response',
        upstream: declaredUpstream,
        identifier: packet.identifier,
        reason: 'invalid-proxy-state',
        detail: error.message,
      }, out);
      return out;
    }

    const indexed = this.tokenIndex.get(token);
    const txn = indexed ? this.txns.get(indexed.txnId) : null;
    const leg = txn?.legs.find((candidate) => candidate.legId === indexed?.legId) ?? null;

    if (!indexed || !txn || !leg) {
      this._emit({
        kind: 'unmatched-response',
        upstream: declaredUpstream ?? payload.upstream ?? null,
        identifier: packet.identifier,
        reason: 'unknown-proxy-state',
        tokenTxn: payload.txnId ?? null,
      }, out);
      return out;
    }

    const checks = {
      tokenTransaction: payload.txnId === txn.txnId,
      tokenLeg: payload.legId === leg.legId,
      upstreamMatches: payload.upstream === leg.upstreamId && (declaredUpstream === null || declaredUpstream === leg.upstreamId),
      identifierMatches: packet.identifier === leg.upstreamIdentifier,
    };

    const isActiveLeg = txn.status === 'pending'
      && txn.activeLegId === leg.legId
      && leg.status === 'in-flight';

    if (!isActiveLeg) {
      leg.status = leg.status === 'superseded' ? 'stale-answered' : 'stale';
      const reason = txn.activeLegId !== leg.legId
        ? 'leg-superseded-by-failover'
        : txn.status === 'answered'
          ? 'transaction-already-answered'
          : `leg-status-${leg.status}`;
      this._emit({
        kind: 'stale-response-quarantined',
        txnId: txn.txnId,
        legId: leg.legId,
        clientId: txn.clientId,
        upstream: leg.upstreamId,
        responseIdentifier: packet.identifier,
        code: packet.code,
        reason,
        checks,
        proxyState: token,
      }, out);
      return out;
    }

    leg.status = 'answered';
    txn.status = 'answered';
    this._emit({
      kind: 'response-matched',
      txnId: txn.txnId,
      legId: leg.legId,
      clientId: txn.clientId,
      upstream: leg.upstreamId,
      identifier: packet.identifier,
      code: packet.code,
      correlation: 'proxy-state-token',
      checks,
    }, out);

    const clientResponse = this._buildClientResponse(txn, packet);
    txn.finalResponse = clientResponse;
    this._emit({
      kind: 'deliver-client',
      txnId: txn.txnId,
      clientId: txn.clientId,
      identifier: txn.clientIdentifier,
      response: clientResponse,
      recovery: txn.hadFailover,
      fromUpstream: leg.upstreamId,
    }, out);
    return out;
  }

  _buildClientResponse(txn, upstreamPacket) {
    const attributes = {};
    for (const [typeKey, value] of Object.entries(upstreamPacket.attributes)) {
      if (Number(typeKey) === ATTR.PROXY_STATE) continue; // drop the proxy token
      attributes[typeKey] = value;
    }
    if (txn.clientProxyState != null) {
      attributes[ATTR.PROXY_STATE] = txn.clientProxyState; // restore previous-hop state
    }
    const response = makePacket({
      code: upstreamPacket.code,
      identifier: txn.clientIdentifier,
      authenticator: simAuthenticator(`client-response:${txn.txnId}`),
      attributes,
    });
    response.simulated = true;
    response.txnId = txn.txnId;
    return response;
  }
}

export default RadiusProxyStateMachine;
