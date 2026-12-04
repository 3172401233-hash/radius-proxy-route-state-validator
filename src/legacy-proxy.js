import {
  CODE,
  ATTR,
  makePacket,
  getAttrString,
  realmFromUserName,
  simAuthenticator,
} from './radius.js';

const LEGACY_PS_PREFIX = 'LEGACYPS';

/**
 * LegacyProxy — the intentionally vulnerable implementation described by the
 * problem statement. It is NOT the deliverable state machine; it exists so the
 * validator/report can compute concrete `wrongRouting` and
 * `mismatchedResponses` divergences against the safe machine on the same
 * scripted trace.
 *
 * Vulnerable behaviour modelled here:
 *   - routing is resolved from the *current* realm table on every send, so a
 *     retransmission after an upstream switch is re-routed to the new
 *     upstream instead of staying on the original binding;
 *   - the client Identifier is forwarded unchanged and responses are matched
 *     by Identifier alone in one global map (no clientId / upstream /
 *     Proxy-State dimension), so concurrent equal Identifiers cross-deliver;
 *   - the upstream Proxy-State is passed through verbatim to the client, so a
 *     late response carrying an old epoch stamp leaks expired state.
 */
export class LegacyProxy {
  constructor(options = {}) {
    this.name = options.name ?? 'legacy-identifier-only-proxy';
    this.kind = 'legacy';
    this.routingConfig = options.routing ?? {};
    this.log = [];
    this.deliveries = [];
    this._seq = 0;
    this.routes = new Map();
    this.upstreams = new Map();
    this.pendingByIdentifier = new Map();
    for (const [realm, config] of Object.entries(this.routingConfig)) {
      this._initRoute(realm, config);
    }
  }

  _initRoute(realm, config = {}) {
    const normalizedRealm = String(realm).trim().toLowerCase();
    const route = {
      realm: normalizedRealm,
      primary: config.primary ?? config.upstream,
      backups: [...(config.backups ?? [])],
      epoch: 1,
    };
    this.routes.set(normalizedRealm, route);
    this._ensureUpstream(route.primary);
    for (const backup of route.backups) this._ensureUpstream(backup);
    return route;
  }

  _ensureUpstream(upstreamId) {
    if (!this.upstreams.has(upstreamId)) {
      this.upstreams.set(upstreamId, { id: upstreamId, healthy: true });
    }
    return this.upstreams.get(upstreamId);
  }

  _emit(action) {
    action.seq = ++this._seq;
    this.log.push(action);
    return action;
  }

  handle(event) {
    switch (event.type) {
      case 'access-request':
      case 'request':
      case 'retransmit':
      case 'retransmission':
        return this._onSend(event);
      case 'route-switch':
      case 'realm-switch':
      case 'switch':
        return this._onSwitch(event);
      case 'upstream-failure':
      case 'failure':
        return this._onFailure(event);
      case 'upstream-timeout':
      case 'timeout':
        return [this._emit({
          kind: 'legacy-timeout',
          upstream: event.upstream ?? null,
          detail: 'legacy proxy has no per-leg timer/failover state',
        })];
      case 'upstream-recover':
      case 'recover':
        return this._onRecover(event);
      case 'upstream-response':
      case 'response':
        return this._onResponse(event);
      default:
        throw new Error(`LegacyProxy: unknown event type ${event.type}`);
    }
  }

  handleEvents(events) {
    return events.flatMap((event) => this.handle(event));
  }

  _normalizeRequest(event) {
    let packet = event.packet;
    if (!packet) {
      const realm = event.realm ?? 'default-realm';
      const attributes = { [ATTR.USER_NAME]: event.userName ?? `user@${realm}` };
      if (event.proxyState != null) attributes[ATTR.PROXY_STATE] = event.proxyState;
      packet = makePacket({
        code: CODE.ACCESS_REQUEST,
        identifier: event.identifier ?? event.id ?? 1,
        attributes,
        authSeed: `legacy-request:${event.seq ?? JSON.stringify(attributes)}`,
      });
    }
    const identifier = Number(event.identifier ?? event.id ?? packet.identifier);
    const realm = String(
      event.realm ?? realmFromUserName(getAttrString(packet, ATTR.USER_NAME)) ?? 'default-realm',
    ).trim().toLowerCase();
    return { packet, identifier, realm };
  }

  _legacyProxyState(realm, upstreamId, epoch, identifier) {
    // No transaction id / leg id / client dimension: two concurrent requests
    // with the same Identifier produce the same stamp shape and collide.
    return `${LEGACY_PS_PREFIX}|${realm}|${upstreamId}|e${epoch}|id${identifier}`;
  }

  _onSend(event) {
    const isRetransmit = event.type === 'retransmit' || event.type === 'retransmission';
    const clientId = event.clientId ?? 'default-nas';
    const { packet, identifier, realm } = this._normalizeRequest(event);

    // Bug 1: always route through the CURRENT table entry. No sticky binding.
    const route = this.routes.get(realm) ?? this._initRoute(realm, { primary: event.upstream });
    const upstreamId = route.primary;
    this._ensureUpstream(upstreamId);

    // Bug 2: forward the client Identifier unchanged.
    const proxyState = this._legacyProxyState(realm, upstreamId, route.epoch, identifier);
    const attributes = { ...packet.attributes };
    attributes[ATTR.PROXY_STATE] = proxyState;
    const outgoing = makePacket({
      code: CODE.ACCESS_REQUEST,
      identifier,
      authenticator: simAuthenticator(`legacy-up-auth:${realm}:${upstreamId}:${identifier}:${route.epoch}`),
      attributes,
    });

    // Bug 3: one global Identifier slot, last writer wins across clients.
    const record = {
      clientId,
      identifier,
      realm,
      upstream: upstreamId,
      epoch: route.epoch,
      proxyState,
      retransmit: isRetransmit,
    };
    this.pendingByIdentifier.set(identifier, record);

    return [this._emit({
      kind: 'forward-request',
      legacy: true,
      txnId: null,
      clientId,
      identifier,
      realm,
      upstream: upstreamId,
      upstreamIdentifier: identifier,
      proxyState,
      packet: outgoing,
      retransmit: isRetransmit,
      routedByCurrentTable: true,
      epoch: route.epoch,
    })];
  }

  _onSwitch(event) {
    const realm = String(event.realm ?? '').trim().toLowerCase();
    const nextPrimary = event.to ?? event.upstream;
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
    return [this._emit({
      kind: 'route-changed',
      legacy: true,
      realm,
      from,
      to: route.primary,
      epoch: route.epoch,
    })];
  }

  _onFailure(event) {
    const upstreamId = event.upstream;
    const upstream = this._ensureUpstream(upstreamId);
    upstream.healthy = false;
    return [this._emit({
      kind: 'upstream-down',
      legacy: true,
      upstream: upstreamId,
      reason: event.reason ?? 'simulated-upstream-failure',
    })];
  }

  _onRecover(event) {
    const upstreamId = event.upstream;
    const upstream = this._ensureUpstream(upstreamId);
    upstream.healthy = true;
    return [this._emit({ kind: 'upstream-up', legacy: true, upstream: upstreamId })];
  }

  _onResponse(event) {
    const packet = event.packet ?? makePacket({
      code: event.code ?? CODE.ACCESS_ACCEPT,
      identifier: event.identifier ?? 0,
      attributes: { ...(event.attributes ?? {}), ...(event.proxyState != null ? { [ATTR.PROXY_STATE]: event.proxyState } : {}) },
      authSeed: `legacy-response:${event.seq ?? 0}`,
    });
    const identifier = packet.identifier;
    const record = this.pendingByIdentifier.get(identifier);

    if (!record) {
      return [this._emit({
        kind: 'unmatched-response',
        legacy: true,
        upstream: event.upstream ?? null,
        identifier,
        reason: 'identifier-not-pending',
      })];
    }

    // Bug 4: the upstream Proxy-State is passed through untouched; the
    // original client-supplied Proxy-State is never restored.
    const clientResponse = makePacket({
      code: packet.code,
      identifier: record.identifier,
      authenticator: simAuthenticator(`legacy-client-resp:${identifier}:${record.clientId}`),
      attributes: { ...packet.attributes },
    });
    const action = this._emit({
      kind: 'deliver-client',
      legacy: true,
      txnId: null,
      clientId: record.clientId,
      identifier: record.identifier,
      response: clientResponse,
      matchedBy: 'identifier-only-global',
      respondingUpstream: event.upstream ?? null,
      recordUpstream: record.upstream,
    });
    this.deliveries.push(action);
    return [action];
  }
}

export default LegacyProxy;
