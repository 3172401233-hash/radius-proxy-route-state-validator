import { CODE, ATTR, makePacket, getAttrString, simAuthenticator } from './radius.js';

/**
 * executeScript runs a declarative scenario script against a proxy class.
 *
 * The world is a tiny simulated network:
 *   - `client-request` builds a simulated client Access-Request;
 *   - `client-retransmit` replays the exact stored client packet;
 *   - `switch` / `fail-upstream` / `timeout-upstream` / `recover-upstream`
 *     inject control-plane / fault events;
 *   - `upstream-reply` picks one previously sent upstream packet from the
 *     per-upstream mailbox and synthesises an upstream response that echoes
 *     its Identifier and Proxy-State (as a real upstream would).
 *
 * Every `forward-request` action is delivered to the corresponding upstream
 * mailbox; every `deliver-client` action lands in the client outbox. The same
 * script can be run against the safe machine and the legacy baseline for a
 * differential report.
 */
export function executeScript(script, { Proxy, routing = {}, name } = {}) {
  if (typeof Proxy !== 'function') throw new Error('executeScript: Proxy class is required');
  const proxy = new Proxy({ routing, name });
  const mailbox = new Map(); // upstreamId -> [{ packet, meta, answered }]
  const clientBox = new Map(); // clientId -> [{ response, cmdIndex }]
  const lastClientPacket = new Map(); // `${clientId}|${identifier}` -> packet
  const replySkips = [];
  const producedByCmd = [];

  const mailboxFor = (upstreamId) => {
    if (!mailbox.has(upstreamId)) mailbox.set(upstreamId, []);
    return mailbox.get(upstreamId);
  };

  const pushClientDelivery = (clientId, response, cmdIndex) => {
    if (!clientBox.has(clientId)) clientBox.set(clientId, []);
    clientBox.get(clientId).push({ response, cmdIndex });
  };

  script.forEach((cmd, cmdIndex) => {
    let event = null;

    switch (cmd.cmd) {
      case 'client-request': {
        const clientId = cmd.clientId ?? 'default-nas';
        const identifier = Number(cmd.identifier ?? 1);
        const realm = cmd.realm ?? 'example.com';
        const userName = cmd.userName ?? cmd.user ?? `user@${realm}`;
        const attributes = { [ATTR.USER_NAME]: userName };
        if (cmd.proxyState != null) attributes[ATTR.PROXY_STATE] = cmd.proxyState;
        Object.assign(attributes, cmd.attributes ?? {});
        const packet = makePacket({
          code: CODE.ACCESS_REQUEST,
          identifier,
          attributes,
          authenticator: cmd.authenticator ?? simAuthenticator(`client-request:${cmdIndex}`),
        });
        lastClientPacket.set(`${clientId}:${identifier}`, packet);
        event = {
          type: 'access-request',
          seq: cmdIndex,
          clientId,
          identifier,
          realm,
          proxyState: cmd.proxyState ?? null,
          packet,
          upstream: cmd.upstream ?? null,
        };
        break;
      }

      case 'client-retransmit': {
        const clientId = cmd.clientId ?? 'default-nas';
        const identifier = Number(cmd.identifier);
        const key = `${clientId}:${identifier}`;
        const packet = cmd.packet ?? lastClientPacket.get(key);
        if (!packet) {
          throw new Error(`client-retransmit at script index ${cmdIndex}: no stored packet for ${key}`);
        }
        event = { type: 'retransmit', seq: cmdIndex, clientId, identifier, packet };
        break;
      }

      case 'switch':
      case 'realm-switch':
        event = {
          type: 'route-switch',
          seq: cmdIndex,
          realm: cmd.realm,
          to: cmd.to ?? cmd.upstream,
          backups: cmd.backups,
        };
        break;

      case 'fail-upstream':
      case 'upstream-failure':
        event = {
          type: 'upstream-failure',
          seq: cmdIndex,
          upstream: cmd.upstream,
          reason: cmd.reason ?? 'simulated-upstream-failure',
        };
        break;

      case 'timeout-upstream':
      case 'upstream-timeout':
        event = {
          type: 'upstream-timeout',
          seq: cmdIndex,
          upstream: cmd.upstream,
          legId: cmd.legId,
          reason: cmd.reason,
        };
        break;

      case 'recover-upstream':
      case 'upstream-recover':
        event = {
          type: 'upstream-recover',
          seq: cmdIndex,
          upstream: cmd.upstream,
          reason: cmd.reason,
        };
        break;

      case 'upstream-reply': {
        const box = mailbox.get(cmd.upstream) ?? [];
        const entry = pickMailEntry(box, cmd.pick ?? 'first');
        if (!entry) {
          replySkips.push({ cmdIndex, upstream: cmd.upstream, reason: 'no-sent-request-in-mailbox' });
          producedByCmd[cmdIndex] = [];
          return;
        }
        entry.answered = true;
        const requestPacket = entry.packet;
        const responseAttributes = {
          [ATTR.USER_NAME]: getAttrString(requestPacket, ATTR.USER_NAME) ?? `user@${cmd.upstream}`,
        };
        const echoedProxyState = getAttrString(requestPacket, ATTR.PROXY_STATE);
        if (echoedProxyState != null) {
          responseAttributes[ATTR.PROXY_STATE] = echoedProxyState;
        }
        if (cmd.replyMessage) responseAttributes[ATTR.REPLY_MESSAGE] = cmd.replyMessage;
        Object.assign(responseAttributes, cmd.attributes ?? {});
        const responsePacket = makePacket({
          code: cmd.code ?? CODE.ACCESS_ACCEPT,
          identifier: requestPacket.identifier,
          attributes: responseAttributes,
          authenticator: simAuthenticator(`upstream-response:${cmdIndex}`),
        });
        event = {
          type: 'upstream-response',
          seq: cmdIndex,
          upstream: cmd.upstream,
          packet: responsePacket,
        };
        break;
      }

      default:
        throw new Error(`executeScript: unknown command at index ${cmdIndex}: ${cmd.cmd}`);
    }

    const actions = proxy.handle(event);
    for (const action of actions) {
      action.cmdIndex = cmdIndex;
      if (action.kind === 'forward-request') {
        mailboxFor(action.upstream).push({
          packet: action.packet,
          meta: {
            cmdIndex,
            legId: action.legId ?? null,
            proxyState: action.proxyState ?? null,
            retransmit: Boolean(action.retransmit),
          },
          answered: false,
        });
      }
      if (action.kind === 'deliver-client') {
        pushClientDelivery(action.clientId, action.response, cmdIndex);
      }
    }
    producedByCmd[cmdIndex] = actions;
  });

  return { proxy, mailbox, clientBox, replySkips, producedByCmd, script };
}

function pickMailEntry(box, pick) {
  if (pick === 'first') return box.find((entry) => !entry.answered) ?? null;
  if (pick === 'last') {
    for (let index = box.length - 1; index >= 0; index -= 1) {
      if (!box[index].answered) return box[index];
    }
    return null;
  }
  if (typeof pick === 'number') return box[pick] ?? null;
  if (pick && typeof pick === 'object') {
    return box.find((entry) => {
      if (entry.answered) return false;
      if (pick.proxyState && entry.meta.proxyState !== pick.proxyState) return false;
      if (pick.legId && entry.meta.legId !== pick.legId) return false;
      return true;
    }) ?? null;
  }
  return box.find((entry) => !entry.answered) ?? null;
}
