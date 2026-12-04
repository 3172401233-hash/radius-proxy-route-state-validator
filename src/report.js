import { RadiusProxyStateMachine } from './machine.js';
import { LegacyProxy } from './legacy-proxy.js';
import { executeScript } from './world.js';
import { SCENARIOS, SCENARIO_ORDER } from './scenarios.js';
import { CODE, codeName, getAttrString, ATTR, truncateToken, decodeProxyState } from './radius.js';

export function runSafeScenario(scenario) {
  return executeScript(scenario.script, {
    Proxy: RadiusProxyStateMachine,
    routing: scenario.routing,
    name: 'safe-radius-proxy',
  });
}

export function runLegacyScenario(scenario) {
  return executeScript(scenario.script, {
    Proxy: LegacyProxy,
    routing: scenario.routing,
    name: 'legacy-identifier-only-proxy',
  });
}

function responseSummary(packet) {
  if (!packet) return null;
  return {
    code: packet.code,
    codeName: codeName(packet.code),
    identifier: packet.identifier,
    userName: getAttrString(packet, ATTR.USER_NAME),
    proxyState: getAttrString(packet, ATTR.PROXY_STATE),
    replyMessage: getAttrString(packet, ATTR.REPLY_MESSAGE),
    simulated: packet.simulated === true,
  };
}

function routeSummary(leg) {
  if (!leg) return null;
  return {
    legId: leg.legId,
    upstream: leg.upstreamId,
    upstreamIdentifier: leg.upstreamIdentifier,
    routeEpoch: leg.routeEpoch,
    proxyState: leg.proxyState,
    proxyStatePreview: truncateToken(leg.proxyState, 34),
    status: leg.status,
    retransmits: leg.retransmits,
    reason: leg.reason ?? null,
  };
}

export function buildLegalRequests(safeRun) {
  const proxy = safeRun.proxy;
  return proxy.txnOrder.map((txnId) => {
    const txn = proxy.txns.get(txnId);
    const activeLeg = txn.legs.find((leg) => leg.legId === txn.activeLegId) ?? txn.legs.at(-1);
    return {
      txnId: txn.txnId,
      cmdIndex: txn.createdEventSeq,
      clientId: txn.clientId,
      identifier: txn.clientIdentifier,
      realm: txn.realm,
      userName: getAttrString(txn.requestPacket, ATTR.USER_NAME),
      incomingProxyState: txn.clientProxyState,
      retransmissions: txn.retransmissions,
      status: txn.status,
      hadFailover: txn.hadFailover,
      initialRoute: routeSummary(txn.legs[0]),
      activeRoute: routeSummary(activeLeg),
      legs: txn.legs.map(routeSummary),
      legalResponse: responseSummary(txn.finalResponse),
    };
  });
}

function actionsAt(run, cmdIndex) {
  return run.producedByCmd[cmdIndex] ?? [];
}

function findAction(actions, kind) {
  return actions.find((action) => action.kind === kind) ?? null;
}

function routingOutcome(actions, cmd) {
  const forward = findAction(actions, 'forward-request');
  if (forward) {
    return {
      upstream: forward.upstream,
      epoch: forward.epoch ?? (forward.proxyState ? proxyEpochFromToken(forward.proxyState) : null),
      upstreamIdentifier: forward.upstreamIdentifier,
      viaRetransmit: Boolean(forward.retransmit),
      realm: forward.realm ?? null,
      action: forward,
    };
  }
  const retransmit = findAction(actions, 'retransmit-upstream');
  if (retransmit) {
    return {
      upstream: retransmit.upstream,
      epoch: retransmit.boundRouteEpoch ?? null,
      upstreamIdentifier: retransmit.upstreamIdentifier,
      viaRetransmit: true,
      realm: retransmit.realm ?? null,
      action: retransmit,
    };
  }
  const redeliver = findAction(actions, 'cache-redeliver');
  if (redeliver) {
    return { upstream: 'cached-response', epoch: null, upstreamIdentifier: null, viaRetransmit: true, action: redeliver };
  }
  return null;
}

function proxyEpochFromToken(token) {
  try {
    return decodeProxyState(token).epoch;
  } catch {
    return null;
  }
}

export function diffRouting(scenario, safeRun, legacyRun) {
  const findings = [];
  scenario.script.forEach((cmd, cmdIndex) => {
    if (cmd.cmd !== 'client-request' && cmd.cmd !== 'client-retransmit') return;
    const safeOutcome = routingOutcome(actionsAt(safeRun, cmdIndex), cmd);
    const legacyOutcome = routingOutcome(actionsAt(legacyRun, cmdIndex), cmd);
    if (!safeOutcome || !legacyOutcome) return;
    if (safeOutcome.upstream === legacyOutcome.upstream) return;

    const isRetransmit = cmd.cmd === 'client-retransmit';
    findings.push({
      id: `WR-${findings.length + 1}`,
      cmdIndex,
      command: cmd.cmd,
      clientId: cmd.clientId ?? 'default-nas',
      identifier: Number(cmd.identifier),
      realm: cmd.realm ?? safeOutcome.realm ?? legacyOutcome.realm ?? null,
      issue: isRetransmit ? 'retransmit-rerouted-after-switch' : 'routing-divergence',
      severity: 'high',
      expectedUpstream: safeOutcome.upstream,
      expectedEpoch: safeOutcome.epoch,
      actualUpstream: legacyOutcome.upstream,
      actualEpoch: legacyOutcome.epoch,
      reason: isRetransmit
        ? '安全状态机按首次发送建立的 sticky binding 重传；旧实现按当前 realm 表重新选路，把重传发到了切换后的上游。'
        : '两个实现对同一请求选择了不同上游。',
    });
  });
  return findings;
}

function deliverySummary(action) {
  if (!action) return null;
  return {
    clientId: action.clientId,
    identifier: action.identifier,
    code: action.response?.code ?? null,
    codeName: action.response ? codeName(action.response.code) : null,
    proxyState: getAttrString(action.response, ATTR.PROXY_STATE),
    matchedBy: action.matchedBy ?? 'proxy-state-token',
    synthetic: Boolean(action.synthetic),
    recovery: Boolean(action.recovery),
  };
}

export function diffResponses(scenario, safeRun, legacyRun) {
  const findings = [];
  const push = (record) => findings.push({ id: `MR-${findings.length + 1}`, ...record });

  scenario.script.forEach((cmd, cmdIndex) => {
    if (cmd.cmd !== 'upstream-reply') return;
    const safeActions = actionsAt(safeRun, cmdIndex);
    const legacyActions = actionsAt(legacyRun, cmdIndex);
    const safeDeliver = findAction(safeActions, 'deliver-client');
    const safeQuarantine = findAction(safeActions, 'stale-response-quarantined');
    const safeUnmatched = findAction(safeActions, 'unmatched-response');
    const legacyDeliver = findAction(legacyActions, 'deliver-client');
    const legacyUnmatched = findAction(legacyActions, 'unmatched-response');
    const safeSkipped = safeRun.replySkips.some((skip) => skip.cmdIndex === cmdIndex);
    const legacySkipped = legacyRun.replySkips.some((skip) => skip.cmdIndex === cmdIndex);

    const expected = safeDeliver
      ? deliverySummary(safeDeliver)
      : safeQuarantine
        ? { disposition: 'quarantined', reason: safeQuarantine.reason, txnId: safeQuarantine.txnId, legId: safeQuarantine.legId }
        : safeUnmatched
          ? { disposition: 'unmatched', reason: safeUnmatched.reason }
          : { disposition: safeSkipped ? 'no-upstream-request' : 'no-action' };
    const actual = legacyDeliver
      ? deliverySummary(legacyDeliver)
      : legacyUnmatched
        ? { disposition: 'dropped', reason: legacyUnmatched.reason }
        : { disposition: legacySkipped ? 'no-upstream-request' : 'no-action' };

    if (safeDeliver && legacyDeliver) {
      if (safeDeliver.clientId !== legacyDeliver.clientId) {
        push({
          cmdIndex,
          upstream: cmd.upstream,
          code: cmd.code ?? CODE.ACCESS_ACCEPT,
          issue: 'wrong-client-identifier-collision',
          severity: 'critical',
          expected: deliverySummary(safeDeliver),
          actual: deliverySummary(legacyDeliver),
          detail:
            '旧实现仅按全局 Identifier 匹配响应；不同 NAS 并发使用相同 Identifier 时，上游响应被投递给最近注册该 Identifier 的客户端，造成认证结果错配。',
        });
      }
      const expectedPs = getAttrString(safeDeliver.response, ATTR.PROXY_STATE);
      const actualPs = getAttrString(legacyDeliver.response, ATTR.PROXY_STATE);
      if (expectedPs !== actualPs) {
        push({
          cmdIndex,
          upstream: cmd.upstream,
          code: cmd.code ?? CODE.ACCESS_ACCEPT,
          issue: 'stale-proxy-state-passthrough',
          severity: 'high',
          clientId: safeDeliver.clientId,
          expectedProxyState: expectedPs,
          actualProxyState: actualPs,
          expectedProxyStatePreview: truncateToken(expectedPs ?? '', 48),
          actualProxyStatePreview: truncateToken(actualPs ?? '', 48),
          detail:
            '安全状态机剥离代理自身 token 并恢复客户端原始 Proxy-State；旧实现把上游回显的（可能已过期的）Proxy-State 原样透传给客户端。',
        });
      }
      return;
    }

    if (safeDeliver && !legacyDeliver) {
      push({
        cmdIndex,
        upstream: cmd.upstream,
        code: cmd.code ?? CODE.ACCESS_ACCEPT,
        issue: 'legal-delivery-missing-in-legacy',
        severity: 'medium',
        expected,
        actual,
        detail: '安全状态机通过故障转移/正确关联产生了合法客户端响应，旧实现没有对应支路或关联，未能交付。',
      });
      return;
    }

    if (!safeDeliver && legacyDeliver) {
      if (safeQuarantine) {
        push({
          cmdIndex,
          upstream: cmd.upstream,
          code: cmd.code ?? CODE.ACCESS_ACCEPT,
          issue: 'stale-response-misdelivered',
          severity: 'critical',
          expected,
          actual,
          detail: '安全状态机判定该响应属于已被取代的旧支路并隔离；旧实现仅凭 Identifier 把过期响应投递给客户端，可能覆盖新的认证结果。',
        });
        return;
      }
      push({
        cmdIndex,
        upstream: cmd.upstream,
        code: cmd.code ?? CODE.ACCESS_ACCEPT,
        issue: 'extra-delivery-from-wrong-route',
        severity: 'critical',
        expected,
        actual,
        detail: '合法状态机从未向该上游发送这条请求（重传应保持首次 sticky 绑定）；旧实现按当前 realm 表重新选路，制造了额外上游支路并把多余响应交付给客户端。',
      });
      return;
    }

    // Both sides failed to deliver: record nothing actionable.
  });
  return findings;
}

const RECOVERY_LABELS = {
  'route-changed': (action) =>
    `路由切换 realm=${action.realm}: ${action.from ?? '(none)'} → ${action.to}（epoch ${action.epoch}）`,
  'upstream-down': (action) =>
    `上游故障下线 ${action.upstream}（${action.reason}）`,
  'leg-failed': (action) =>
    `上游支路失败 ${action.legId} @ ${action.upstream}（${action.reason}）`,
  failover: (action) =>
    `事务故障转移 ${action.txnId}: ${action.fromLegId}@${action.fromUpstream} → ${action.toLegId}@${action.toUpstream}`,
  'response-matched': (action) =>
    `Proxy-State 关联成功 ${action.txnId} ← ${action.legId} @ ${action.upstream}（${codeName(action.code)}）`,
  'stale-response-quarantined': (action) =>
    `隔离过期旧响应 ${action.legId} @ ${action.upstream}（原因 ${action.reason}）`,
  'upstream-up': (action) =>
    `上游恢复上线 ${action.upstream}`,
  'deliver-client': (action) => {
    if (action.synthetic) {
      return `向 ${action.clientId} 交付模拟 Access-Reject（无可用上游：${action.reason}）`;
    }
    if (action.recovery) {
      return `恢复完成：向 ${action.clientId} 交付 ${codeName(action.response.code)}（${action.txnId}，经 ${action.fromUpstream}）`;
    }
    return null;
  },
};

export function extractRecoveryOrder(actions) {
  const order = [];
  for (const action of actions) {
    const labelBuilder = RECOVERY_LABELS[action.kind];
    if (!labelBuilder) continue;
    const title = labelBuilder(action);
    if (!title) continue;
    order.push({
      order: order.length + 1,
      actionSeq: action.seq,
      cmdIndex: action.cmdIndex ?? null,
      kind: action.kind,
      title,
    });
  }
  return order;
}

function clientBoxSummary(clientBox) {
  const summary = {};
  for (const [clientId, deliveries] of clientBox.entries()) {
    summary[clientId] = deliveries.map((entry) => ({
      cmdIndex: entry.cmdIndex,
      ...responseSummary(entry.response),
    }));
  }
  return summary;
}

export function compareScenario(scenario) {
  const safeRun = runSafeScenario(scenario);
  const legacyRun = runLegacyScenario(scenario);

  return {
    name: scenario.name,
    title: scenario.title,
    description: scenario.description ?? '',
    routing: scenario.routing,
    legalRequests: buildLegalRequests(safeRun),
    wrongRouting: diffRouting(scenario, safeRun, legacyRun),
    mismatchedResponses: diffResponses(scenario, safeRun, legacyRun),
    recoveryOrder: extractRecoveryOrder(safeRun.proxy.log),
    safeClientBox: clientBoxSummary(safeRun.clientBox),
    legacyClientBox: clientBoxSummary(legacyRun.clientBox),
    safeReplySkips: safeRun.replySkips,
    legacyReplySkips: legacyRun.replySkips,
    safeTrace: safeRun.proxy.log,
    legacyTrace: legacyRun.proxy.log,
  };
}

export function compareAll(names = SCENARIO_ORDER) {
  return names.map((name) => compareScenario(SCENARIOS[name]));
}
