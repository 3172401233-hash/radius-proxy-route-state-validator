// Deterministic simulated scenario scripts. Every packet/upstream event here
// is fictional and executed entirely in memory (see README "模拟声明").

export const SCENARIO_ORDER = [
  'realm-switch',
  'retransmission',
  'concurrent-identifier',
  'upstream-recovery',
];

export const SCENARIOS = {
  // Core prompt case: realm moves from u-a to u-b while alice's request is
  // pending; a retransmission after the switch must stay bound to u-a; the
  // old u-a response carries the old Proxy-State token.
  'realm-switch': {
    name: 'realm-switch-stale-proxy-state',
    title: 'realm 切换后旧上游迟到 Response',
    description:
      'alice@corp.example 先发往 u-a；realm 切到 u-b 后客户端重传；u-a 的旧 Response 携带 epoch1 的 Proxy-State 迟到。',
    routing: {
      'corp.example': { primary: 'u-a', backups: ['u-b'] },
    },
    script: [
      {
        cmd: 'client-request',
        clientId: 'nas-1',
        identifier: 7,
        realm: 'corp.example',
        userName: 'alice@corp.example',
        proxyState: 'CLIENT-PS-ALICE',
      },
      { cmd: 'switch', realm: 'corp.example', to: 'u-b' },
      { cmd: 'client-retransmit', clientId: 'nas-1', identifier: 7 },
      {
        cmd: 'upstream-reply',
        upstream: 'u-a',
        pick: 'first',
        code: 2,
        replyMessage: 'alice accepted by old upstream u-a',
      },
      {
        cmd: 'upstream-reply',
        upstream: 'u-b',
        pick: 'first',
        code: 2,
        replyMessage: 'answer to the legacy re-routed retransmission',
      },
    ],
  },

  // Pure retransmission idempotency: two identical client retransmissions
  // must reuse the same upstream leg / Identifier / Proxy-State and produce
  // exactly one client response.
  retransmission: {
    name: 'retransmission-idempotency',
    title: '重传幂等与同一上游绑定',
    description:
      'nas-1 对 id=5 的 Access-Request 重传两次；安全状态机只维护一条上游支路，重传报文与首包逐字节一致。',
    routing: {
      'corp.example': { primary: 'u-a', backups: ['u-b'] },
    },
    script: [
      {
        cmd: 'client-request',
        clientId: 'nas-1',
        identifier: 5,
        realm: 'corp.example',
        userName: 'carol@corp.example',
        proxyState: 'CLIENT-PS-RET',
      },
      { cmd: 'client-retransmit', clientId: 'nas-1', identifier: 5 },
      { cmd: 'client-retransmit', clientId: 'nas-1', identifier: 5 },
      {
        cmd: 'upstream-reply',
        upstream: 'u-a',
        pick: 'first',
        code: 2,
        replyMessage: 'carol accepted after retransmissions',
      },
    ],
  },

  // Two different NAS clients concurrently use Identifier 7. The safe machine
  // keys client legs by (clientId, Identifier) and upstream legs by token;
  // the legacy global Identifier map delivers alice's Accept to bob.
  'concurrent-identifier': {
    name: 'concurrent-same-identifier',
    title: '并发相同 Identifier 隔离',
    description:
      'nas-a/alice 与 nas-b/bob 同时使用 Identifier=7；u-a 先回 alice 的 Access-Accept，再回 bob 的 Access-Reject。',
    routing: {
      'corp.example': { primary: 'u-a', backups: ['u-b'] },
    },
    script: [
      {
        cmd: 'client-request',
        clientId: 'nas-a',
        identifier: 7,
        realm: 'corp.example',
        userName: 'alice@corp.example',
        proxyState: 'CLIENT-PS-A',
      },
      {
        cmd: 'client-request',
        clientId: 'nas-b',
        identifier: 7,
        realm: 'corp.example',
        userName: 'bob@corp.example',
        proxyState: 'CLIENT-PS-B',
      },
      {
        cmd: 'upstream-reply',
        upstream: 'u-a',
        pick: 'first',
        code: 2,
        replyMessage: 'alice accepted',
      },
      {
        cmd: 'upstream-reply',
        upstream: 'u-a',
        pick: 'last',
        code: 3,
        replyMessage: 'bob rejected',
      },
    ],
  },

  // Full recovery order: switch to backup, u-a declared failed after
  // retransmit exhaustion, failover to u-b, successful answer, late stale
  // u-a response quarantined, u-a recovers, routing restored to u-a.
  'upstream-recovery': {
    name: 'upstream-failure-recovery',
    title: '上游故障、故障转移与恢复顺序',
    description:
      'dave 的请求经两次重传后 u-a 故障；realm 已切到 u-b，状态机把事务故障转移到 u-b 并交付；u-a 的迟到旧响应被隔离；u-a 恢复后路由切回。',
    routing: {
      'corp.example': { primary: 'u-a', backups: ['u-b'] },
    },
    script: [
      {
        cmd: 'client-request',
        clientId: 'nas-1',
        identifier: 9,
        realm: 'corp.example',
        userName: 'dave@corp.example',
        proxyState: 'CLIENT-PS-REC',
      },
      { cmd: 'client-retransmit', clientId: 'nas-1', identifier: 9 },
      { cmd: 'client-retransmit', clientId: 'nas-1', identifier: 9 },
      { cmd: 'switch', realm: 'corp.example', to: 'u-b' },
      {
        cmd: 'fail-upstream',
        upstream: 'u-a',
        reason: 'retransmit-exhausted-and-unreachable',
      },
      {
        cmd: 'upstream-reply',
        upstream: 'u-b',
        pick: 'first',
        code: 2,
        replyMessage: 'dave accepted via failover upstream u-b',
      },
      {
        cmd: 'upstream-reply',
        upstream: 'u-a',
        pick: 'first',
        code: 2,
        replyMessage: 'late answer from recovered-but-old u-a leg',
      },
      { cmd: 'recover-upstream', upstream: 'u-a' },
      { cmd: 'switch', realm: 'corp.example', to: 'u-a' },
    ],
  },
};

export function getScenario(name) {
  const scenario = SCENARIOS[name];
  if (!scenario) throw new Error(`unknown scenario ${name}; available: ${SCENARIO_ORDER.join(', ')}`);
  return scenario;
}
