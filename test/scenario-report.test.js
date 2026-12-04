import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { compareScenario, compareAll, runSafeScenario } from '../src/report.js';
import { SCENARIOS, SCENARIO_ORDER } from '../src/scenarios.js';
import { packetFingerprint } from '../src/radius.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

test('compareAll covers every named scenario and emits the four output sections', () => {
  assert.deepEqual(SCENARIO_ORDER, [
    'realm-switch',
    'retransmission',
    'concurrent-identifier',
    'upstream-recovery',
  ]);
  const reports = compareAll();
  assert.equal(reports.length, SCENARIO_ORDER.length);
  for (const report of reports) {
    assert.ok(report.name);
    assert.ok(report.title);
    assert.ok(Array.isArray(report.legalRequests) && report.legalRequests.length >= 1);
    assert.ok(Array.isArray(report.wrongRouting));
    assert.ok(Array.isArray(report.mismatchedResponses));
    assert.ok(Array.isArray(report.recoveryOrder));
    for (const step of report.recoveryOrder) {
      assert.equal(typeof step.order, 'number');
      assert.ok(step.title);
      assert.ok(step.kind);
    }
  }
});

test('realm-switch: legal route stays on u-a, response restores client Proxy-State', () => {
  const report = compareScenario(SCENARIOS['realm-switch']);
  const request = report.legalRequests[0];

  assert.equal(request.txnId, 'txn-1');
  assert.equal(request.clientId, 'nas-1');
  assert.equal(request.identifier, 7);
  assert.equal(request.realm, 'corp.example');
  assert.equal(request.retransmissions, 1);
  assert.equal(request.status, 'answered');
  assert.equal(request.initialRoute.upstream, 'u-a');
  assert.equal(request.initialRoute.routeEpoch, 1);
  assert.equal(request.activeRoute.upstream, 'u-a');
  assert.equal(request.activeRoute.legId, 'leg-1');

  assert.equal(request.legalResponse.code, 2);
  assert.equal(request.legalResponse.codeName, 'Access-Accept');
  assert.equal(request.legalResponse.identifier, 7);
  assert.equal(request.legalResponse.proxyState, 'CLIENT-PS-ALICE');

  assert.equal(report.safeClientBox['nas-1'].length, 1);
  assert.equal(report.safeClientBox['nas-1'][0].code, 2);
  assert.equal(report.safeClientBox['nas-1'][0].proxyState, 'CLIENT-PS-ALICE');
});

test('realm-switch: report outputs the wrong re-routing and stale/mismatched responses', () => {
  const report = compareScenario(SCENARIOS['realm-switch']);

  assert.equal(report.wrongRouting.length, 1);
  const wrong = report.wrongRouting[0];
  assert.equal(wrong.issue, 'retransmit-rerouted-after-switch');
  assert.equal(wrong.cmdIndex, 2);
  assert.equal(wrong.expectedUpstream, 'u-a');
  assert.equal(wrong.expectedEpoch, 1);
  assert.equal(wrong.actualUpstream, 'u-b');
  assert.equal(wrong.actualEpoch, 2);

  const issues = report.mismatchedResponses.map((finding) => finding.issue);
  assert.ok(issues.includes('stale-proxy-state-passthrough'));
  assert.ok(issues.includes('extra-delivery-from-wrong-route'));

  const stalePs = report.mismatchedResponses.find(
    (finding) => finding.issue === 'stale-proxy-state-passthrough',
  );
  assert.equal(stalePs.cmdIndex, 3);
  assert.equal(stalePs.expectedProxyState, 'CLIENT-PS-ALICE');
  assert.match(stalePs.actualProxyState, /^LEGACYPS\|corp\.example\|u-a\|e1\|id7$/);

  const extra = report.mismatchedResponses.find(
    (finding) => finding.issue === 'extra-delivery-from-wrong-route',
  );
  assert.equal(extra.actual.clientId, 'nas-1');
  assert.equal(extra.actual.code, 2);

  // The legacy baseline delivers twice (old u-a answer + rerouted u-b answer).
  assert.equal(report.legacyClientBox['nas-1'].length, 2);
});

test('retransmission: two retransmits reuse one upstream leg and one mailbox packet', () => {
  const scenario = SCENARIOS.retransmission;
  const safeRun = runSafeScenario(scenario);
  const txn = safeRun.proxy.txns.get('txn-1');

  assert.equal(txn.retransmissions, 2);
  assert.equal(txn.legs.length, 1);
  assert.equal(txn.legs[0].retransmits, 2);
  assert.equal(safeRun.mailbox.get('u-a').length, 1);

  const retransmitActions = safeRun.proxy.actionsByKind('retransmit-upstream');
  assert.equal(retransmitActions.length, 2);
  assert.equal(retransmitActions[0].legId, 'leg-1');
  assert.equal(retransmitActions[1].legId, 'leg-1');
  assert.equal(
    packetFingerprint(retransmitActions[0].packet),
    packetFingerprint(retransmitActions[1].packet),
  );

  const report = compareScenario(scenario);
  assert.equal(report.wrongRouting.length, 0);
  assert.equal(report.safeClientBox['nas-1'].length, 1);
  assert.equal(report.safeClientBox['nas-1'][0].code, 2);
  assert.equal(report.safeClientBox['nas-1'][0].proxyState, 'CLIENT-PS-RET');
});

test('concurrent-identifier: equal Identifier across NAS clients is isolated by the safe machine', () => {
  const report = compareScenario(SCENARIOS['concurrent-identifier']);
  assert.equal(report.legalRequests.length, 2);

  const [alice, bob] = report.legalRequests;
  assert.equal(alice.clientId, 'nas-a');
  assert.equal(alice.identifier, 7);
  assert.equal(alice.initialRoute.upstreamIdentifier, 1);
  assert.equal(alice.legalResponse.code, 2);
  assert.equal(alice.legalResponse.proxyState, 'CLIENT-PS-A');

  assert.equal(bob.clientId, 'nas-b');
  assert.equal(bob.identifier, 7);
  assert.equal(bob.initialRoute.upstreamIdentifier, 2);
  assert.equal(bob.legalResponse.code, 3);
  assert.equal(bob.legalResponse.proxyState, 'CLIENT-PS-B');

  assert.equal(report.safeClientBox['nas-a'][0].code, 2);
  assert.equal(report.safeClientBox['nas-b'][0].code, 3);
});

test('concurrent-identifier: legacy Identifier-only matching cross-delivers Alice Accept to Bob', () => {
  const report = compareScenario(SCENARIOS['concurrent-identifier']);
  const collision = report.mismatchedResponses.find(
    (finding) => finding.issue === 'wrong-client-identifier-collision',
  );
  assert.ok(collision);
  assert.equal(collision.severity, 'critical');
  assert.equal(collision.expected.clientId, 'nas-a');
  assert.equal(collision.expected.code, 2);
  assert.equal(collision.actual.clientId, 'nas-b');
  assert.equal(collision.actual.code, 2);

  assert.equal(report.legacyClientBox['nas-a'], undefined);
  assert.equal(report.legacyClientBox['nas-b'].length, 2);
  assert.equal(report.legacyClientBox['nas-b'][0].code, 2); // Alice's Accept
  assert.equal(report.legacyClientBox['nas-b'][1].code, 3); // Bob's Reject
});

test('upstream-recovery: recovery order is complete and correctly sequenced', () => {
  const report = compareScenario(SCENARIOS['upstream-recovery']);
  const kinds = report.recoveryOrder.map((step) => step.kind);
  assert.deepEqual(kinds, [
    'route-changed',
    'upstream-down',
    'leg-failed',
    'failover',
    'response-matched',
    'deliver-client',
    'stale-response-quarantined',
    'upstream-up',
    'route-changed',
  ]);
  report.recoveryOrder.forEach((step, index) => assert.equal(step.order, index + 1));

  const titles = report.recoveryOrder.map((step) => step.title).join('\n');
  assert.match(titles, /realm=corp\.example: u-a → u-b（epoch 2）/);
  assert.match(titles, /上游故障下线 u-a/);
  assert.match(titles, /leg-1 @ u-a/);
  assert.match(titles, /leg-1@u-a → leg-2@u-b/);
  assert.match(titles, /恢复完成：向 nas-1 交付 Access-Accept（txn-1，经 u-b）/);
  assert.match(titles, /隔离过期旧响应 leg-1 @ u-a（原因 leg-superseded-by-failover）/);
  assert.match(titles, /上游恢复上线 u-a/);
  assert.match(titles, /u-b → u-a（epoch 3）/);
});

test('upstream-recovery: failover answer is legal and the late old response is quarantined', () => {
  const report = compareScenario(SCENARIOS['upstream-recovery']);
  const request = report.legalRequests[0];

  assert.equal(request.hadFailover, true);
  assert.equal(request.initialRoute.upstream, 'u-a');
  assert.equal(request.initialRoute.routeEpoch, 1);
  assert.equal(request.activeRoute.upstream, 'u-b');
  assert.equal(request.activeRoute.routeEpoch, 2);
  assert.equal(request.activeRoute.status, 'answered');
  assert.equal(request.legs[0].status, 'stale-answered');
  assert.equal(request.legalResponse.code, 2);
  assert.equal(request.legalResponse.identifier, 9);
  assert.equal(request.legalResponse.proxyState, 'CLIENT-PS-REC');

  assert.equal(report.safeClientBox['nas-1'].length, 1);
  assert.equal(report.safeClientBox['nas-1'][0].code, 2);

  const misdelivered = report.mismatchedResponses.find(
    (finding) => finding.issue === 'stale-response-misdelivered',
  );
  assert.ok(misdelivered);
  assert.equal(misdelivered.expected.disposition, 'quarantined');
  assert.match(misdelivered.expected.reason, /superseded/);
  assert.equal(misdelivered.actual.clientId, 'nas-1');
  assert.match(misdelivered.actual.proxyState, /^LEGACYPS\|corp\.example\|u-a\|e1\|id9$/);

  const missingInLegacy = report.mismatchedResponses.find(
    (finding) => finding.issue === 'legal-delivery-missing-in-legacy',
  );
  assert.ok(missingInLegacy);
  assert.equal(missingInLegacy.expected.clientId, 'nas-1');
});

test('README states that all packets are simulated and documents node --test', () => {
  const readme = readFileSync(join(root, 'README.md'), 'utf8');
  assert.match(readme, /所有报文均为模拟/);
  assert.match(readme, /node --test/);
  assert.match(readme, /Proxy-State/);
  assert.match(readme, /Node\.js 24\.16\.0|Node 24\.16\.0/);
});
