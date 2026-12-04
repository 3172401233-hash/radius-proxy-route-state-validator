#!/usr/bin/env node
import { compareAll } from '../src/report.js';

const asJson = process.argv.includes('--json');
const reports = compareAll();

if (asJson) {
  const replacer = (_key, value) => (Buffer.isBuffer(value) ? `<Buffer ${value.length} bytes>` : value);
  process.stdout.write(`${JSON.stringify(reports, replacer, 2)}\n`);
  process.exit(0);
}

const line = '='.repeat(78);
const thin = '-'.repeat(78);

process.stdout.write(`${line}\n`);
process.stdout.write('RADIUS proxy 状态机演示（所有报文均为内存模拟，无真实网络流量）\n');
process.stdout.write(`${line}\n\n`);

for (const report of reports) {
  process.stdout.write(`${line}\n`);
  process.stdout.write(`场景 ${report.name} — ${report.title}\n`);
  process.stdout.write(`${report.description}\n`);
  process.stdout.write(`${thin}\n`);

  process.stdout.write('\n[1] 每个请求的合法响应与路由（安全状态机）\n');
  for (const request of report.legalRequests) {
    const firstRoute = request.initialRoute;
    const activeRoute = request.activeRoute;
    process.stdout.write(
      `  - ${request.txnId} client=${request.clientId} Identifier=${request.identifier} `
      + `realm=${request.realm} user=${request.userName ?? '-'} retransmits=${request.retransmissions} `
      + `status=${request.status} failover=${request.hadFailover}\n`,
    );
    process.stdout.write(
      `      首次合法路由: ${firstRoute?.upstream ?? '-'} epoch=${firstRoute?.routeEpoch ?? '-'} `
      + `upstreamId=${firstRoute?.upstreamIdentifier ?? '-'} leg=${firstRoute?.legId ?? '-'}\n`,
    );
    if (activeRoute && activeRoute.legId !== firstRoute?.legId) {
      process.stdout.write(
        `      当前绑定路由: ${activeRoute.upstream} epoch=${activeRoute.routeEpoch} `
        + `upstreamId=${activeRoute.upstreamIdentifier} leg=${activeRoute.legId} status=${activeRoute.status}\n`,
      );
    }
    const response = request.legalResponse;
    if (response) {
      process.stdout.write(
        `      合法客户端响应: ${response.codeName} Identifier=${response.identifier} `
        + `Proxy-State=${response.proxyState ?? '(已移除)'}`
        + `${response.replyMessage ? ` Reply-Message="${response.replyMessage}"` : ''}\n`,
      );
    } else {
      process.stdout.write('      合法客户端响应: 尚无（等待上游/故障处理）\n');
    }
  }

  process.stdout.write(`\n[2] 错误路由（旧实现 vs 合法 sticky 绑定）: ${report.wrongRouting.length} 条\n`);
  if (report.wrongRouting.length === 0) {
    process.stdout.write('  - 无：所有重传均保持首次上游绑定。\n');
  }
  for (const finding of report.wrongRouting) {
    process.stdout.write(
      `  - ${finding.id} cmd#${finding.cmdIndex} ${finding.command} client=${finding.clientId} `
      + `Identifier=${finding.identifier} realm=${finding.realm}\n`,
    );
    process.stdout.write(
      `      合法路由: ${finding.expectedUpstream} (epoch ${finding.expectedEpoch})；`
      + `错误路由: ${finding.actualUpstream} (epoch ${finding.actualEpoch})\n`,
    );
    process.stdout.write(`      ${finding.reason}\n`);
  }

  process.stdout.write(`\n[3] 错配响应（同一脚本上安全机 vs 旧实现）: ${report.mismatchedResponses.length} 条\n`);
  if (report.mismatchedResponses.length === 0) {
    process.stdout.write('  - 无：响应关联与 Proxy-State 恢复均正确。\n');
  }
  for (const finding of report.mismatchedResponses) {
    process.stdout.write(`  - ${finding.id} cmd#${finding.cmdIndex} upstream=${finding.upstream} [${finding.issue}] severity=${finding.severity}\n`);
    if (finding.expected?.clientId) {
      process.stdout.write(
        `      合法交付: client=${finding.expected.clientId} id=${finding.expected.identifier} `
        + `${finding.expected.codeName} PS=${finding.expected.proxyState ?? '(none)'}\n`,
      );
    } else if (finding.expected?.disposition) {
      process.stdout.write(`      合法处置: ${finding.expected.disposition} ${finding.expected.reason ?? ''}\n`);
    }
    if (finding.actual?.clientId) {
      process.stdout.write(
        `      旧实现交付: client=${finding.actual.clientId} id=${finding.actual.identifier} `
        + `${finding.actual.codeName} PS=${finding.actual.proxyStatePreview ?? finding.actual.proxyState ?? '(none)'}\n`,
      );
    } else if (finding.actual?.disposition) {
      process.stdout.write(`      旧实现处置: ${finding.actual.disposition} ${finding.actual.reason ?? ''}\n`);
    }
    if (finding.expectedProxyState != null || finding.actualProxyState != null) {
      process.stdout.write(
        `      Proxy-State 期望=${finding.expectedProxyStatePreview ?? finding.expectedProxyState ?? '(none)'} `
        + `实际=${finding.actualProxyStatePreview ?? finding.actualProxyState ?? '(none)'}\n`,
      );
    }
    process.stdout.write(`      ${finding.detail}\n`);
  }

  process.stdout.write(`\n[4] 恢复顺序（安全状态机事件序列）: ${report.recoveryOrder.length} 步\n`);
  if (report.recoveryOrder.length === 0) {
    process.stdout.write('  - 无恢复动作。\n');
  }
  for (const step of report.recoveryOrder) {
    process.stdout.write(`  ${String(step.order).padStart(2)}. [cmd#${step.cmdIndex ?? '-'} ${step.kind}] ${step.title}\n`);
  }
  process.stdout.write('\n');
}

process.stdout.write(`${line}\n`);
process.stdout.write('提示: npm test 运行 node --test；node bin/demo.js --json 输出机器可读报告。\n');
