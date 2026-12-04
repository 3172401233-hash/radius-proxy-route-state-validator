# RADIUS Proxy Route State Validator

RADIUS proxy 状态机与路由/错配验证器。代理按 realm 把 `Access-Request`
转发给不同上游；在应答返回前发生上游切换时，旧上游的迟到 `Response`
仍携带旧的 `Proxy-State`。本项目用 Node.js 24.16.0 实现一个参考状态机，
对脚本化事件流计算**每个请求的合法路由与合法响应**，并通过一个刻意保留
缺陷的旧实现做差分，输出**错误路由**、**错配响应**与**恢复顺序**。

> **模拟声明：所有报文均为模拟。** 本项目不创建 UDP socket、不发送或
> 监听任何真实 RADIUS 流量；`Access-Request` / `Access-Accept` /
> `Access-Reject`、`Identifier`、`Proxy-State`、上游、重传与故障事件全部
> 是进程内的内存对象和确定性脚本。`src/radius.js` 里的 RADIUS 风格二进制
> 编解码只用于让报文指纹、TLV 往返和 `Proxy-State` 处理可测试；token 的
> HMAC 也只是模拟关联令牌的防误改校验，不是安全边界。

## 问题模型

典型事故链（对应 `realm-switch` 场景）：

1. 客户端 `nas-1` 发送 `alice@corp.example`，`Identifier=7`，携带客户端
   原始 `Proxy-State=CLIENT-PS-ALICE`；代理按 realm 表把请求发往 `u-a`
   （路由 epoch 1），并在出站报文中写入自己的关联 token。
2. realm 路由切换：`corp.example` 从 `u-a` 改到 `u-b`（epoch 2）。
3. 客户端重传同一请求。朴素实现按**当前**路由表把重传发到 `u-b`，破坏
   了与 `u-a` 上未决事务的绑定（错误路由）。
4. `u-a` 的旧 `Access-Accept` 迟到，回显 epoch 1 的旧 `Proxy-State`。
   朴素实现仅按 `Identifier` 全局匹配、并把上游 `Proxy-State` 原样透传，
   于是客户端可能收到过期/错配的认证结果；并发相同 `Identifier` 时还会
   把 A 用户的 `Access-Accept` 投给 B 用户。

## 核心状态机规则（`src/machine.js`）

- **复合关联键**：客户端支路用 `${clientId}|${Identifier}`；上游支路用
  `${upstreamId}|${upstreamIdentifier}`；响应最终以 `Proxy-State` token
  （签名载荷，含 `txnId/legId/realm/upstream/epoch/clientId/clientIdentifier/
  upstreamIdentifier`）定位唯一事务与支路。`Identifier` 永不单独作为匹配
  依据。
- **首次路由即 sticky 绑定**：请求只在首次发送时按当时的 realm 表选路，
  生成一条上游支路；之后的重传（无论期间是否切换 realm、是否重传多次）都
  重发**同一条支路**的同一报文（相同上游、上游 `Identifier`、token）。
  路由切换只影响切换后新建的事务。
- **过期响应隔离**：响应命中的支路若已是 `superseded`/非活动（例如故障
  转移后旧支路），记为 `stale-response-quarantined`，绝不投递；若切换后
  原支路仍在飞行（配置切换但未故障转移），旧上游响应仍是该事务的合法
  响应，正常交付。
- **Proxy-State 链恢复**：客户端响应使用客户端 `Identifier`，剥离代理
  token，并恢复客户端入站时携带的原始 `Proxy-State`（没有则省略该属性）。
- **并发相同 Identifier**：不同 NAS（`clientId` 不同）的相同
  `Identifier` 是不同事务；同一上游计数器按上游分别分配
  `upstreamIdentifier`，不同上游也可能复用同一编号，靠 token + upstream
  区分。
- **重传幂等**：内容指纹相同的重传累加计数并重发原报文；事务已应答后收到
  重复请求则重放缓存的客户端响应（`cache-redeliver`），不再转发上游。
- **故障与恢复**：`upstream-failure` 标记上游下线并失败其在飞支路；若
  realm 路由中有健康备选则故障转移到新支路（新 token、新 epoch 上下文），
  否则向客户端交付模拟 `Access-Reject`。`upstream-timeout` 按支路超时
  处理。`upstream-recover` 恢复健康；路由切回由显式 `switch` 事件表达，
  报告按时间顺序产出恢复步骤。

## 目录结构

- `src/radius.js` — 模拟 RADIUS 常量、报文工厂、RADIUS 风格 TLV 编解码、
  报文指纹、realm 提取、签名 `Proxy-State` token。
- `src/machine.js` — `RadiusProxyStateMachine`：正确参考状态机。
- `src/legacy-proxy.js` — `LegacyProxy`：复现题目缺陷的旧实现（当前表
  重选路由、全局 Identifier 匹配、Proxy-State 透传），用于差分产出错误
  清单。
- `src/world.js` — 脚本化模拟网络：驱动代理、维护上游邮箱与客户端发件箱，
  上游回复自动回显所收报文的 `Identifier` 与 `Proxy-State`。
- `src/scenarios.js` — 四个确定性场景脚本与路由配置。
- `src/report.js` — 双实现差分与报告生成：`compareScenario` / `compareAll`。
- `bin/demo.js` — 命令行演示，打印四个场景的报告；`--json` 输出机器可读
  报告。
- `test/radius.test.js`、`test/machine.test.js`、
  `test/scenario-report.test.js` — 编解码/token、状态机单元、场景与报告
  集成测试（含 README 约束检查）。

## 事件输入格式

事件为普通对象，`type` 区分类型；脚本命令（`scenarios.js`）会被
`world.js` 归一化为下列事件：

| `type` | 关键字段 | 说明 |
| --- | --- | --- |
| `access-request` | `clientId`, `identifier`, `realm`, `proxyState`, `packet`（或扁平 `code/identifier/attributes`） | 客户端 Access-Request；`realm` 也可从 `User-Name` 的 `@realm` 推断 |
| `retransmit` | `clientId`, `identifier`, `packet` | 同一请求的重传，复用原报文与 sticky 支路 |
| `route-switch` | `realm`, `to`, `backups?` | realm 路由切换，epoch 加一；不影响在飞事务 |
| `upstream-failure` | `upstream`, `reason?` | 上游故障/不可达，触发支路失败与故障转移 |
| `upstream-timeout` | `upstream` 或 `legId`, `reason?` | 重传耗尽/支路超时 |
| `upstream-recover` | `upstream` | 上游恢复健康 |
| `upstream-response` | `upstream`, `packet`（含 `identifier` 与属性 33）或扁平 `identifier/proxyState/code/attributes` | 上游应答，按 token 关联 |

## 报告输出

`compareScenario(scenario)` 返回：

- `legalRequests[]`：每个客户端请求的 `txnId`、`clientId`、`identifier`、
  `realm`、重传次数、状态、`initialRoute` / `activeRoute`（上游、epoch、
  上游 Identifier、leg、token、状态）以及 `legalResponse`
  （`code/codeName/identifier/proxyState/replyMessage`）。
- `wrongRouting[]`：安全机与旧实现对同一发送/重传命令的路由分歧，字段含
  `issue`（如 `retransmit-rerouted-after-switch`）、`expectedUpstream/
  expectedEpoch`（合法 sticky 路由）与 `actualUpstream/actualEpoch`
  （错误的当前表路由）。
- `mismatchedResponses[]`：每条上游回复在两种实现下的处置差异，`issue`
  包括 `wrong-client-identifier-collision`（并发相同 Identifier 错投）、
  `stale-proxy-state-passthrough`（过期 Proxy-State 透传）、
  `stale-response-misdelivered`（应隔离的旧响应被旧实现投递）、
  `extra-delivery-from-wrong-route`（错误重路由产生的多余应答）、
  `legal-delivery-missing-in-legacy`（故障转移后的合法响应旧实现无法产出）。
- `recoveryOrder[]`：按状态机日志顺序提取的恢复步骤（路由切换、上游下线、
  支路失败、故障转移、关联成功、恢复交付、旧响应隔离、上游恢复、路由切
  回），每步带 `order/kind/title/cmdIndex`。
- 另有 `safeClientBox` / `legacyClientBox` 记录两边客户端实际收到的模拟
  响应，以及完整 `safeTrace` / `legacyTrace` 动作日志。

## 内置场景与测试覆盖

| 场景 | 覆盖点 |
| --- | --- |
| `realm-switch` | realm 切换、切换后重传保持 `u-a` 绑定、旧 `u-a` 响应合法交付并恢复 `CLIENT-PS-ALICE`；报告产出 1 条错误路由与 Proxy-State/多余投递错配 |
| `retransmission` | 两次重传只产生 1 条上游支路、邮箱中只有 1 个首包、重传报文指纹一致、只交付一次 |
| `concurrent-identifier` | `nas-a/alice` 与 `nas-b/bob` 并发使用 `Identifier=7`；安全机分别交付 Accept/Reject 且恢复各自 Proxy-State；旧实现把 Alice 的 Accept 错投给 Bob |
| `upstream-recovery` | 重传 → 切到 `u-b` → `u-a` 故障 → 故障转移 `leg-1@u-a → leg-2@u-b` → `u-b` 合法 Accept → `u-a` 迟到旧响应隔离 → `u-a` 恢复 → 路由切回 `u-a`；断言完整恢复顺序 |

## 运行方式

要求 Node.js 24.16.0（代码仅使用稳定的 ESM / `node:test` / `node:crypto`
能力，无第三方依赖）：

```bash
node --version          # v24.16.0
npm test                # 等价于 node --test
node --test             # 直接运行全部测试
node bin/demo.js        # 打印四个场景的合法路由/响应、错误路由、错配响应、恢复顺序
node bin/demo.js --json # 输出完整机器可读报告（含动作日志）
```

在代码中复用：

```js
import { compareScenario } from './src/report.js';
import { SCENARIOS } from './src/scenarios.js';

const report = compareScenario(SCENARIOS['upstream-recovery']);
console.log(report.legalRequests, report.wrongRouting,
  report.mismatchedResponses, report.recoveryOrder);
```

也可以直接使用状态机处理自定义事件：

```js
import { RadiusProxyStateMachine } from './src/machine.js';

const proxy = new RadiusProxyStateMachine({
  routing: { 'corp.example': { primary: 'u-a', backups: ['u-b'] } },
});
proxy.handle({ type: 'access-request', clientId: 'nas-1', identifier: 7,
  realm: 'corp.example', proxyState: 'CLIENT-PS', userName: 'alice@corp.example' });
```

## 简化与边界

- 所有报文、计时器、上游行为均为模拟；不实现真实 RADIUS 的
  User-Password 隐藏、MD5 响应认证器、UDP 重传定时器或真实多跳
  Proxy-State 链式堆叠（模型中代理只保留并恢复客户端入站的单个
  Proxy-State，出站写入自己的 token）。
- `LegacyProxy` 是刻意的缺陷基线，用于让“错误路由/错配响应”可被差分
  计算和断言；生产实现应以 `RadiusProxyStateMachine` 的不变量为准。
