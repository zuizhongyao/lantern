# 提灯 Lantern · 威胁模型与安全控制追溯

> 本文档是 lantern-java 网关的**安全工程证据**：用 STRIDE 方法系统识别威胁，
> 将每项威胁映射到代码中的可验证控制，并列出可复现的攻防测试与残险。
> 目标是证明：安全不是零散补丁，而是长在架构里的纵深防御。

---

## 1. 系统边界与信任假设

### 1.1 受保护资产

| 资产 | 说明 | 安全属性 |
|---|---|---|
| Agent 派发能力 | `/agent/**` 路由到下游 Agent 执行工具 | 完整性（不可越权派发） |
| 身份与角色 | Sa-Token Token、4 角色 RBAC | 真实性、不可伪造 |
| 决策留痕 | route_decision / trace_event / side_effect_ledger | 完整性、不可篡改、可审计 |
| 策略裁决 | PolicyService 七值 else-chain | 可用性（fail-closed） |

### 1.2 信任边界

```
[不可信] 客户端 ──①──> [边界层] 安全头/限流/IP ──②──> [身份层] Sa-Token
                                                          │
                                                         ③
                                                          v
[下游 Agent] <──⑤── [治理层] SCG Filter ──④── [决策层] 路由/安全/契约/策略/留痕
```

- 边界①：**入站一切不可信**，包括 `X-Lantern-*` 头、URL 参数、请求体。
- 边界③：身份由 Sa-Token 从 Reactor Context 注入，**不采信请求体里的 actor**。
- 边界⑤：治理结论写入 `X-Lantern-*` 头传给下游，**下游收到的头只能来自网关**。

### 1.3 攻击者模型

| 攻击者 | 能力 | 目标 |
|---|---|---|
| 未认证外部用户 | 任意 HTTP 请求 | 绕过鉴权调用 Agent |
| 低权限用户（operator） | 合法 Token | 提权审批、读取审计、伪造身份头 |
| 恶意 Agent 调用方 | 构造 input 文本 | 提示词注入、越权工具调用、重放 |
| 已入侵数据库的攻击者 | 改 H2 数据 | 篡改留痕抹除证据 |

---

## 2. STRIDE 威胁分析

### S — Spoofing（身份伪造）

| 威胁 | 风险 | 现有控制 | 代码落点 |
|---|---|---|---|
| 无 Token 调用 Agent | 高 | SaReactorFilter 全局鉴权，403 | `SaTokenConfigure` |
| 请求体伪造 actor | 高 | actor 从鉴权层注入，忽略请求体 | `GatewayController.actor()` |
| **伪造 X-Lantern-Actor 头** | 高 | 入站治理头一律剥离 + 审计留痕 | `LanternGovernanceGlobalFilter` |
| 未知用户枚举 | 中 | 未知用户走同等 BCrypt 校验，响应时间对齐 | `AuthController.login()` |

### T — Tampering（篡改）

| 威胁 | 风险 | 现有控制 | 代码落点 |
|---|---|---|---|
| **篡改 trace 抹除证据** | 高 | HMAC-SHA256 哈希链 + 校验端点 | `GatewayStore.verifyIntegrity()` |
| 重复派发同一决策（重放） | 中 | 幂等键 + DB 唯一约束，重放 409 | `claimIdempotency()` |
| 工具参数越权注入 | 高 | 参数级白名单 + 值域校验 | `RouteGate.validateToolCall()` |

### R — Repudiation（抵赖）

| 威胁 | 风险 | 现有控制 | 代码落点 |
|---|---|---|---|
| 审批者抵赖 | 中 | `decidedBy` 取服务端身份，理由 ≥5 字 | `GatewayService.decideHitl()` |
| 路由决策不可追溯 | 中 | 每条决策首条 trace，routeId 可回放 | `GatewayService.route()` |
| 审计日志被改后抵赖 | 高 | 哈希链断点可定位 | `/trace/integrity` |

### I — Information Disclosure（信息泄露）

| 威胁 | 风险 | 现有控制 | 代码落点 |
|---|---|---|---|
| 低权限读审计 | 高 | `/trace/**` 限 auditor/admin | `SaTokenConfigure` |
| 浏览器缓存敏感响应 | 中 | `Cache-Control: no-store` | `SecurityHeadersFilter` |
| 口令明文存储 | 高 | BCrypt 哈希 | `AuthController.ACCOUNTS` |
| Referer 泄露内部路径 | 低 | `Referrer-Policy: no-referrer` | `SecurityHeadersFilter` |

### D — Denial of Service（拒绝服务）

| 威胁 | 风险 | 现有控制 | 代码落点 |
|---|---|---|---|
| 请求洪泛 | 中 | 每 IP 令牌桶 60/min，超限 429 | `PerimeterFilter` |
| 超长 input 耗尽资源 | 中 | 输入长度上限 2048 | `LanternGovernanceGlobalFilter` |
| 依赖不可达仍放行 | 高 | dependency_ok 真实探测，fail-closed | `DependencyHealth` |

### E — Elevation of Privilege（权限提升）

| 威胁 | 风险 | 现有控制 | 代码落点 |
|---|---|---|---|
| operator 审批 | 高 | 角色分层 403 | `SaTokenConfigure` |
| system.admin 意图 | 高 | 设计性拒绝 | `IntentRouter` |
| 工具白名单越权 | 高 | Agent Card 工具白名单 | `RouteGate.validate()` |
| 副作用工具误执行 | 高 | 强制 dry_run=true | `RouteGate.validateToolCall()` |
| 提示词注入绕过词表 | 高 | NFKC/拆字/零宽/Base64 归一化 | `SafetyChannel.normalizedViews()` |

---

## 3. 控制追溯矩阵（OWASP 对标）

| OWASP 类别 | 控制 | 测试证据 |
|---|---|---|
| LLM01 Prompt Injection | 归一化 + 词表 + 语义共现 + 模型前硬拒 | `SecurityInjectionNormalizationTest`（6 项） |
| LLM08 Excessive Agency | Agent Card 工具白名单 + 参数级白名单 | `SecurityToolParameterTest`（5 项） |
| LLM02 Sensitive Info | 角色分层 + 响应头禁缓存 | `SecurityAuditEndpointTest`（2 项） |
| A01 Broken Access Control | Sa-Token RBAC + 身份不可伪造 | `AuthIntegrationTest`（6 项） |
| A02 Cryptographic Failures | BCrypt 口令哈希 | `SecuritySessionTest`（4 项） |
| A04 Insecure Design | fail-closed + 纵深防御 | `SecurityDependencyFailClosedTest`（2 项） |
| A07 Auth Failures | 失败锁定 + Token 生命周期 | `SecuritySessionTest`（4 项） |
| A09 Logging Failures | 哈希链审计 + 完整性校验 | `SecurityAuditIntegrityTest`（2 项） |
| 信任边界 | 治理头剥离 + 留痕 | `SecurityGovernanceHeaderTest`（5 项） |
| 防重放 | 幂等键 | `SecurityIdempotencyTest`（2 项） |
| 边界防护 | 安全头 + 限流 + 长度限制 | `SecurityPerimeterTest`（4 项） |

---

## 4. 威胁建模过程的诚实记录

> 好的威胁建模不是"预测全对"，而是**假设 → 验证 → 纠偏 → 加固**的严谨过程。
> 这里保留一次真实的判断修正，作为方法论严谨性的证据。

**初始假设**：`ServerHttpRequest.mutate().header()` 是追加语义，客户端自带
`X-Lantern-Actor: admin` 会被 prepend 到网关头之前，导致下游 `getFirst()` 读到伪造身份。

**验证过程**：
1. 写红队测试 `clientCannotForgeActorHeader`，预期失败以复现漏洞；
2. 实测**测试通过**——攻击打不穿；
3. 写诊断测试 `diagnosticClientHeaderReachesStubDirectly` 直连 stub，
   确认伪造头**确实能到达下游**（stub 读到 `admin`），但经治理链后被覆盖；
4. 结论：当前 Spring 版本 `header()` 是**覆盖语义**，初始假设错误。

**纠偏与加固**：
- 没有虚构漏洞，也没有"修复"不存在的漏洞；
- 但识别出更深的问题——**安全是隐式的**，依赖框架实现细节；
- 改为显式剥离所有入站 `X-Lantern-*`，用 `headers().set()` 写入，
  并留下 `gateway.header_stripped` 审计事件，把隐式安全变成架构不变量。

**方法论价值**：红队测试从"验证漏洞"转变为"回归保护"——
它现在守护的是"即使框架语义变化，伪造头也永远打不穿"这条不变量。

---

## 5. 残险与后续建议（诚实清单）

| 残险 | 现状 | 建议 |
|---|---|---|
| HMAC 密钥默认演示值 | `LANTERN_AUDIT_HMAC_KEY` 环境变量可覆盖 | 生产必须注入独立密钥并定期轮换 |
| 限流为单实例内存实现 | 零外部依赖，clone 即跑 | 多实例部署换 Redis 分布式限流 |
| 失败锁定为内存计数 | 重启即清空 | 生产接 Redis 持久化计数 |
| 审计日志存 H2 内存 | 重启丢失 | 生产接不可变对象存储 + WORM |
| LLM 兜底无重试与熔断 | 超时 1.5s 即降级为澄清，不重试（避免放大延迟与成本） | 接入高频场景前补指数退避重试 + 熔断半开探测 |
| LLM 兜底未经真实模型评测 | 白名单/阈值/异常降级均已测（`LlmIntentFallbackTest` 9 项），但准确率未实测 | 按业务意图体系标注样本做离线回归，再定 `min-confidence` |
| L3 在事件循环线程上同步调用 | 治理链已在 `SaReactorHolder.sync()` 内，与既有 JDBC 同步调用一致 | 生产改全异步或 offload 到 `boundedElastic`，避免高并发下占满 netty 线程 |
| Base64 解码仅整段匹配 | 分片编码可绕过 | 生产用专用检测器 + 语义模型 |

---

## 6. 复现方式

```bash
# 全量测试（75 项，含全部安全测试与 L3 兜底 9 项）
mvn test

# 红队脚本（端到端攻击打靶）
bash scripts/attack-reproduce.sh

# L3 状态自检（未配 Key 时应为 llm=disabled / llm=no_api_key）
curl -s http://127.0.0.1:18080/health | python -c "import sys,json;print(json.load(sys.stdin)['llmFallback'])"

# 审计链完整性校验（需 auditor Token）
curl -H "satoken: <AUDITOR_TOKEN>" http://127.0.0.1:18080/trace/integrity
```
