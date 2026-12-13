# Holmes v4 系统架构与核心内核设计文档（System & Kernel Architecture Design）

> 架构版本：`v4.6`
> 适用范围：`crates/holmes-kernel` · `crates/holmes-runtime` · `crates/holmes-agent` · `crates/holmes-server`
> 关联文档：[项目设想与架构蓝图](PROJECT_VISION.md) · [多智能体与浏览器设计](AGENT_AND_BROWSER_DESIGN.md) · [认知模型与证据数据面设计](COGNITIVE_ARCHITECTURE_OPTIMIZATION.md) · [声明式工作流与价值调度设计](WORKFLOW_ARCHITECTURE_NEXT_GEN.md) · [工程规范与验收矩阵](COLLABORATION_PLAN.md)

---

## 1. 总体四层架构与模块边界

Holmes v4 采用严格的**四层 Rust Crate 单向依赖架构**。前端单页应用（`web/dist`）、浏览器主世界加解密与网络 Hook 脚本以及内置辅助模块均在编译期静态嵌入单一可执行文件 `holmes`，零外部服务进程依赖。

```mermaid
flowchart TB
    subgraph UI["前端交互层 (web/ · React 19 + TypeScript + Vite)"]
        SPA["安全研究控制台 (3D Mission Control Pod · AssetProgram ⇄ CaseWorkbench · SSE 实时投影)"]
    end

    subgraph Server["服务与报告层 (crates/holmes-server)"]
        Auth["受控监听绑定 + Host 防 DNS 重绑 + 常量时间 Bearer 鉴权 (auth.rs)"]
        Routes["REST 控制面 + ActiveMissionProfile 托管 + 进化报表与审批路由 (routes/)"]
        Report["统一内核脱敏 Markdown / JSON / SARIF 2.1.0 报告引擎 (report.rs)"]
    end

    subgraph Agent["反应式编排与认知层 (crates/holmes-agent)"]
        Reactor["事件驱动 GraphReactor: E0..E8 + E2.5 微反证 + E7.5 图链合成 (graph/)"]
        Runner["两阶段 TurnRunner + 内容寻址双段前缀 + PortfolioBudgetController (loop_engine/ & context/)"]
        Tools["六主体分权工具执行器 + 0-Token 预结算与 Truth Gate #3 校验 (tools/)"]
        Prov["多协议流式 LLM 客户端 (OpenAI/OpenCode/Anthropic/Gemini) + VIP 双信号量 (provider.rs)"]
        Intel["受控漏洞技术情报适配器 (实时搜索 + OSV/GHSA/NVD · web_intel.rs)"]
    end

    subgraph Runtime["受控执行与门禁层 (crates/holmes-runtime)"]
        Broker["RuntimeBroker: Risk Gate #1 + WirePlan 执行器 + 对照实验 + Tier 1/2 验证器 (broker/)"]
        Bus["OriginSessionBus 双向会话总线 + 受控凭证保险箱 + 沙箱隔离 (session_bus.rs / vault.rs / sandbox.rs)"]
        Proxy["透明 HTTP/HTTPS CONNECT 出站审计代理 + TLS 首字节防走私 + 持久化因果 OOB (proxy/ & oob_daemon.rs)"]
        CDP["Zero-Keyring 原生 Rust CDP 隔离浏览器运行时 + 灰盒契约提取 (browser/ & web_greybox.rs)"]
    end

    subgraph Kernel["确定性事实与图内核层 (crates/holmes-kernel)"]
        Store["排他锁追加写 BLAKE3 哈希链账本 + 增量尾重放缓存 (store.rs / cache.rs)"]
        State["CaseState + Attempt/EvidenceLink + 数据流与二层状态图 + VoI 调度器 (state/ & attempt.rs)"]
        Index["EstateGraphStore 跨案图谱 + ProjectionSqliteIndex 可重建二级索引 (estate/ & projection_sqlite.rs)"]
        Evo["PlatformEvolutionStore + AttemptLifecycleJoiner 双重稳健评估 + MindPalace (evolution.rs / mind_palace.rs)"]
    end

    SPA <-->|"HTTP REST + Fetch SSE"| Auth
    Auth --> Routes
    Routes --> Report
    Routes --> Reactor
    Routes --> Broker
    Reactor --> Runner
    Runner --> Tools
    Runner --> Prov
    Tools --> Intel
    Tools --> Broker
    Broker --> Bus
    Broker --> Proxy
    Broker --> CDP
    Broker --> Store
    Broker --> Index
    Broker --> Evo
    Store --> State
```

### 各 Crate 职责契约与越界红线
| Crate | 核心架构职责 | 物理隔离红线 |
| :--- | :--- | :--- |
| **`holmes-kernel`** | 定义领域模型、哈希链事件 `Event`、确定性状态折叠 `CaseState::apply`、一等 `Attempt` 与 `WirePlanExecution`、`ParameterDataflowGraph`、二层 `WorkflowStateGraph`、`CapabilityContract` 超图、VoI 调度评分、Truth Gate #3 反证不变量、统一脱敏器、`EstateGraphStore`、`ProjectionSqliteIndex`、`PlatformEvolutionStore` 与 `MindPalace` | **零网络与零子进程纯确定性内核**：禁止任何网络 I/O、外部进程调用或大模型请求；任意机器重放同一 `events.jsonl` 必须产出逐字节一致的 `CaseState` |
| **`holmes-runtime`** | 执行 Scope 与硬禁令门控、DNS 防重绑、出站情报防泄密、`ApprovalHub` 实时审批、声明式 `WirePlanSpec` 与 `DifferentialExperiment` 执行、`ConcurrencyCohort` 并发竞态、`PersistentOobDaemon`、`OriginSessionBus`、原生 CDP 浏览器控制、有界灰盒扫描及 Tier 1 验证重放 | 不承载任何业务提示词或战略推理逻辑；凡未通过 `BoundaryPolicy` 门禁的动作一律默认拒绝（Fail-Closed） |
| **`holmes-agent`** | 驱动事件反应式 `GraphReactor` 与两阶段 `TurnRunner`，调度六类角色节点，执行内容寻址双段前缀编译、`PortfolioBudgetController` 边际收益预算续租、精确 `StallGuard`、`0-Token` 机械预结算与 `enterprise-v3` 消融评测 | 一切目标网络交互与受控文件写入必须经由 `RuntimeBroker` 与 `CaseStore` 入账，严禁旁路直接发包或起子进程 |
| **`holmes-server`** | 提供受控 REST API、实时 SSE 增量广播、`ActiveMissionProfile` 运行态托管、策略在线热更新、`Champion/Challenger` 审批接口与多格式脱敏报告导出 | 仅负责协议适配、任务托管与只读投影渲染，绝不绕过账本篡改案件事实 |

---

## 2. 事件溯源账本、证据数据面与平台存储拓扑（`holmes-kernel`）

### 2.1 自描述磁盘目录布局
平台数据根目录（`--root <DATA_DIR>`，默认权限 `0700`）按平台全局资产与单案证据严格分层：

```text
<DATA_DIR>/
├── platform/
│   ├── providers.json                 # 模型路由配置（0600，前端自动掩码密钥）
│   ├── mcp.json                       # 外部扩展 MCP 服务配置
│   ├── oob/                           # 独立端口持久化 OOB 守护进程（listener.json + 文件锁保护 routes.json）
│   ├── programs/<program_id>/         # 顶层资产项目（共享 Scope / auth_profiles.json / RECON_STATE.md；单点隔离为 solo-<case_id>）
│   ├── estate/estate.sqlite           # 跨案资产关系图谱冷存储（可由各 Case 账本 100% 幂等重建）
│   ├── evolution/                     # 三层受控进化仓（audit.jsonl 哈希链 + 算子/战法/调优/Challenger + experience_telemetry.jsonl）
│   └── mind-palace/                   # 脱敏经验与参数化 MechanismTemplate 卡片库（含同资产 ACL、TTL 与撤销位）
├── runtime/
│   └── browsers/chromium-bundled/     # Zero-Keyring 物理隔离的 Holmes Chromium 浏览器运行时
└── case-<id>/
    ├── .lock                          # 跨线程/跨调用 flock 排他/共享文件锁
    ├── events.jsonl                   # 唯一事实权威：BLAKE3 前后哈希链接的追加写事件账本
    ├── leases.json                    # 旁路原子持久化的 Worker 租约续期心跳（防双抢锁且零账本噪音）
    ├── artifacts/<2-char>/<blake3>    # 不可变内容寻址证据池（双侧 http+json 报文、命令输出、谱系胶囊、OOB 回连快照）
    ├── recon_archive/journal.jsonl    # 结构化侦察事实全量冷归档
    ├── logs/
    │   ├── trace.jsonl                # 原子追加的运行遥测（前缀缓存命中、工具耗时、GraphReactor 边触发轨迹）
    │   ├── graph_cursors.json         # GraphReactor 持久化成功水位线（仅在下游事务实际提交后推进）
    │   └── projection_index.sqlite    # 案件级可重建 SQLite 二级查询索引（带 (revision, head_hash) 原子水位）
    └── workspace/                     # 案件路径监禁沙箱工作区
        ├── RECON_STATE.md             # 有界结构化侦察物化热视图（<= 11.5 KB）
        ├── auth_profiles.json         # 受控多角色凭证保险箱（Origin 钉扎 + origin_session_peers 同案互信）
        ├── tools/                     # 内置辅助库（holmes_http.py / 主世界 hooks/*）与现场结晶脚本
        └── intents/<intent_id>/       # Worker 意图私有沙箱目录与交接简报
```

### 2.2 BLAKE3 哈希链、增量尾重放与确定性状态折叠
写入 `events.jsonl` 的每条 `LedgerEntry` 均绑定前序哈希与规范化序列化摘要：
$$\text{hash}_n = \text{BLAKE3}\bigl(\text{revision}_n \parallel \text{timestamp\_ms}_n \parallel \text{prev\_hash}_{n-1} \parallel \text{actor} \parallel \text{actor\_id} \parallel \text{canonical\_json}(\text{event})\bigr)$$

- **防篡改与原子截断回滚**：加载时逐条校验序号连续性与哈希链完整性，异常账本自动 Fail-Closed 隔离；追加写发生 I/O 异常时自动 `set_len(prior_len)` 截断回滚并清空内存快照。
- **增量尾重放缓存（`cache.rs`）**：内存维护 `(file_len, head_hash) -> Arc<CaseState>`，前缀匹配时仅增量折叠新增尾部字节，并通过 `watch::Receiver<u64>` 事件通道零轮询驱动 `GraphReactor`。
- **一等 `Attempt`、`WirePlanExecution` 与 `AttemptSettlementCommitted` 原子栅栏**：
  - 每次 Worker 或 Verifier 执行均登记一等 `Attempt` 实体，运行时通过任务级上下文自动将不可伪造的 `attempt_id` 注入全部原生 HTTP、声明式 `WirePlanExecution`、透明代理抓包、浏览器 CDP 流量与候选发现；
  - `WirePlanExecution` 显式持久化 `Running / Completed / PartiallyExecuted / OutcomeUnknown` 生命周期，对含非幂等写操作的未决步骤实施恢复期零盲目重放保护；
  - 意图结算统一通过 `CaseStore::commit_attempt_settlement_cas` 写入单条 `Event::AttemptSettlementCommitted`，原子提交意图终态、覆盖跃迁、证据链接与派生缝隙，租约失锁时保证零半成品状态污染。
- **异构协议提取器与动态业务信封（`OriginProtocolExtractors`）**：支持绑定真实线上 `http+json` 物理锚点报文标定动作提取规则（Header / Query / JSON Pointer）与业务状态码指针；原生 HTTP、透明代理与浏览器 CDP 共享同一入账流水线，单端点动作向量享有独立 `256` 槽位配额与 `"op:__overflow__"` 溢出统计，且 `is_role_outcome_business_2xx` 基于最新标定动态现算业务成功或软拒绝。
- **零明文秘密数据流图与二层按需状态图**：`ParameterDataflowGraph` 在线折叠业务实体 ID、租户边界键、CSRF 铸造源、工作流句柄与 JSON 请求/响应差集（批量赋值候选字段），敏感凭据仅记录 `SecretMaterialRef` 指纹；当检测到 `WorkflowHandle` 流转或显式业务不变量时，按需激活二层 `WorkflowStateGraph`，常规无状态端点维持常数级五维键开销。
- **常驻增量 `ProjectionSqliteIndex` 与跨案 `EstateGraphStore v2`**：`ProjectionSqliteIndex` 对所有独立或项目案件常驻增量维护 `attempts / executions / endpoints / evidence_links / findings / hypotheses` 六表查询索引；`EstateGraphStore` 按 `program_id`（含 `solo-<case_id>` 硬隔离）维护跨案资产节点、技术栈指纹（`TechnologyFingerprint`）、认证机制（`AuthMechanism`）与跨源信任边，两者均保持可从 `events.jsonl` 100% 重建。

---

## 3. 事件驱动反应式图引擎（`GraphReactor`）与可观测 VoI 调度

### 3.1 `GraphReactor` 声明式触发拓扑（`E0`–`E8` · 含 `E2.5` 与 `E7.5`）
`crates/holmes-agent/src/graph/` 以单一 `tokio::task::JoinSet` 托管所有并发节点，调度决策由 `CaseState` 与持久化成功水位 `GraphCursors` 上的纯函数谓词驱动：

| 触发边 | 触发谓词与核心职责 | `MissionMode` 作用域 |
| :--- | :--- | :--- |
| **`E0` (`OriginBaselineSeed`)** | 为未测绘授权靶标播下快速侦察种子，并清扫命中操作员硬禁令的排队意图 | `Autonomous` 播种子+清禁令；`Directed / Solo` 仅清禁令 |
| **`E1` (`LeadCheckpointWakeup`)** | 前沿队列排空且出现新能力突破、新验证漏洞或鉴权阻塞墙时，唤醒 `Lead` 汇报阶段态势与搁置方向 | `Autonomous` / `Directed` |
| **`E2` (`WorkerIntentClaim`)** | 按 VoI 密度动态分配 `{Recon, ExploitAndChain, Verify}` 槽位，以原子 CAS 认领最高价值就绪 `Intent` | `Autonomous` / `Directed`（`Solo` 关闭并发池） |
| **`E2.5` (`StreamingMicroCritic`)** | 高价值写接口或鉴权面申报 `Narrowed` 时，在折叠门禁等价类前执行确定性对称核验与窄上下文流式微反证，超时自动回收 | `Autonomous` / `Directed` |
| **`E3` (`PendingVerification`)** | 候选漏洞入账、规约修补、`PersistentOobDaemon` 异步回连唤醒或 `AsyncStatePoll` 退避轮询到期时，在隔离信号量池中执行 Tier 1 重放与 Tier 2 `BlindJudge` | 全模式开启 |
| **`E4` (`UrgentMicroCurator`)** | 候选被标为 `NeedsRepair` 或同源累积 $\ge 3$ 条未归并候选时，按单发现级乐观 CAS 锁在 VIP 通道并行触发微编审 | 全模式开启（受 `auto_curator` 控制） |
| **`E5` (`StrategistSchedule`)** | 覆盖侦察完成后的 `500ms` 合并扇出、常规覆盖缺口排期及低产出前夕的元认知换道（`metacognitive_pivot`） | 仅 `Autonomous` |
| **`E6` (`DrainAutoCurator`)** | 活跃节点空闲且存在新漏洞时，执行全案“一处修复准则”同根因归并 | 全模式开启 |
| **`E7` (`ProjectionDeltaSync`)** | 账本推进后异步增量同步案件 `ProjectionSqliteIndex` 与跨案 `EstateGraphStore` | 全模式开启 |
| **`E7.5` (`EstateChainSynthesizer`)** | 新验证 `CapabilityContract` 或根因投影入图谱后，流式遍历跨源信任边与 `MindPalace` `MechanismTemplate`，自动合成跨源 `Chain` 与变体回归 `Verify` 意图 | `Autonomous` / `Directed` |
| **`E8` (`CompletionGate`)** | 活跃节点、验证器与审批排空后，基于 `evaluate_surface_coverage_level`、`deep_required` 假设闭环与异步 OOB 状态执行完测审计与反证收尾 | `Autonomous`（全范围审计）/ `Directed`（聚焦目标审计） |

### 3.2 宏观战术分带、强类型能力前提与可观测 VoI 调度器
1. **强类型合取前提超图（`CapabilityContract` & `PrerequisiteSet`）**：
   - 能力原语以结构化 `(family, target_scope, attributes, material_ref, verified, credential_epoch, expires_at_ms)` 建模；
   - `BlockedEdge` 豁免、`GapStatus::Open -> Bridged`（严格要求 `verified == true` 且未过期，自动派生高优 `int-autochain-*`）与 `IntentStatus::Parked -> Open` 统一采用合取谓词 `PrerequisiteSet.all_of.iter().all(...)`，支持经作用域受限的 `CrossOriginTrustEdge`（联邦 IdP、预签名存储、SSRF 可达集、共享认证边界）做受控单跳信任传导。
2. **6-Band 宏观护栏与分带内信息增益比（VoI）评分**：
   - 宏观分带保持确定性优先序（操作员/反证 P0 抢占 → 已验证能力自动链 → 侦察与能力解锁 → 核心业务越权/状态机/高危注入 → 配置卫生 → 尾声覆盖补盲）；
   - 分带内部按可观测价值与实测成本比排序：
     $$\text{VoI}(i) = \frac{P_{\text{inf}}(i) \cdot \Big(\alpha \Delta H_{\text{hyp}}(i) + \beta U_{\text{cov}}(i) + \gamma V_{\text{unlock}}(i) + \omega_{\text{phase}}(\tau_{\text{active}})\Big)}{\hat{C}_{\text{tok}}(i) + \lambda_{\text{lat}} \hat{C}_{\text{ms}}(i) + \lambda_{\text{rep}} R_{\text{lineage}}(i)}$$
     其中 $\Delta H_{\text{hyp}}(i)$ 度量活跃竞争假设集熵减潜力，$U_{\text{cov}}(i)$ 结合七级表面覆盖与二层 `WorkflowTransitionCoverage` 未测状态扰动边，$V_{\text{unlock}}(i)$ 度量下游阻塞链释放价值，$\hat{C}_{\text{tok}}(i)$ 为同门禁等价类与模型路由的滚动实测 Token 均值，$\tau_{\text{active}}$ 为剔除暂停时长的真实活跃耗时。

### 3.3 意图生命周期状态机
```mermaid
stateDiagram-v2
    [*] --> Open: Lead (P0>=400) / Strategist / E0 / E2.5 & Critic / E7.5 创建
    Open --> Claimed: E2 Worker 原子 CAS 认领 (leases.json 旁路续期)
    Open --> Pruned: 闭合假设自动剪枝 / 操作员硬禁令清扫 (受零接触种子保护)
    Open --> Merged: 语义重复归并至活跃主意图
    Claimed --> Completed: AttemptSettlementCommitted(ReconMapped | Broken | Narrowed)
    Claimed --> Parked: AttemptSettlementCommitted(GateBlocked) 绑定 PrerequisiteSet Gap
    Claimed --> Claimed: 同热槽位 T1 -> T2 原位模型路由跃迁 (持久化 LineageCapsule)
    Claimed --> Open: 瞬态阻塞重试 (<2 次) 或必要冷重排
    Claimed --> Exhausted: 持久 Opaque (达上限转 DeferredDirection) 或 T2 预算耗尽
    Parked --> Open: 已验证未过期 CapabilityContract 满足全部 all_of 前提 0ms 唤醒
```

---

## 4. 第一道门禁：范围、风险与防泄密控制（Risk Gate #1 · `holmes-runtime`）

一切外部网络与宿主机副作用操作均经由 `RuntimeBroker` 统一门控：

1. **强类型 Scope 归一化与 DNS 防重绑**
   - 精确校验八类授权资产范围（含 IP 段最小 CIDR 集合展开与 `exclude_hosts` 排除规则）；
   - 目标发包前强制解析并核验 IP，凡指向未显式授权的回环 `127.0.0.0/8`、云元数据 `169.254.169.254` 或 RFC1918/IPv6 私网地址一律零发包阻断。
2. **`ActionClass` 分级风险审批（`ApprovalHub`）**
   - 按 `LocalAnalysis / NetworkRead / NetworkWrite / CredentialUse / ExploitDelivery / DestructiveOp / OutOfScopeEgress` 分级裁决；需人工确认的动作挂起当前任务并通过 SSE 推送实时审批条，支持单次放行与 `METHOD https://host/prefix*` 模式授权。
3. **操作员硬禁令（`BoundaryPolicy.deny_rules`）与业务安全护栏**
   - 路径匹配前统一完成百分号解码、点段归一化与重复斜杠折叠，在原生 HTTP、声明式工作流、CDP 浏览器、透明代理及命令预检处先于 Scope 拦截包括 `Verifier` 在内的全部角色；
   - 内置真实手机号短信/OTP 防轰炸限流器与沙箱逐级 `symlink_metadata` 防符号链接逃逸校验。
4. **信任边界感知的情报防泄密守卫与宿主机代码执行机械门禁**
   - **共源零泄密扫描与同源交互分流**：复用内核统一脱敏词典，对 `web_search` 与 `web_fetch` 出站第三方查询全量扫描授权域名、已发现子域、IP/CIDR（含等价 IPv6 形态）、组织名、项目标识与凭据片段；对未摄入外部情报（`!has_ingested_external_intel`）且发往已授权 Scope 源站且零跨域字面量的浏览器 DOM 交互，区分不透明保险箱秘密（`vault_credential`，前置拦截）与线上靶标自签发业务令牌（由底层 `EgressProxy` 在套接字层守卫 Scope），消除现代 SPA 路由与表单交互误报；
   - **公网 IP 钉扎直连**：`web_fetch` 强制绕过业务代理直连已核验的公网 IP 并限制受控白名单技术源；
   - **摄入后执行封锁**：案件一旦摄入外部网络情报（`has_ingested_external_intel == true`），在未启用容器隔离且无操作员显式风险签署前，非操作员调用 `shell_exec`、`crystallize_tool`、`run_global_operator` 与 `CommandPoC` 均被机械阻断，杜绝投毒 PoC 在宿主机执行。
5. **透明出站代理安全边界（如实声明）**
   - `EgressProxy` 拒绝对明文 `http://` 目标发起 `CONNECT`，并对所有 `CONNECT` 隧道校验首字节 TLS `ClientHello (0x16)` 防明文协议走私；`HTTPS CONNECT` 隧道强制执行主机级 Scope、私网阻断与整站 `/*` 禁令，隧道内加密子路径禁令由原生 HTTP 引擎、命令预检与 `holmes_http.py` 协同执行；
   - 沙箱内绕过代理环境变量的裸 socket 以及浏览器渲染目标页面时前端脚本自发请求的三方静态子资源位于 `EgressProxy` 拦截面之外。

---

## 5. 第二道门禁：双层混合正向验证（Truth Gate #2 · `Verifier` & `BlindJudge`）

> **`Verified` 代表候选漏洞附带的复现规约已在干净上下文中通过独立线缆重放、正负对照差分与去叙事语义盲审；最终业务风险定级由人类研究员 `Sign` 确认。**

```mermaid
flowchart LR
    P["Worker 调用 propose_finding"] --> Hot["热态无副作用 Tier-1 预检 (<=2s)\n(记录 finding_preflight_receipts, 零污染正式回执)"]
    Hot -- "预检发现步骤/头缺失" --> Diag["返回 PreflightRepairDiagnostic\nWorker 当轮热态自修"]
    Hot -- "写入 Candidate" --> T1["E3 隔离信号量池 Tier 1 Verifier\n(HttpReplay / HttpSequence / HttpRace / AsyncOob / Command / Browser / Static / Crash)"]
    T1 --> Gate{"线缆断言 + Gate A 错误码差分\n+ Gate B 同形随机哨兵对照?"}
    Gate -- "401/凭据过期" --> Rot["OriginSessionBus / Vault 凭据轮换\n全失效记 Inconclusive"]
    Gate -- "需语义裁决" --> T2["独立信号量 Tier 2 BlindJudge\n(物理剥离标题与叙事, 仅审脱敏身份锚点与线缆报文)"]
    Gate -- "确定性通过" --> Ver["晋升 Verified (绑定 canonical_claim_hash)"]
    T2 -- "tier1_passed 且语义成立" --> Ver
    T2 -- "!tier1_passed 但原始报文含真实信号" --> Repair["判 NeedsRepair -> E4 单发现 CAS 锁并行修补规约"]
    T2 -- "诱饵/转义回显/自回显" --> Fals["判 Falsified (拦截误报)"]
    Ver --> Sign["操作员签字 Sign -> 脱敏提炼 MechanismTemplate 入 Mind Palace"]
```

- **热态无副作用预检与正式验证隔离**：`propose_finding` 在工具内利用 `OriginSessionBus` / `Vault` 认证上下文对只读请求、负对照或只读序列执行 `2s` 快速预检（非幂等写操作自动跳过重复触发），预检诊断独立写入 `Event::FindingPreflightRecorded`（`CaseState.finding_preflight_receipts`），既保留 `Candidate` 草案不丢失，又保证正式 `Finding.verifications` 100% 出自干净 `E3` 验证器。
- **冻结实体与可刷新瞬态令牌编译（`compile_frozen_verification_spec`）**：从 `WirePlanExecution` 或 `DifferentialExperiment` 直接编译验证规约时，自动冻结跨角色靶标实体 ID，同时保留前置动态 CSRF / Nonce 获取步骤，确保干净上下文独立重放稳定自包含。
- **多域重放与原生单包竞态/长延迟异步验证**：
  - `HttpSequence` 支持统一跨步变量代数（`{{step0.var}}` 方言规范化）与**全步 Scope 包含 + 效应/见证步目标锚定**（允许合法的前端端口提取至后端 API 利用序列，同时禁止将 `finding.target` 伪锚定在纯前置准备步上）；
  - `HttpRace`（`ConcurrencyCohort` + `raw_race_transport`）在 `allow_http_race` 策略授权与 IP 钉扎保护下原生实现 **RFC 9113 `H2SinglePacket`**（单 TLS/TCP 连接预置 `HEADERS` 与 `len-1` 字节 `DATA`，并在单次 `write_all` 系统调用内齐射全部流末字节 `DATA(END_STREAM=1)`；对仅支持 HTTP/1.1 的靶标自动透明降级为多连接末字节栅栏 `H1LastByte`），支持有界多轮重试（`repeat <= 5`）与强制 `verify_steps` 持久态读回断言；
  - `AsyncOob`（`PersistentOobDaemon`）与 **`AsyncStatePoll`（单次触发 + 反应器托管退避轮询）**协同支撑跨小时异步二阶漏洞：`AsyncStatePoll` 严格仅执行一次非幂等 `trigger_steps` 并将提取变量冻结至 `PendingAsyncOob` 回执，立即释放 Worker 槽位，随后由 `GraphReactor` 按 `poll_intervals_secs` 定时唤醒 `E3` 执行只读 `GET/HEAD` `witness_steps` 直至命中或超时收敛 `Inconclusive`。
- **机制解耦的 `canonical_claim_hash` 与同机制编审保真**：验证回执绑定 `(target, claim_kind, claim, verification)` 的规范化哈希（冷重放双哈希向后兼容历史账本）；`Curator` 在同机制兼容分类间精细化重标（如 `WebApi <-> SensitiveDataExposure`）自动保留 `Verified` 状态，而跨机制类别跳变（如 `SensitiveDataExposure -> RemoteCodeExecution`）或改动目标/规约则强制退回 `Candidate` 重新验证；`BlindJudge` 物理剥离主观描述，且当 `!tier1_passed` 时最高仅可判 `NeedsRepair`。
- **一处修复准则（`FindingGranularity`）**：按 `EndpointLogic`、`NamespacePolicy`（`ns://`）、`OriginConfig`（`origin://`）与 `SharedAsset`（`asset://`）四级规范化 `root_cause_key` 自动聚合多实例，消除同源配置重复拆单。

---

## 6. 第三道门禁：原子预结算、流式微反证与诚实完测审计（Truth Gate #3）

为根除“请求未进业务即草率报安全（False Narrowed）”的假阴性漏报，内核在意图结案与全案完测两个切面建立对称负向反证门禁：

### 6.1 `0-Token` 机械预结算与 `Narrowed` 反证不变量
1. **无逃逸原子提交**：关闭 `upsert_intent` 直接写终态通道；`Active` 阶段结束后优先由内核扫描 `AttemptWireReceipt` 对明确机械结论（已报候选漏洞、鉴权门禁阻塞、侦察采样完成、无主外围 `403/422`）执行 `0-Token` `AttemptSettlementCommitted` 原子提交。
2. **无主外围拒绝的诚实分类（`MissingOwnerControl`）**：当端点返回 `401 / 403 / 422` 但案卷内尚无该路由的 `2xx` Owner 正向基线时，内核将其如实标定为 `Opaque(MissingOwnerControl)` 与 `CoverageEvidenceLevel::Inconclusive`，既拒绝伪造 `Narrowed`，又避免误标为协议方言故障阻断正常审计。
3. **`Narrowed`（业务防线有效）核心反证约束**：
   - 全部 `guard_evidence_hashes` 必须对应本案真实 `on_wire` 线缆报文；
   - 严禁将外层 `401`、登录重定向、`WAF/429`、伪 `200`、`5xx` 或未配对的 HTTP `200` 业务拒绝信封充当业务权限防线；
   - 越权类 `Narrowed` 必须绑定同路径模板（或二层 `WorkflowStateGraph` 注册的跨端点 `mutation_op -> readback_op` 因果对）的 `2xx` Owner 正向基线，并核验请求头与 JSON 骨架对称性；
   - 写操作凭 `2xx` 响应宣称“修改未生效”时，必须绑定 `readback_artifact_hash` 持久态读回报文。

### 6.2 流式 `E2.5` 微反证与 `E8` 四态诚实收敛
1. **折叠前流式 `E2.5` 微反证**：高价值面提交 `Narrowed` 后先进入 `PendingMicroCritic` 状态（暂不折减同族路由调度优先级），由 `E2.5` 即时核验控制组对称性与响应信封；若发现缺头或掩蔽破绽，当场推翻并发射 `attempt_false_narrowed` 遥测，在会话槽位仍温热时派生有界复核意图 `int-e25-reprobe-*`。
2. **`E8` 单一覆盖权威审计与四态相位（`CaseExecutionPhase`）**：
   - 统一依据 `CaseState::evaluate_surface_coverage_level`（七级覆盖阶梯）与二层 `WorkflowTransitionCoverage` 审计收敛度，并强制要求全部 `deep_required == true` 的核心研究假设已收敛至 `Supported | Refuted | DeadEnd`；
   - 若存在未过期的 `PendingAsyncOob` 回执（且未开启风险豁免），案件静默驻留 **`WaitingAsyncOob`** 并注册精确到期定时器；
   - 若存在外部鉴权墙、持久 `Opaque` 阻塞面或已超时异步回连（`PendingAsyncOob { expired: true }`），诚实收敛至 **`NeedsOperatorReview`** 并列出未决清单；唯有覆盖、假设与反证全部闭环时才标记 **`Completed`**。

---

## 7. 三层受控自演进与双重稳健 `Champion/Challenger` 门禁

1. **哈希链审计进化仓（`PlatformEvolutionStore`）**：统一托管只读全局算子提名（Python AST / Bash 静态安全审计 + 强制人工审批）、版本化 `TacticalPlaybookSpec` 与有界 `EvolutionTuning`，所有变更追加写入 BLAKE3 哈希链 `audit.jsonl`；案件运行期绑定不可变快照 `Arc<EvolutionSnapshot>`。
2. **参数化机制模板（`MechanismTemplate`）与跨案链合成**：经操作员 `Sign` 确认的漏洞在脱敏沉淀入 `Mind Palace` 时同步提取结构化协议提取器特征、跨端点不变量类型与参数化 `WirePlanSpec` 骨架，供 `E7.5 EstateChainSynthesizer` 在同构资产上自动触发变体回归核验。
3. **`AttemptLifecycleJoiner` 双重稳健 LCB Bandit 路由、`SoftQuarantine` 与 `Champion/Challenger` 门禁**：
   - 实时路径（`!is_replay`）按 `(case_id, attempt_id, asset_id)` 折叠完整生命周期遥测，未挂载卡片的尝试显式记入 `__baseline_unexposed__` 空白对照组；
   - 进化仓维护 `PlaybookBanditSnapshot`，按表面难度分层计算双重稳健（Doubly-Robust）净效用增益及经 $1.25\times$ 案内 SUTVA 标准误膨胀修正的 **`case_id` 聚类置信下界 $\text{LCB}_{95\%}$**：样本跨越成熟门限后自动以实证 $\text{LCB}_{95\%}$ 接管静态词法优先级（保留 $10\%$ 确定性哈希探索抽样与操作员 `operator_pinned` 强制挂载免疫通道），并对跨 $\ge 6$ 个案件、$\ge 20$ 次挂载仍满足 $\text{UCB}_{95\%} < 0$ 的高噪卡片自动执行旁路 `SoftQuarantine`（记录 `audit.jsonl`，不篡改磁盘原始卡片摘要）；
   - `EvolutionManifest` 支持 `champion_generation` 与影子 `challenger_generation` 按案件哈希确定性分流（$\epsilon = 0.15$），任何 `Challenger` 晋升默认策略必须同时满足聚类置信下界为正、`enterprise-v3` 标尺零退化及操作员显式审批签字。
