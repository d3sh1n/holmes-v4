# Holmes 认知模型与证据数据面架构设计（Cognitive Model & Evidence Data-Plane Architecture）

> 架构版本：`v4.6`
> 适用范围：`crates/holmes-kernel` · `crates/holmes-runtime` · `crates/holmes-agent` · `crates/holmes-server`
> 关联文档：[项目设想与架构蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器设计](AGENT_AND_BROWSER_DESIGN.md) · [声明式工作流与价值调度设计](WORKFLOW_ARCHITECTURE_NEXT_GEN.md) · [工程规范与验收矩阵](COLLABORATION_PLAN.md)

---

## 1. 核心设计思想：研究推理、任务调度、单次执行与覆盖收敛的正交分层

深度安全研究系统的长期记忆是一张**可回放、可精确归属、可证伪且可计算覆盖度的结构化证据图**。为了让系统在保持广度侦察轻量化的同时支撑复杂业务逻辑的深度科学推演，Holmes 将认知推理与执行控制划分为四个正交层次：

| 核心抽象 | 架构职责边界 | 激活与生成机制 |
| :--- | :--- | :--- |
| **`Hypothesis`（研究假设）** | 管理深度推理：显式定义待验证漏洞机制、竞争解释集合、预期线缆观测与证伪条件。 | 深度逻辑/越权/状态机任务显式建模；普通广度侦察保持零仪式。 |
| **`Intent`（任务意图）** | 管理队列调度：承载前置能力依赖、优先级分带、租约所有权、并发互斥与恢复生命周期。 | 由规划节点、反证审计器或确定性图谱合成器创建。 |
| **`Attempt`（执行纪元）** | 管理单次执行事实：将单次运行的模型路由、上下文哈希、工具调用、线缆观测、谱系胶囊、Token 成本与最终裁决全部锚定在唯一 `attempt_id` 上。 | 每次 Worker 或 Verifier 启动时由运行时自动创建并强制注入。 |
| **`Coverage`（证据覆盖阶梯）** | 管理完测收敛：以 `Surface × Operation × Role × Vector × Risk × State` 上的七级证据阶梯衡量真实安全评估深度。 | 由事件账本纯函数折叠与原子结算自动推进。 |

这一分层遵循两条核心工程原则：
1. **事实自动留痕、推理按需深入**：`Attempt`、`ExecutionRecord`、`EndpointObservation` 与基础 `EvidenceLink` 完全由 `RuntimeBroker` 在线缆收发阶段自动生成，普通探测无需手工创建认知元数据；唯有进入深度机制区分时才启用 `Hypothesis` 与 `DifferentialExperiment`。
2. **工作队列完结与安全排除严格分离**：`Intent` 的终态仅代表某项调度任务结束；某个攻击面是否真正完成评估或排除风险，严格取决于 `CoverageEvidenceLevel` 与核心研究假设的证据闭环。

---

## 2. 认知与证据关系图领域模型

研究链负责定义目标机制与对照实验，执行链负责记录真实发生的线缆交互，证据链负责建立原始报文与研究结论之间的支持或反驳关系：

```mermaid
flowchart LR
    G["Goal (研究目标与授权意图)"] -->|"分解"| H["Hypothesis (候选机制 · 竞争解释 · 证伪条件)"]
    H -->|"构造受控对照"| E["DifferentialExperiment (基线臂 · 单变量扰动 · 读回臂)"]
    E -->|"排期派发"| I["Intent (依赖 · 租约 · 并发所有权)"]
    I -->|"派生执行纪元"| A["Attempt (唯一 attempt_id · 预算 · 模型快照)"]
    A -->|"运行时强制归属"| X["ExecutionRecord + EndpointObservation"]
    X -->|"内容寻址固化"| V["Artifact (BLAKE3) + EvidenceLink (关系角色)"]
    V -->|"证据背书与门禁核验"| R["SettlementVerdict / Verified Finding"]

    P["CapabilityContract ⇄ Gap (强类型能力与前置缺口)"] -.->|"阻塞或 0ms 唤醒"| I
    C["CoverageEvidenceLevel (七级表面与状态覆盖)"] -.->|"驱动完测收敛"| R
```

### 领域实体契约表

| 实体 | 核心语义 | 事实权威与写入主体 |
| :--- | :--- | :--- |
| `Goal` | 定义评估目标与业务焦点，`created_by_role` 区分操作员/主控指令与常规规划目标。 | `Operator / Lead / Strategist` |
| `Hypothesis` | 描述候选缺陷机制、竞争解释、预期观察及证伪条件；标记 `deep_required` 的核心假设构成结案硬门禁。 | `Lead / Strategist / Worker` |
| `DifferentialExperiment` | 声明共享前置步骤、正向基线臂、单变量扰动与跨端点读回断言，在构造期保证请求头与报文骨架对称。 | `Worker / RuntimeBroker` |
| `Intent` | 后台调度与租约单元，维护 DAG 依赖、能力前提集合 `PrerequisiteSet` 与粘性分支亲和性。 | `Planner / Kernel / GraphReactor` |
| `Attempt` | 单次执行纪元，隔离同一 `Intent` 在多次重试或 `T1 -> T2` 跃迁之间的工具轨迹、成本与证据。 | `GraphReactor / RuntimeBroker` |
| `ExecutionRecord` | 单次工具或子工作流调用的真实参数、起止时间戳、退出状态与关联产物哈希。 | `RuntimeBroker` |
| `EndpointObservation` | 从真实收发报文中提取的结构化协议事实（路径模板、方法、动作向量、角色、请求头/体键集合、业务信封码）。 | `RuntimeBroker / Deterministic Fold` |
| `Artifact` | 存储在 `artifacts/<2-char>/<blake3>` 中的不可变双侧 `http+json` 原始报文、命令输出或谱系胶囊。 | `CaseStore` |
| `EvidenceLink` | 将具体 `Artifact` 以明确实验角色链接至 `Hypothesis`、`Finding`、`CoverageCell` 或 `Primitive`。 | `RuntimeBroker / Verifier / Settlement` |
| `Coverage` | 每个风险表面与业务状态迁移边当前达到的最高实证等级。 | `CaseState` 纯函数折叠 |

---

## 3. 一等 `Attempt` 执行纪元、强制归属与原子栅栏结算

### 3.1 `Attempt` 结构与执行状态机

```rust
pub struct Attempt {
    pub id: String,                          // 运行时生成，写入账本后不可变
    pub intent_id: String,
    pub hypothesis_id: Option<String>,
    pub parent_attempt_id: Option<String>,   // 串联重试或同槽位 T1 -> T2 升阶谱系
    pub worker_id: String,

    pub model_route: String,
    pub provider_id: Option<String>,
    pub prompt_snapshot_hash: Option<String>,
    pub tool_snapshot_hash: Option<String>,

    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub status: AttemptStatus,

    pub turn_budget: u32,
    pub token_budget: Option<u64>,
    pub tokens_used: TokenUsage,
    pub tool_call_count: u32,

    pub lineage_capsule_hash: Option<String>,
    pub outcome: Option<AttemptOutcome>,
    pub updated_at_revision: u64,
}
```

`AttemptStatus` 生命周期严格描述执行过程本身：
$$\texttt{Scheduled} \longrightarrow \texttt{Claimed} \longrightarrow \texttt{Running} \longrightarrow \texttt{Settling} \longrightarrow \texttt{Succeeded} \mid \texttt{Failed} \mid \texttt{Aborted} \mid \texttt{OutcomeUnknown}$$

### 3.2 运行时不可伪造归属与历史账本兼容
1. **任务级上下文强制注入**：`RuntimeBroker` 通过 `tokio::task_local!` 维护当前活跃 `attempt_id`，所有原生 HTTP 请求、声明式 `WirePlanExecution`、透明代理 `EgressProxy` 抓包、原生 CDP 浏览器排水与漏洞提报均由运行时自动盖上真实 `attempt_id`，模型参数无法覆盖或伪造归属。
2. **精确谱系胶囊聚合**：`LineageCapsule` 直接通过 `executions_by_attempt` 提取当次 `Attempt` 产出的工具轨迹与关键工件，彻底隔绝同一 `Intent` 前序失败尝试的噪音。
3. **只读向后兼容重放**：重放早期不含显式 `Attempt` 事件的历史账本时，状态折叠器按确定性规则合成只读视图 `legacy-attempt-<intent>-<seq>` 并显式标注 `AttributionConfidence::Inferred`，保持零历史改写与零精确度伪造。

### 3.3 `AttemptSettlementCommitted` 原子栅栏事务与崩溃恢复
- **单事件原子提交**：结案阶段产生的所有状态变更——包括 `Intent` 终态跃迁、`Coverage` 风险格更新、结构化 `EvidenceLink`、新增异常线索以及 `open_seams` 派生子意图——全部封装在单条 `Event::AttemptSettlementCommitted` 事件中，由 `CaseStore::commit_attempt_settlement_cas` 在排他锁下同时核验租约持有者与 `active_attempt_id` 栅栏令牌。一旦租约过期被其他节点接管，整个提交原子中止，杜绝“覆盖账本已改写但任务状态未提交”的半事务状态。
- **`OutcomeUnknown` 崩溃诚实恢复**：进程异常中断重启时，`recover_orphaned_attempts_started_before` 将所有跨重启遗留的非终态 `Attempt` 与 `WirePlanExecution` 统一收敛为不可覆盖的 `OutcomeUnknown`，禁止对已完成发包但未落盘回执的非幂等写操作盲目自动重放。

---

## 4. 结构化 `EvidenceLink`、深度 `Hypothesis` 背书与主张哈希绑定

### 4.1 证据关系角色（`EvidenceLink`）
原始哈希集合仅说明“存在某份报文”，`EvidenceLink` 则精确刻画报文在对照实验中的语义角色：

```rust
pub struct EvidenceLink {
    pub attempt_id: String,
    pub execution_id: String,
    pub artifact_hash: String,
    pub relation: EvidenceRelation, // OwnerBaseline | Attacker | Anonymous | Attack
                                    // | NegativeControl | Readback | Supporting | Contradicting
    pub subject: EvidenceSubject,   // Hypothesis | Finding | CoverageCell | Primitive
    pub note: Option<String>,
}
```

`auth_diff_probe`、`run_differential_experiment`、Tier 1 验证器与原子结算器均自动提取并绑定上述关系边。

### 4.2 深度假设单调护栏与证据背书校验
- `Hypothesis.deep_required` 实施**单调只增不减**保护：一旦某项核心业务假设被标记为深度必测，后续任何更新均不可将其降级为可选以绕过完测审计；
- 当任何主体试图将 `HypothesisStatus` 推进至 `Supported` 或 `Refuted` 时，内核 `validate_evidence_backing` 强制核验其名下是否存在对应的真实 `Supporting` 或 `Contradicting / NegativeControl` 线缆证据边，杜绝纯文本主观宣称。

### 4.3 机制解耦的 `Finding` 主张规范化哈希（`canonical_claim_hash`）
每条 `Finding` 基于 `(target, claim_kind, claim, verification)` 计算确定性 `canonical_claim_hash`（并在冷重放中双哈希兼容历史含 `class` 回执），在独立验证通过时写入 `VerificationReceipt.claim_hash`。后续编审（`FindingCurated`）润色标题排版或在同机制兼容类别间精细化重标（`FindingClass::editorial_relabel_preserves_verification`，如 `WebApi <-> SensitiveDataExposure`）均完整保留 `Verified` 状态；一旦改动目标端点、主张性质、跨机制漏洞类别或复现规约，实时写入路径与账本重放路径一致将漏洞状态退回 `Candidate`，强制重新经过 Truth Gate #2 独立复验。

---

## 5. 七级证据覆盖阶梯与存储事实权分层

### 5.1 七级证据覆盖阶梯（`CoverageEvidenceLevel`）
内核严格区分“发出请求”、“进入业务层”、“形成有效对照”与“排除特定条件下的风险”，统一通过单一权威函数 `CaseState::evaluate_surface_coverage_level` 计算每个表面的实证等级：

| 覆盖等级 | 确定性判定语义 | 可否作为完测排除依据 |
| :--- | :--- | :---: |
| **`Discovered`** | 从前端 Bundle、SourceMap、灰盒源码或导入 HAR 中静态发现，尚无主动线缆探测。 | 否 |
| **`Requested`** | 已发出主动线缆请求，但被外层 `401/302/WAF/5xx` 拦截或尚未确认进入业务语义层。 | 否 |
| **`Reached`** | 响应经协议与动态业务信封判定已真实到达目标业务处理层，但缺少跨角色/跨状态对照。 | 否 |
| **`Differentiated`** | 正向基线（Owner）与扰动臂（Attacker / Anonymous / Canary / 状态扰动）已产生可区分的业务响应差分。 | 可支撑或反驳对应 `Hypothesis` |
| **`RuledOut`** | 在明确的 `(role, vector, state, risk_area)` 条件下具备对称正向对照与有效拦截/读回证据，且通过微反证核验。 | 仅对该受控条件成立 |
| **`Inconclusive`** | 遭遇持久 WAF、缺少 Owner 正向对照基线（`MissingOwnerControl`）、异步 OOB 超时或崩溃 `OutcomeUnknown`。 | 否（保留显式覆盖缺口） |
| **`NotApplicable`** | 具备结构化协议或架构依据证明该风险维度在当前表面不成立。 | 移出有效覆盖分母 |

### 5.2 存储分层与常驻增量 `ProjectionSqliteIndex`

| 存储层级 | 载体 | 事实权与一致性规则 |
| :--- | :--- | :--- |
| **唯一事实权威** | `events.jsonl`、`artifacts/<blake3>` | 追加写不可变历史；新增字段通过默认值兼容，损坏即 Fail-Closed 隔离。 |
| **确定性内存折叠态** | `CaseState`（含 `Attempt`、`Hypothesis`、覆盖图、数据流图、状态图） | `events.jsonl` 的纯函数折叠结果；冷重放与增量尾重放逐字节一致。 |
| **常驻可重建二级索引** | `projection_index.sqlite`、`estate.sqlite` | 记录原子 `(revision, head_hash)` 水位；写入异常不推进水位，删除文件后可由账本 100% 重建。 |
| **运行时协调状态** | `leases.json`、`graph_cursors.json` | 仅承载租约心跳与反应器已提交游标，与账本提交通过栅栏令牌对齐。 |
| **物化侦察视图** | `RECON_STATE.md`、`recon_archive/journal.jsonl` | 结构化 `CaseState.notes` 为事实源，Markdown 为 $\le 11.5\text{ KB}$ 有界热视图。 |

`ProjectionSqliteIndex` 对所有案件（含独立单点案件与项目下辖案件）常驻增量同步 `attempts`、`executions`、`endpoints`、`evidence_links`、`findings` 与 `hypotheses` 六张表，按 `(attempt_id, started_at, execution_id)`、`(hypothesis_id, relation, artifact_hash)` 与 `(origin, path_template, method, operation, vector, role)` 建立复合索引，为 `StallGuard`、完测审计与控制台检索提供亚毫秒级查询支撑。

---

## 6. 异构协议提取器与动态业务信封现算

针对单 URL 承载数十个业务动作的自定义 RPC 网关（如 `POST /api/gateway`）以及 HTTP `200` 软拒绝协议，内核在协议折叠层实施四项保真机制：

1. **物理锚点绑定的协议提取器（`OriginProtocolExtractors`）**
   ```rust
   pub enum OperationExtractorRule {
       Header { name: String },
       QueryParam { name: String },
       JsonPointer { pointer: String },
   }

   pub struct OriginProtocolExtractors {
       pub operation_extractors: Vec<OperationExtractorRule>, // <= 4 条有序提取规则
       pub code_pointer: Option<String>,                      // RFC 6901 响应业务状态码路径
   }
   ```
   - 严禁将 `authorization`、`cookie` 等认证凭据头设为动作提取键；限制 JSON Pointer 深度与规范化原子字符集；
   - 非操作员角色调用 `calibrate_origin_baseline` 提交提取器时，内核强制实读同源真实 `application/vnd.holmes.http+json` 产物报文作为物理锚点核验指针有效性；
   - 原生 HTTP、透明代理 `EgressProxy` 与原生 CDP 浏览器排水统一共用 `ingest_attributed_wire_exchanges` 提取管线，确保三通道产生完全一致的双侧 `http+json` 结构与 `op:*` 动作标识。
2. **动作命名空间保真与独立 `256` 槽位配额**
   - 精确保留 `op:rpc:*`、`op:act:*`、`op:hdr:*`、`op:gql:*` 命名空间；
   - 单方法下的 `op:*` 动作向量享有独立于普通查询参数的 **`256` 槽位配额**，超限动作统一汇入 `"op:__overflow__"` 溢出统计桶保留计数、状态分布与证据哈希，保证零静默丢弃。
3. **动态业务信封现算与历史软拒绝自动撤回**
   - `EndpointRoleOutcome` 持久化每次响应的原始 `last_business_code`、`last_content_type`、`last_envelope_deny_hint` 与物理判定，原生识别主流统一 `HTTP 200` 业务码信封（`code` / `errno` / `ret` / `retCode` / `4000..=5999` 拒绝段 / GraphQL `/errors/0/extensions/code` / `grpc_status`），并在 Tier-1 负对照回放中直接对比 `BusinessSuccess` 与 `BusinessDenied` 语义差分；
   - 结案校验、穿透深度与完测审计统一调用 `is_role_outcome_business_2xx` 结合最新 `origin_envelope_calibrations` 动态现算：一旦后续标定确认某业务码（如 `"ERR_AUTH_DENIED"`）属于业务层拒绝，早期误计为成功的 HTTP `200` 软拒绝记录立即自动从已认证角色集与覆盖结论中撤回。
4. **操作员受控的同案跨端口会话互信（`origin_session_peers`）**
   - 仅限操作员显式配置，受凭证保险箱 `allowed_origins`、案件授权 Scope 与聚焦目标三重校验保护；触发单点范围隔离（`/scope/isolate`）或范围收缩时自动裁剪越界互信对，严禁跨案隐式扩权。

---

## 7. 有界灰盒契约、持久化因果异步 OOB 与客户端栅栏协调并发竞态

### 7.1 有界闭合白名单灰盒发现器（`web_greybox`）
- **多源显式绑定防误投**：从线上公开 `.js.map` `sourcesContent` 或授权 `RepoPath` 提取静态路由契约；当案件存在多个 `WebOrigin` 时，本地仓库必须显式指定 `bound_web_origin`，未指定时仅生成离线 `repo:<id>` 摘要，绝不猜测绑定线上域名。
- **零线上事实污染与防注入**：灰盒提取项严格标记 `on_wire = false`、`signal = Discovered`、`provenance = greybox_sourcemap | greybox_repo`，跳过穿透深度折叠并在容量上限处优先让位于真实线缆观测；路径、动词、动作名与参数键强制通过闭合原子字符白名单，源码注释与自由字符串绝不进入共享提示词上下文；文件系统遍历强制执行逐级 `symlink_metadata + O_NOFOLLOW` 与文件数/字节数/耗时预算。
- **报告透明度**：最终报告显式披露 `raw_static_candidates_count`、`verified_static_candidates_count` 与 `unexamined_static_candidates_count`。

### 7.2 持久化因果异步带外引擎（`PersistentOobDaemon`）与单次触发状态轮询（`AsyncStatePoll`）
- **双通道长延迟二阶异步覆盖**：`PersistentOobDaemon` 覆盖带外 DNS/HTTP 回连场景；`VerificationSpec::AsyncStatePoll` 覆盖无外联通道的消息队列消费、后台定时批处理与异步审批生效场景——验证器严格仅执行一次非幂等 `trigger_steps`，将提取变量冻结入 `PendingAsyncOob` 回执产物并立即释放 Worker，再由 `GraphReactor` 按 `poll_intervals_secs` 退避唤醒 `E3` 轮询只读 `GET/HEAD` `witness_steps`。
- **四态异步证据语义**：严格区分等待回连/轮询（`PendingAsyncOob { expired: false }`）、超时未命中（`PendingAsyncOob { expired: true }` -> `Inconclusive`）、明确证伪（`Falsified`）与收到有效因果回连或状态见证后晋升 `Verified`。超时未命中绝不等同于漏洞不存在。
- **因果投递证明链与三层 `Anti-Self-Ping` 防自激**：
  1. 出站门禁层在 `RuntimeBroker`、`EgressProxy` 与浏览器通道全面封禁本机 OOB 监听端点；
  2. 对不含回环/容器靶标授权的案件自动过滤本机源 IP 杂讯；
  3. 最终因果锚点核验强制确认：回连 Token 与本案有效 Scope 内真实投递报文的 `oob_token` 完全一致、投递与回连双侧 `Artifact` 均存在且当前 `Finding` 的 `canonical_claim_hash` 未发生变更。
- **特权能力封锁与反应器托管唤醒**：可信回调入账受不可序列化的 `OobDaemonCapability`（通过可见性、静态 `clippy.toml` `disallowed-methods` 与 `#![forbid]` 三重封锁）保护；回调命中后向 `GraphReactor` 发送 `GraphCommand::WakeOobVerification`，统一经 `E3` 并发槽位与正式验证 `Attempt` 完成复核。当场上仅剩未过期异步回执时，`E8` 稳定驻留静默等待态 **`WaitingAsyncOob`** 并挂载精确到期唤醒定时器。

### 7.3 原生 RFC 9113 单包齐射与末字节栅栏并发竞态（`ConcurrencyCohort` & `raw_race_transport`）
- **原生 RFC 9113 `H2SinglePacket` 与自动 `H1LastByte` 降级**：在单一 ALPN `h2`（或明文 `h2c`）连接上预置全部并发流的 `HEADERS`（RFC 7541 HPACK）与前 `len - 1` 字节 `DATA` 帧，静默等待 `settle_ms` 后在**单块连续缓冲区与单次 `write_all` 系统调用**中一次性释放全部流的末字节 `DATA(END_STREAM=1)` 帧；若目标仅协商 `HTTP/1.1`，自动透明降级至同钉扎 IP 多连接末字节栅栏 `H1LastByte`，并如实记录 `negotiated_protocol`、`coalesced_final_record_bytes` 与 `client_dispatch_only: true` 物理遥测。
- **零默认副作用与有界多轮持久态核验**：受 `BoundaryPolicy.allow_http_race`（默认 `false`）门控；发包前强制核验目标 `SocketAddr` 钉扎或受控代理隧道（不满足即零发包 Fail-Closed）；连接预热阶段任一流异常立即整组取消；验证重放支持 `1..=5` 轮有界幂等试验（每轮独立重跑 `setup_steps`），且必须通过最终 `verify_steps` 持久态读回断言方可判定 `Verified`。

### 7.4 按需白盒代码图谱切片（`code_graph_query`）与异步覆盖率引导 Fuzzing（`manage_fuzz_campaign`）
- **有界神经符号代码图谱切片**：针对授权 `RepoPath` 构建带 BLAKE3 文件清单摘要缓存的增量符号索引（并自动融合工作区 `semgrep.sarif` / `codeql.sarif` 数据流边），提供 `call_chain_slice`、`source_to_sink_paths` 与 `sibling_guard_anomaly`（同路由模块兄弟处理器缺失租户/权限守卫异常检测），单次输出硬限 $\le 4\text{ KiB}$ 并包裹 `<untrusted_repo_slice>` 聚光灯防注入。
- **非阻塞后台 Fuzz 督导闭环**：针对授权 `BinaryFile` 在独立后台任务托管 `libfuzzer` 或独立进程文件/标准输入语料变异，覆盖率平台期自动写入 `CognitionNote` 引导模型注入高语义种子，命中致命信号或 Sanitizer 崩溃时按栈顶帧哈希去重并自动提报可由 `E3 Verifier` 独立重放的 `VerificationSpec::CrashTrace`。

---

## 8. 实时幂等经验遥测底座（`ExperienceTelemetryStore`）

为支撑跨案件战法与调优参数的科学评估，`ExperienceTelemetryStore` 在实时执行路径上建立按 `Attempt` 精确归属的观测记录：

1. **重放零副作用与幂等计费**：遥测仅在实时运行路径（`!is_replay`）追加写入 `platform/evolution/experience_telemetry.jsonl`，账本冷/热重放绝不产生重复计费；
2. **内容摘要版本化与空白对照组保留**：每个挂载战法或经验卡均按 `asset_id@content_digest` 记录精确版本与挂载倾向得分；未挂载任何战术资产的 `Attempt` 统一记入保留哨兵 `__baseline_unexposed__`，确保反事实基线完整；
3. **全生命周期关联与异步免误罚**：同一 `(case_id, attempt_id, asset_id)` 在意图结算（`attempt_settled`）、验证裁决（`finding_verified / falsified / pending_async`）、反证推翻（`attempt_false_narrowed`）与操作员签字（`finding_signed`）各阶段的事件由 `AttemptLifecycleJoiner` 折叠为单条生命周期样本，且处于 `PendingAsyncOob` 的未决项绝不施加误报惩罚。
