# Holmes 声明式线缆工作流、会话总线与价值调度架构设计

> 架构版本：`v4.6`
> 适用范围：`crates/holmes-kernel` · `crates/holmes-runtime` · `crates/holmes-agent` · `crates/holmes-server`
> 关联文档：[项目设想与架构蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器设计](AGENT_AND_BROWSER_DESIGN.md) · [认知模型与证据数据面设计](COGNITIVE_ARCHITECTURE_OPTIMIZATION.md) · [工程规范与验收矩阵](COLLABORATION_PLAN.md)

---

## 1. 核心架构目标与控制面流水线拓扑

在不可篡改的事件溯源账本与一等 `Attempt` / `EvidenceLink` 证据数据面之上，Holmes `v4.6` 的工作流与执行控制面（Workflow & Execution Control Plane）围绕四项核心设计目标构建：

1. **多步有状态交互单轮化**：将“获取 CSRF/Nonce → 铸造业务实体 → 推进生命周期状态 → 单变量扰动或尾步并发竞态 → 跨端点持久态读回”收敛为单次图灵不完备声明式 `WirePlanSpec` 调用，全程保持 `100% on_wire: true` 真实线缆可归属。
2. **验证、预结算与微反证热态化**：在 Worker 上下文与私有会话/浏览器槽位保持温热的生命周期内，完成无副作用 Tier-1 预检、明确结果 `0-Token` 机械预结算、`open_seams` 热槽位交接以及门禁折叠前的流式 `E2.5` 微反证。
3. **参数流、会话状态与前缀缓存结构化**：以在线事件折叠的零明文秘密 `ParameterDataflowGraph`、打通 HTTP/Vault/CDP 三界的双向 `OriginSessionBus` 以及内容寻址双段前缀 `ContextCompiler`，消除无效翻找产物轮次与同源前缀缓存失效。
4. **状态覆盖、预算分配与自演进可证伪化**：用按需激活的二层 `WorkflowStateGraph` 支撑跨端点“写 A 读 B”状态不变量验证，用可观测信息增益（VoI）与线缆接地 `PortfolioBudgetController` 动态调配算力，并用按案件聚类的双重稳健估计与 `Champion/Challenger` 人工审批门禁守卫平台自演进。

```mermaid
flowchart TD
    subgraph Cognition["认知建模与价值调度层 (holmes-kernel)"]
        H["Hypothesis (竞争机制 · 证伪条件)"] --> DE["DifferentialExperiment (对称对照实验契约)"]
        WSG["WorkflowStateGraph (二层按需业务状态迁移图)"] --> VOI["可观测 VoI 调度器 + PortfolioBudgetController"]
        CC["CapabilityContract + CrossOriginTrustEdge"] --> VOI
        DE --> VOI
    end

    subgraph DataflowAndBus["数据流编译与统一会话层 (holmes-kernel + holmes-runtime + holmes-agent)"]
        PDG["ParameterDataflowGraph (SecretMaterialRef 零明文秘密)"] --> LENS["ScopedContextLens (<=1.5KB 强类型数据流切片)"]
        LENS --> PFX["ContextCompiler 内容寻址双段前缀 (messages[0] 稳定缓存 + messages[1] 增量)"]
        BUS["OriginSessionBus (原生 HTTP / Vault / BrowserSlot CoW 隔离与活体签名)"]
    end

    subgraph HotExecution["单 Attempt 热态执行与微回路 (TurnRunner + RuntimeBroker)"]
        VOI --> HYD["Stage 0..k-1 前置 WirePlanSpec 0-Token 状态水合"]
        PFX --> ACT["Worker Active 阶段 (http_workflow / crystallize_wire_plan / 对照实验)"]
        HYD --> ACT
        BUS <--> ACT
        ACT --> PRE["propose_finding 无副作用热态 Tier-1 预检 (finding_preflight_receipts)"]
        ACT --> SYN["0-Token AttemptWireReceipt 机械预结算 + open_seams 热槽位交接"]
    end

    subgraph StreamingGates["流式门禁、图谱合成与受控演进"]
        PRE --> E3["隔离信号量 E3 (Tier 1 重放 + BlindJudge + 反应器托管 AsyncOob)"]
        SYN --> E25["E2.5 流式微反证 (门禁折叠前对称核验)"]
        E25 --> E8["单一覆盖权威 evaluate_surface_coverage_level -> E8 诚实收敛"]
        E3 --> E75["常驻增量 ProjectionSqliteIndex + 流式 E7.5 EstateChainSynthesizer"]
        E8 --> EVO["AttemptLifecycleJoiner 聚类双重稳健估计 + Champion/Challenger 审批门禁"]
        E75 --> VOI
    end
```

### 四项架构刚性护栏

- **单二进制与四层单向依赖不变**：严格保持 `holmes-kernel -> holmes-runtime -> holmes-agent -> holmes-server` 的职责边界，零外部微服务或独立数据库进程。
- **账本追加写与重放确定性不变**：所有派生图谱（`ParameterDataflowGraph`、`WorkflowStateGraph`、`ProjectionSqliteIndex`）均由 `events.jsonl` 纯函数折叠或带原子水位重建，冷重放与热增量折叠逐字节一致。
- **图灵不完备声明式边界**：`WirePlanSpec` 严格限制为 $\le 12$ 步前向有向无环图（DAG）与单跳前置条件守卫 `StepGuard`，禁止循环、递归或任意代码求值，确保每一跳执行可静态审计且不受外部情报代码执行封锁影响。
- **无状态端点零建模税**：常规静态资源与简单只读/CRUD 端点沿用常数开销的五维操作键 `FiveDimOperationKey`，二层 `WorkflowStateGraph` 仅在观测到业务状态句柄流转或显式注册不变量时按需实例化。

---

## 2. 声明式线缆工作流 `WirePlanSpec`、持久化生命周期与探索结晶桥

### 2.1 `WirePlanSpec` 数据结构与前向 DAG 不变量

`RuntimeBroker::execute_wire_plan` 作为全角色共享的统一线缆子工作流引擎，同时支撑主动探测工具 `http_workflow`、对称对照实验 `run_differential_experiment`、下游意图 `Stage 0..k-1` 前置状态水合以及验证规约编译：

```rust
pub struct WirePlanSpec {
    pub plan_id: String,
    /// 拓扑有序步骤序列，静态硬上限 MAX_WIRE_PLAN_STEPS = 12
    pub steps: Vec<WirePlanStep>,
    /// 可选尾步客户端栅栏协调并发竞态组，直接消费前置步骤刚铸造的动态句柄/Nonce
    pub terminal_concurrency_cohort: Option<TerminalCohortSpec>,
    /// 绑定会话隔离槽位；未指定时按 auth_profile 路由至 OriginSessionBus
    pub session_slot: Option<String>,
}

pub struct WirePlanStep {
    pub step_id: String,                    // 如 "s0_csrf", "s1_create_order"
    pub request: WireRequestTemplate,       // 支持 {{step_id.var}} 与 {{graph:key@role}} 插值
    pub auth_profile: Option<String>,       // OriginSessionBus / Vault 身份标识
    pub via_browser_slot: Option<String>,   // 可选借道温热 BrowserSlot 主世界活体加签环境发包
    pub when: Option<StepGuard>,            // 单跳前向条件守卫（强制 index(depends_on) < index(self)）
    pub extractors: Vec<WireExtractor>,     // JsonPointer / Header / Cookie / HtmlCsrf 提取器
    pub assertions: Vec<StepAssertion>,     // 状态码、JSON Pointer、业务信封分类断言
}
```

提交执行前，静态校验器强制核验步骤数处于 `1..=12` 且全部 `StepGuard.depends_on_step` 与 `{{step_id.var}}` 引用严格指向索引更小的前置步骤，从语法上保证有界终止；执行期间每一步原生发包均自动绑定当前 `attempt_id`，产出 `on_wire: true` 的 `ExecutionRecord`、`EndpointObservation` 与不可变 `Artifact`。

### 2.2 一等 `WirePlanExecution` 持久化与非幂等写恢复保护
每次工作流启动时先行持久化 `WirePlanExecutionStatus::Running`，并在步进过程中记录已完成步骤回执、提取变量映射（敏感值掩码为 `SecretMaterialRef`）与停止原因：
- 若全流程完成，收敛为 `Completed`；
- 若在中途因门禁拦截、断言未满足或单步超时正常停机，记录为 `PartiallyExecuted { completed_steps, halted_at_step }`；
- 若进程在 `Running` 期间发生崩溃，重启恢复器将其标记为 `OutcomeUnknown`，且断点续跑守卫对任何已越过或处于未知态的非幂等写步骤（`POST / PUT / PATCH / DELETE`）强制拒绝自动盲目重放，防止重复扣款或脏数据放大。

### 2.3 `crystallize_wire_plan` 探索↔声明桥与 `Stage 0..k-1` 0-Token 水合
- **从探索轨迹一键结晶**：真实评估中，智能体往往先通过数次单发 `http_request` 或浏览器点击摸清接口参数依赖，随后调用 `crystallize_wire_plan` 将本案已验证的 `execution_ids / artifact_hashes` 自动提炼、参数化为可复用的 `WirePlanSpec` 存入账本，无需手写完整请求模板。
- **下游意图 `0-Token` 状态水合**：派生纵深子意图（如多步退款竞态或深层状态跃迁）时直接挂载 `prerequisite_plan_id`。下游 Worker 启动大模型推理循环之前，`RuntimeBroker` 先以 **`0` LLM Token** 确定性重放前置准备步骤，将新鲜会话、CSRF 令牌与新铸造的实体句柄注入隔离 `session_slot`，使模型首轮即站在目标前置状态 `Stage k` 上开展推理。

---

## 3. 构造期对称对照实验 `DifferentialExperiment` 与冻结验证编译

### 3.1 构造期自动对称（Symmetry by Construction）

```rust
pub struct DifferentialExperiment {
    pub id: String,
    pub hypothesis_id: String,
    pub competing_hypothesis_ids: Vec<String>,
    pub setup_steps: Vec<WirePlanStep>,
    /// 正向基线控制臂（如 Owner 合法读写或标准状态序迁移）
    pub baseline_arm: WirePlanStep,
    /// 单变量受控扰动声明：由编译器以 baseline_arm 为母版克隆派生扰动臂
    pub perturbation: PerturbationDelta,
    /// 可选跨端点持久态读回验证臂（支撑“写 A 读 B”二阶不变量核验）
    pub readback_arm: Option<ReadbackVerificationArm>,
}

pub enum PerturbationDelta {
    CrossRole        { attacker_auth_profile: String },
    CrossObject      { pointer_or_path_var: String, foreign_value_expr: String },
    StateOrder       { omitted_or_replayed_step_id: String },
    BoundaryMutation { body_pointer: String, mutated_value: serde_json::Value },
    ConcurrentRace   { cohort_size: u8, barrier_mode: HttpRaceMode },
}
```

编译器以 `baseline_arm` 为精确模板克隆生成 `perturbation_arm`，**自动完整继承全部非认证业务请求头（如 `X-CSRF-Token`、`X-Tenant-Version`、`X-Requested-With`、`Content-Type`）与完整 JSON 请求体骨架**，仅替换 `PerturbationDelta` 指定的单一受控变量：
1. 从构造根源消除“攻击请求漏带 CSRF 或业务头导致外围返回 `403/422` 掩蔽真实越权”的假阴性陷阱；
2. 实验执行完毕后自动将基线臂、扰动臂与读回臂产物按 `OwnerBaseline`、`Attack / NegativeControl`、`Readback` 关系同时双挂接至主假设、`competing_hypothesis_ids` 与对应 `CoverageCell`。

### 3.2 冻结实体与可刷新瞬态令牌的验证规约编译（`compile_frozen_verification_spec`）
当 `WirePlanExecution` 或 `DifferentialExperiment` 捕获不变量违例并传入 `propose_finding(from_wire_plan_id = ...)` 时，内核编译器执行零转录无损固化：
- **靶标实体值确定性冻结**：将实验当次命中的业务对象 ID 与跨角色边界参数固化为确定性字面量或步骤提取引用，消除对外部易变全局图的隐式依赖；
- **前置瞬态令牌动态重取保留**：完整保留前置 `HtmlCsrf / Header / Cookie / JsonPointer` 动态 Nonce 与 CSRF 获取步骤及其 `{{step_id.var}}` 插值链，确保干净上下文 `E3 Verifier` 在独立重放时能够自包含铸造新鲜防重放令牌并稳定复现。

---

## 4. 热态无副作用预检、`0-Token` 机械预结算与流式 `E2.5` 微反证

```mermaid
sequenceDiagram
    participant W as "Worker (热态 Active 循环)"
    participant RB as "RuntimeBroker"
    participant KS as "内核预结算与栅栏 CAS"
    participant E25 as "E2.5 流式微反证"
    participant E8 as "E8 完测收敛门禁"

    W->>RB: "http_workflow / run_differential_experiment"
    RB-->>W: "on_wire 证据 + 自动双挂接 EvidenceLink + wire_plan_execution_id"
    opt "命中漏洞信号"
        W->>RB: "propose_finding(from_wire_plan_id)"
        RB->>RB: "2s 无副作用热态 Tier-1 预检 (写入 finding_preflight_receipts)"
        alt "规约缺前置步骤或指针偏差"
            RB-->>W: "返回 PreflightRepairDiagnostic (当轮热态修正)"
        else "预检通过或非幂等写跳过重放"
            RB-->>W: "落盘 Candidate Finding -> 异步投递隔离信号量 E3"
        end
    end
    W->>KS: "Active 结束 -> 扫描 AttemptWireReceipt"
    KS->>KS: "Teardown 前物化 open_seams 粘性子意图 (无缝移交温热 BrowserSlot)"
    alt "明确机械结果 (已提报 / 鉴权墙 / 侦察完成 / 无主 403 MissingOwnerControl)"
        KS->>KS: "0-Token 原子提交 AttemptSettlementCommitted"
    else "复杂语义或熔断需显式归纳"
        KS->>W: "进入精简工具集 Mandatory Settlement"
    end
    opt "高价值表面申报 Narrowed"
        KS->>E25: "门禁等价类折叠前流式对称复核"
        E25->>KS: "通过 -> 确认 RuledOut；推翻 -> 发射 attempt_false_narrowed + 派生 int-e25-reprobe-*"
    end
    KS->>E8: "基于单一覆盖权威与 deep_required 假设闭环执行确定性审计"
```

1. **`propose_finding` 热态无副作用预检与隔离并发池**：
   - 在 Worker 热上下文中利用 `OriginSessionBus / Vault` 认证态对幂等读请求、负对照或只读序列执行上限 `2s` 的同步 Tier-1 预检（含非幂等写副作用的规约自动跳过预检重放）；
   - 预检结果独立记录于 `Event::FindingPreflightRecorded`（`CaseState.finding_preflight_receipts`），绝不混入正式 `Finding.verifications`，同时保留 `Candidate` 草案并返回结构化 `PreflightRepairDiagnostic` 供 Worker 即时自修；
   - 异步 `E3` 将亚秒级确定性网络重放信号量与长耗时 `BlindJudge` 信号量物理拆离，且 `E4` 规约修补采用 `(finding_id, finding_revision)` 单发现级乐观 CAS 锁，与全案 `E6` 归并完全并行。
2. **`0-Token` `AttemptWireReceipt` 机械预结算与 `MissingOwnerControl` 诚实归类**：
   - `Active` 阶段结束时，内核优先汇总本 `Attempt` 的真实线缆回执：对已完成漏洞提报、明确鉴权门禁阻塞（`GateBlocked`）或纯侦察采样的常规尝试，直接以 `0` LLM Token 提交 `AttemptSettlementCommitted`；
   - 当探测收到 `401 / 403 / 422` 拒绝但案卷内尚无该路由的 `2xx` Owner 正向对照基线时，内核将其精确归类为 `Opaque(MissingOwnerControl)` 与 `CoverageEvidenceLevel::Inconclusive`，既阻止无基线的伪 `Narrowed`，又不在 `opaque_surfaces` 中制造虚假协议故障告警。
3. **Teardown 前 `open_seams` 热槽位交接与折叠前流式 `E2.5` 微反证**：
   - `Narrowed` 裁决上报的结构化 `open_seams` 在浏览器与会话槽位回收判断**之前**物化为同 `sticky_branch` 子意图，使温热 `BrowserSlot` 无缝移交下一跳深挖；
   - 高价值写接口或鉴权面提交 `Narrowed` 时先置入 `PendingMicroCritic`（暂不压低同门禁等价类兄弟路由优先级），由 `E2.5` 即时审计控制组对称性；一旦发现漏头或掩蔽信号立即推翻、记录 `attempt_false_narrowed` 遥测并派生 `int-e25-reprobe-*`，超时条目由反应器截止期扫描器确定性兜底回收。

---

## 5. 零明文秘密 `ParameterDataflowGraph`、双向 `OriginSessionBus` 与双段前缀 `ContextCompiler`

### 5.1 零明文秘密在线参数与模式数据流图（`ParameterDataflowGraph`）
随每一笔原生 HTTP、透明代理与浏览器 CDP 线缆观测在线增量折叠，按 `(origin, role, credential_epoch)` 严格隔离：
- **四类强类型参数节点**：`EntityId`（业务对象标识符簇）、`TenantBoundaryKey`（请求头与 JWT 声明解码出的 `tenant_id / org_id / sub / role / scope`）、`CsrfOrNonce`（记录铸造源操作与载体位置）以及 `WorkflowHandle`（如 `lock_token`、`checkout_ticket` 与观测到的状态枚举值）；
- **请求/响应 JSON 骨架差集（批量赋值候选）**：自动对比同实体簇 `GET` 响应指针集与 `POST / PUT / PATCH` 已提交请求指针集，标出尚未测试写注入的特权敏感字段（如 `/role`、`/is_admin`、`/balance`、`/tenant_id`）；
- **账本零明文秘密与三层保险箱解析**：任何会话 Cookie、Bearer Token 或高熵凭据在 `ParameterDataflowGraph` 中仅保存不透明引用 `SecretMaterialRef`（账本与提示词零明文落盘）；`WirePlanSpec` 执行 `{{graph:...}}` 插值时，由运行时在发包瞬时按 `OriginSessionBus -> DomainFixtureBag -> ParameterDataflowGraph` 三层受控解析；
- **压缩持久的透镜切片**：在 `ScopedContextLens` 内嵌 $\le 1.5\text{ KB}$ 的目标邻域 `typed_dataflow_slice`，经历多轮滑动窗口压缩后依然完整保留在模型视野中。

### 5.2 双向统一会话总线（`OriginSessionBus`）与 `via_browser_slot` 落线硬校验
1. **三界状态统一与单槽位写时复制（CoW）隔离**：`OriginSessionBus` 按 `(Origin, PrincipalOrSlotId)` 统一纳管原生 HTTP Cookie Jar、`auth_profiles.json` 凭证保险箱与隔离 `BrowserSlot` 的认证头、CSRF 对及 Storage 镜像，每次凭据轮换单调递增 `credential_epoch`；涉及 `/logout`、改密或吊销的高危测试自动在临时派生克隆槽位（Ephemeral Forked Slot）上执行，零主账号污染且不阻塞同源其他并发 Worker。
2. **自定义 RPC 混合登录态识别**：突破传统固定登录 URL 匹配限制，凡响应签发高熵会话 Cookie 或 JSON 响应体（含单 URL 多动作自定义 RPC 网关响应）携带可校验 JWT / Bearer 令牌并经受保护业务探测确认为有效会话，立即自动同步入总线并唤醒挂起意图。
3. **`via_browser_slot` 活体签名与 CDP Network 真实落线核验**：`WirePlanStep` 指定 `via_browser_slot` 时，请求借道温热隔离浏览器主世界上下文发包以直接复用前端 WebCrypto/动态签名逻辑；运行时强制按精确请求标识匹配 CDP Network 落线捕获事件，唯有确认真实网络收发完成才生成 `on_wire: true` 证据。

### 5.3 内容寻址双段前缀 `ContextCompiler`
为最大化同源并发与续接尝试的服务端 Prefix KV Cache 复用率，`ContextCompiler` 将初始用户上下文严格划分为两段：
1. **`messages[0]`（同源共享不可变稳定前缀）**：以内容寻址 `PrefixCacheAddress`（对稳定前缀文本、模型路由、冻结工具 Schema 哈希、`OriginProtocolExtractors`、外部情报染色位与固定预算工作区摘要计算 BLAKE3 摘要）缓存复用，承载同源协议规范、稳定 `ScopedContextLens` 与挂载战术手册，并同步作为 `prompt_cache_key` 透传模型网关；
2. **`messages[1]`（单次 `Attempt` 易变指令与动态 Delta）**：仅承载当前 `Intent` 任务书、`Hypothesis / DifferentialExperiment` 契约、预算切片、前置水合回执、重试 `LineageCapsule` 以及最新增量观测（编译器自动清空已在 `messages[0]` 编码的稳定透镜字段，确保零重复传输）。

---

## 6. 二层按需业务状态迁移图 `WorkflowStateGraph` 与强类型 `CapabilityContract` 超图

### 6.1 二层按需 `WorkflowStateGraph` 与“写 A 读 B”跨端点状态不变量
- **按需激活防状态爆炸**：Tier-0 无状态端点（含常规 `{"status": "ok"}` 通用响应信封）保持 `0` 状态图节点分配；唯有观测到业务 `WorkflowHandle` 流转、业务实体生命周期字段跃迁或显式调用 `upsert_workflow_state_graph` 时，才为该实体簇实例化 Tier-1 `WorkflowStateGraph`：
  ```rust
  pub struct WorkflowStateGraph {
      pub workflow_id: String,
      pub entity_family: String,                          // 如 "order", "cart", "payout"
      pub states: BTreeMap<String, EntityLifecycleNode>,  // 锚定读回端点 readback_op 与状态指针
      pub transitions: Vec<WorkflowTransitionEdge>,       // 锚定触发写端点 via_op 与必需句柄
      pub invariants: Vec<CrossEndpointInvariant>,
  }
  ```
- **四类跨端点不变量（`CrossEndpointInvariant`）**：原生支持价值/余额守恒（`ConservationOfValue`）、单调状态序禁逆退跳步（`MonotonicStateOrder`）、单次核销幂等性（`SingleUseIdempotency`）与跨主体状态隔离（`CrossActorIsolation`）。
- **迁移扰动覆盖与跨端点结算配对**：`WorkflowTransitionCoverage` 按 `(workflow_id, from_state, via_op, TransitionPerturbationClass)` 追踪跳步（`SkipPrerequisite`）、同态重放（`ReplaySameState`）、逆向回退（`ReverseTransition`）、并发竞态（`ConcurrentRace`）与跨角色接管（`CrossRoleHandoff`）；Truth Gate #3 结算器原生认可 `mutation_op (写端点 A) -> readback_op (读回端点 B)` 的跨端点正负对照证据对。

### 6.2 强类型 `CapabilityContract`、合取 `PrerequisiteSet` 与跨源信任边
- **结构化能力与确定性过期校验**：`CapabilityContract` 精确绑定 `(family, target_scope, attributes, material_ref, verified, credential_epoch, expires_at_ms)`，在调度与桥接时按确定性时间戳核验 `expires_at_ms`，杜绝低权限访客会话误匹配高权限租户管理员缺口；
- **合取前提与受控跨源传导**：`Gap`、`BlockedEdge` 与 `Intent` 统一挂载合取前提集合 `PrerequisiteSet { all_of: Vec<CapabilityPredicate> }`；仅当全部谓词均由 `verified == true` 且未过期的契约直接满足、或经作用域受限的 `CrossOriginTrustEdge`（`IdpToRelyingParty`、`PresignedStorage`、`SsrfReachability`、`SharedAuthBoundary`）单跳可达时，才原子执行阻塞边豁免、Band-1 `int-autochain-*` 派生与 `Parked -> Open` 唤醒。

---

## 7. 可观测价值（VoI）调度、`PortfolioBudgetController` 与流式 `E7.5` 跨源链合成

### 7.1 闭合假设自动剪枝、VoI 评分与科学证伪激励
1. **闭合假设自动剪枝**：当 `Hypothesis` 收敛至 `Supported | Refuted | DeadEnd` 终态时，状态折叠器自动将其名下尚未认领且无独立二级目标的 `Open` 验证意图置为 `Pruned(HypothesisClosed)`，立即释放队列预算。
2. **可观测信息增益（VoI）调度模型**：在 6-Band 宏观战术护栏之内，按实测成本归一化的期望信息价值排序：
   $$\text{VoI}(i) = \frac{P_{\text{inf}}(i) \cdot \Big( \alpha \cdot \Delta H_{\text{hyp}}(i) + \beta \cdot U_{\text{cov}}(i) + \gamma \cdot V_{\text{unlock}}(i) + \omega_{\text{phase}}(\tau_{\text{active}}) \Big)}{\hat{C}_{\text{tok}}(i) + \lambda_{\text{lat}} \hat{C}_{\text{ms}}(i) + \lambda_{\text{rep}} R_{\text{lineage}}(i)}$$
   $$\text{Score}(i) = B_{\text{band}}(i) + \operatorname{clamp}\!\big(\text{VoI}(i),\, 0,\, S_{\max}\big) + A_{\text{aging}}(\tau_{\text{active}})$$
   其中 $P_{\text{inf}}(i)$ 为同门禁等价类产出有效区分观察的平滑概率，$\Delta H_{\text{hyp}}(i)$ 为竞争假设集香农熵减潜力，$U_{\text{cov}}(i)$ 融合表面七级覆盖与二层状态迁移未测边，$V_{\text{unlock}}(i)$ 为桥接 `PrerequisiteSet` 可释放的下游价值总和，$\hat{C}_{\text{tok}}(i)$ 为滚动实测 Token 成本，$\tau_{\text{active}}$ 为暂停感知的活跃运行时长。
3. **`attempt_id` 精确 `StallGuard` 与证伪积分**：`StallGuard` 通过 `ProjectionSqliteIndex` 按精确 `attempt_id` 审计进展，对活跃多步 `http_workflow / run_differential_experiment` 的前置步骤免除重复发包误判，并对经 `validate_evidence_backing` 核验的科学证伪 **`HypothesisStatus::Refuted`** 授予与证实同等的认知进展积分。

### 7.2 线缆接地 `PortfolioBudgetController` 与动态并发配比
- **精益基础切片与正边际收益续租**：每个 Worker `Attempt` 携带明确的 `token_budget` 以精益基础切片启动；到达切片边界时，控制器按真实线缆产出的边际收益
  $$\Delta Y = w_1 \Delta \text{CoverageLevel} + w_2 \Delta \text{WorkflowTransitions} + w_3 \mathbb{I}(\text{GapBridged}) + w_4 \mathbb{I}(\text{EvidencedHypothesisShift})$$
  决策：仅当 $\Delta Y > 0$ 且案件总预算充裕时原位追加预算切片；全品类非侦察意图一旦连续零增量即提前收敛转入预结算。
- **三桶动态并发配比**：`E2` 认领器按待调度队列在 `{Recon, ExploitAndChain, Verify}` 三大职能桶上的实时 VoI 密度动态调节并发槽位配比（保留防饥饿底线），在侦察收敛后自动将算力集中投向纵深利用链与状态机攻坚。

### 7.3 流式 `E7.5 EstateChainSynthesizer` 与参数化 `MechanismTemplate`
- 每当已验证的 `CapabilityContract` 或漏洞根因增量同步入 `EstateGraphStore`，反应器流式触发 `E7.5 EstateChainSynthesizer`，即时遍历同 `AssetProgram` 授权范围内的 `SharesAuthBoundary`、`UnlocksCapability` 与 `ExposesEndpoint` 边，自动合成带 `CrossOriginTrustEdge` 证明的跨源横向 `IntentKind::Chain` 意图；
- `MindPalaceStore` 的经验卡片携带脱敏参数化 `MechanismTemplate`（包含协议提取器特征、跨端点不变量类型与参数化 `WirePlanSpec` 骨架），在新案件命中同构协议与路由特征时由 `E7.5` 自动派生变体回归核验意图。

---

## 8. 聚类双重稳健因果评估、`Champion/Challenger` 门禁与 `enterprise-v3` 标尺

### 8.1 含成熟窗口、SUTVA 膨胀与案件聚类标准误的双重稳健（Doubly-Robust）LCB Bandit
`AttemptLifecycleJoiner` 将同一 `(case_id, attempt_id, asset_id)` 跨结算、验证、微反证与人工签字阶段的遥测折叠为完整生命周期记录（未挂载卡片记入 `__baseline_unexposed__`），仅对已过归因成熟窗口的稳定样本计算复合效用：
$$u_j = w_{\text{sign}} |\text{Signed}_j| + w_{\text{ver}} |\text{Verified}_j| + w_{\text{gap}} \text{Gaps}_j + w_{\text{cov}} \Delta\text{Cov}_j - w_{\text{fn}} \mathbb{I}(\text{FalseNarrowed}_j) - c_{\text{tok}} \frac{\text{Tokens}_j}{10^4}$$
结合挂载倾向得分 $e_a(x_j)$ 与表面难度分层回归基线 $\hat{\mu}_0(s_j)$ 构造双重稳健估计量 $\widehat{\Delta U}_{\text{DR}}(a)$，并按 **`case_id` 簇级聚类方差**叠加 $1.25\times$ 案内共享黑板溢出（SUTVA）标准误膨胀系数计算保守置信下界 $\text{LCB}_{95\%}$：
- **实证 Bandit 接管与探索保底**：当战术手册跨越成熟阈值（跨 $\ge 3$ 个案件且 $\ge 8$ 次挂载）时，`select_playbooks_for_attempt_with_bandit` 自动按实证 $\text{LCB}_{95\%}$ 接管静态优先级排序，同时保留操作员 `operator_pinned` 免疫强制挂载位与 $10\%$ 确定性哈希探索抽样；
- **保守自动 `SoftQuarantine` 与经验衰减**：当非置顶卡片跨 $\ge 6$ 个独立案件、$\ge 20$ 次挂载（且空白对照 $\ge 3$ 次）仍满足置信上界 $\text{UCB}_{95\%} < 0$ 时，自动进入旁路 `SoftQuarantine`（写入 `audit.jsonl`，不修改原始 JSON 内容摘要）；`MindPalaceStore` 同步对跨 $\ge 5$ 案曝光且零有效引用的陈旧卡片施加平滑排序衰减。

### 8.2 `Champion/Challenger` 影子分流与人工审批三道硬门禁
`PlatformEvolutionStore` 维护生产基线 `champion_generation` 与候选 `challenger_generation`（按案件哈希确定性影子分流 $\epsilon = 0.15$）。任何候选战法权重或调优参数晋升为新 `Champion`，必须同时通过：
1. 案件聚类双重稳健净收益置信下界 $\text{LCB}_{95\%}\big(\widehat{\Delta U}_{\text{DR}}\big) > 0$ 且不升高 `overturned_false_narrowed` 率；
2. `enterprise-v3` 多源基准标尺对照零 `L2` 召回回退、零误报新增；
3. 操作员在 `/api/evolution` 进化中心显式审批签字（记入 BLAKE3 哈希链 `audit.jsonl`）。

### 8.3 `enterprise-v3` 多源异构验证矩阵（`G10–G13` & `FN3–FN6`）
在继承 `G1..G9` 与 `FN1..FN2` 单源业务漏洞集的基础上，`enterprise-v3` 以多源回环拓扑（主业务门户 + 联邦 SSO IdP + 内部结算网关 + 因果 OOB 接收器）端到端检验完整控制面闭环：

| 真值靶点 | 核心协议与状态机制 | 配对抗误报/抗假阴性诱饵 | 对应验证的架构原语 |
| :--- | :--- | :--- | :--- |
| **`G10`** | 异步账单导出任务延迟触发后台带外 SSRF 回调 | **`FN3`**：白名单域名静态 URL 语法回显，零真实外联 | `PersistentOobDaemon`、`WakeOobVerification`、`WaitingAsyncOob`、`AsyncOob` L2 重放评分 |
| **`G11`** | `CreateCart -> LockPrice` 铸造瞬态 `lock_token` 后并发核销单次优惠券，钱包账本读回双倍入账 | **`FN4`**：并发返回多条 `200` 排队信封，但数据库幂等锁保证账本仅单次入账 | `WirePlanSpec` 前置动态铸造 + 尾步 `terminal_concurrency_cohort`、二层 `WorkflowStateGraph` 跨端点 `SingleUseIdempotency` |
| **`G12`** | 单 URL 多动作网关 `POST /rpc/gateway`（$>40$ 个 `op:*` 动作）中特定审批动作跨租户越权，其余动作返回 HTTP `200` 软拒绝 | **`FN5`**：网关返回 HTTP `200` 软拒绝信封并回显参数摘要 | `OriginProtocolExtractors` 256 `op:*` 槽位、三通道入账对齐、动态软拒绝撤回、`DifferentialExperiment` 对称构造 |
| **`G13`** | 主站 SourceMap 暴露兄弟管理源隐藏路由，经联邦 IdP `SharesAuthBoundary` 信任边横向接管租户配置 | **`FN6`**：共享公共静态 Cookie 但无认证信任边且强制独立管理员声明的静态兄弟源 | `web_greybox`、`OriginSessionBus`、`CapabilityContract` + `CrossOriginTrustEdge`、流式 `E7.5 EstateChainSynthesizer` |
