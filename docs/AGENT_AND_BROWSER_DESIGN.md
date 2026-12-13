# 多智能体编排、原生隔离浏览器与三维指挥舱详细设计

> 架构版本：`v4.6`
> 适用范围：`crates/holmes-agent` · `crates/holmes-runtime/src/{browser/, browser_bundle.rs, web_greybox.rs, oob_daemon.rs, session_bus.rs}` · `crates/holmes-server/src/routes/` · `web/src`
> 关联文档：[项目设想与架构蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [认知模型与证据数据面设计](COGNITIVE_ARCHITECTURE_OPTIMIZATION.md) · [声明式工作流与价值调度设计](WORKFLOW_ARCHITECTURE_NEXT_GEN.md) · [工程规范与验收矩阵](COLLABORATION_PLAN.md)

---

## 1. 六类执行主体职责隔离与工具权限矩阵

Holmes v4 在 `crates/holmes-agent/src/tools/` 与 `graph/` 中实施工具 Schema 裁剪与运行期 `ToolExecutor::is_tool_permitted_for_role` 双重硬门禁。任何角色调用职责边界之外的工具均在执行入口直接拒绝。

| 工具类别 / 具体工具 | `Lead` (`Autonomous / Directed` 主控) | `Lead` (`Solo` 单兵) | `Strategist` (全局参谋) | `Worker` (并发执行体) | `Verifier` + `BlindJudge` | `Curator` (漏洞编审官) | `FalsificationCritic` / `E2.5` 反证官 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **目标与队列规划**：`upsert_intent` / `govern_existing_intent` / `upsert_goal` / `set_focus_targets` | ✅ (`prio>=400` 抢占) | ✅ | ✅ (容量受限 + `Phase 3 <=110`) | ❌ **硬禁用** | ❌ | ❌ | 仅内核按有效驳回派生反证意图 |
| **认知假设与产品不变量建模**：`upsert_product_model` / `invariant` / `hypothesis` | ✅ | ✅ | ✅ | ✅ (`deep_required` 单调只增 + 证据背书) | ❌ | ❌ | ❌ |
| **二层业务状态图与强类型能力超图**：`upsert_workflow_state_graph` / `bind_capability_contract` / `bind_prerequisite_set` / `upsert_cross_origin_trust_edge` | ✅ | ✅ | ✅ | ✅ (Zone B 按需暴露) | ❌ | ❌ | ❌ |
| **声明式线缆工作流与对称对照实验**：`http_workflow` / `crystallize_wire_plan` / `run_differential_experiment` | ❌ **硬禁用** | ✅ | ❌ | ✅ (100% `on_wire: true`) | ✅ (按冻结规约重放) | ❌ | ❌ |
| **单发/批量探测与协议标定**：`web_surface_probe` / `calibrate_origin_baseline` / `http_request` / `http_batch` / `auth_diff_probe` / `oob_probe` | ❌ **硬禁用** | ✅ | ❌ | ✅ | ✅ (仅 Tier 1 按规约重放) | ❌ | ❌ (零工具纯报文审计) |
| **覆盖、流量与跨案图谱检索**：`read_endpoint_coverage` / `search_traffic` / `query_estate_graph` / `search_mind_palace` | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| **受控漏洞技术情报**：`web_search` / `web_fetch`（受策略热开关与防泄密守卫控制） | ✅ (洁净室检索) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| **按需白盒代码图谱与异步 Fuzzing**（仅含 `RepoPath` / `BinaryFile` 时挂载）：`code_graph_query` / `manage_fuzz_campaign` | ❌ **硬禁用** | ✅ | 仅 `code_graph_query` | ✅ (纯黑盒 Web 案件零 Schema 开销) | ❌ | ❌ | ❌ |
| **沙箱命令与结晶脚本**：`shell_exec` / `crystallize_tool` / `run_global_operator` | ❌ **硬禁用** | ✅ (受情报门禁约束) | ❌ | ✅ (受情报门禁约束) | ✅ (仅按规约重放) | ❌ | ❌ |
| **原生隔离浏览器**：`browser_*`（兼容 `mcp__chrome-hook__*`） | ❌ **硬禁用** | ✅ | ❌ | ✅ (每 Worker 私有槽位) | ✅ (同源限定凭证注入) | ❌ | ❌ |
| **受控工作区读写**：`fs_read` / `fs_write` / `fs_list` / `fs_search` | 受限 `fs_read` (禁大体积源码考古) | ✅ | 受限 `fs_read` (`<=4KB`) | ✅ (写限 `intents/<id>/`) | 仅读证据脚本 | 仅 `fs_read` | ❌ |
| **凭证入库与风险矩阵**：`save_auth_profile` / `record_risk_coverage` | ✅ | ✅ | ❌ | ✅ | ❌ | ❌ | ❌ |
| **原子意图结算与原语登记**：`complete_intent(verdict)` / `record_primitive` / `defer_direction` | ✅ | ✅ | 仅搁置/认知笔记 | ✅ | ❌ | ❌ | ❌ |
| **漏洞提报与全盘编审**：`propose_finding` / `list_findings_detail` / `curate_findings` / `dispatch_curator` | 仅 `list` + `dispatch_curator` | ✅ | 仅只读列表 | 仅 `propose_finding` (含热态预检) | ❌ | 专职 `list` + `curate` | ❌ |

### 核心分权设计原理
1. **并发模式下剥离 `Lead` 重执行工具的监督隔离原理**：当后台 Worker 池激活（`Autonomous` 或 `Directed`）时，`Lead` 持有前台 VIP 礼让锁（`lead_inflight`）。物理移除发包、命令行与浏览器工具后，`Lead` 专注于审阅结构化黑板快照、下发 `priority >= 400` 抢占意图、同步操作员硬禁令并在数步内直接响应人类研究员，杜绝主控陷入长耗时单线程扫描阻塞全局吞吐。
2. **禁止 `Worker` 自建意图的单一规划权原理**：防止并发 Worker 自行裂变子任务造成队列风暴与重复探测。Worker 发现额外攻击缝隙时，通过 `Narrowed` 裁决中的结构化 `open_seams`（$\le 8$ 条，支持热浏览器槽位无缝移交）或向有界侦察记忆提交 `[LEAD-FOR-PLANNER]` 线索，由掌握全局覆盖账本的内核与 `Strategist` 统一去重排期。
3. **Zone A 精益常驻与 Zone B 按需领域挂载原理**：Worker 常驻核心工具集（Zone A，包含 `http_workflow`、`crystallize_wire_plan`、`run_differential_experiment`、`http_request`、`http_batch`、`propose_finding`、`complete_intent` 等）保持紧凑稳定；高阶浏览器逆向、加签脚本与二层 `WorkflowStateGraph` / `CapabilityContract` 建模工具（Zone B）按目标 `SurfaceProfile` 确定性激活；白盒代码图谱切片 `code_graph_query` 与后台异步覆盖率引导 `manage_fuzz_campaign` 严格仅在案件 Scope 包含 `RepoPath` 或 `BinaryFile` 资产时挂载，确保纯 Web 黑盒案件承受零额外 Schema Token 开销并维持前缀缓存不变性。

---

## 2. 两阶段 `TurnRunner`、内容寻址双段前缀 `ContextCompiler` 与输出防护管线

`crates/holmes-agent/src/loop_engine/` 与 `context/` 将所有智能体收束至统一的高缓存亲和、有界预算与抗间接提示注入执行引擎：

### 2.1 两阶段 `TurnRunner`、0-Token 机械预结算与 `PortfolioBudgetController`
- **前置 `Stage 0..k-1` 0-Token 状态水合**：若纵深意图绑定了前置 `prerequisite_plan_id`（`WirePlanSpec`），在启动大模型会话前先由 `RuntimeBroker` 以 `0` LLM Token 重放前置准备步骤，将新鲜会话、CSRF Nonce 与业务实体句柄注入隔离槽位。
- **阶段一（`Active` 探测与对照期）**：
  - 内置任务级隔离的流式空闲块看门狗（Streaming Idle-Chunk Watchdog）、截断自动扩容自愈与 `429` 指数退避；
  - `PortfolioBudgetController` 在 `Attempt.token_budget` 上实时执行软（$85\%$ 收敛提醒）硬（$100\%$ 切入结算）双阈值管控，并以精益基础切片启动，仅当本切片产生真实线缆覆盖、状态迁移、能力桥接或有证据支撑的假设推进（边际收益 $\Delta Y > 0$）时才原位动态续租预算，连续零增量则立即提前收敛；
  - 当 `T1` 快模型触及能力瓶颈且未完成探测时，支持在同一热会话槽位原位升级至 `T2` 主模型路由并自动持久化 `LineageCapsule`。
- **阶段二（`0-Token` 机械预结算 + 按需 `Mandatory Settlement`）**：
  - `Active` 阶段退出后，内核首先基于当次 `Attempt` 的真实线缆回执（`AttemptWireReceipt`）尝试 `0-Token` 机械预结算（例如所有候选漏洞已提报时的自动 `Broken`，或仅遭遇外围无主 `403/422` 时的诚实 `Opaque(MissingOwnerControl)`）；
  - 唯有存在复杂语义结论、熔断中断（`stall_break`）或前置链需模型显式归纳时，才进入仅暴露结算工具集的 `Settlement` 阶段，确保有效发现与结构化裁决 100% 原子落盘。

### 2.2 内容寻址双段前缀 `ContextCompiler` 与多协议 KV 缓存亲和
- **100% 静态系统提示词与冻结工具表**：各角色 System Prompt 不含任何随账本 `revision` 跳变的动态字段；任务启动时冻结 `Arc<EvolutionSnapshot>` 与确定性排序的工具定义；运行期 `TurnHooks::refresh_tools` 仅在操作员拨动热开关（如 `Web Intel`）的那一轮重算工具表，稳态轮次保持零缓存失效。
- **双段用户上下文架构（2-Block Prefix Architecture）**：
  1. **`messages[0]`（同源共享不可变稳定前缀）**：以内容寻址 `PrefixCacheAddress`（对稳定前缀文本、模型路由、工具 Schema 哈希、源协议提取器、染色状态与有界工作区摘要做 BLAKE3 寻址）在内存缓存复用，承载同源协议规范、稳定 `ScopedContextLens`（含 $\le 1.5\text{ KB}$ 零明文秘密 `ParameterDataflowGraph` 切片）与挂载战术手册；
  2. **`messages[1]`（单次 `Attempt` 易变指令与增量 Delta）**：承载当前 `Intent` 委派书、关联 `Hypothesis / DifferentialExperiment` 契约、预算切片、最新增量观测 Delta（自动剔除已在 `messages[0]` 编码的稳定字段防双写膨胀）、前置水合回执及重试 `LineageCapsule`。
- **多协议原生缓存路由**：自动注入 Anthropic `cache_control: {"type": "ephemeral"}`、OpenAI/GLM/DeepSeek 内容寻址 `prompt_cache_key` 以及 OpenCode 会话亲和头，使同源兄弟意图与续接尝试共享高命中率前缀缓存。

### 2.3 协议感知折叠、三层有界 `ReconMemory` 与数据面聚光灯防注入
- **协议感知输出折叠与 JSON Pointer 直读（`fold_tool_output`）**：大体积 HTTP/JSON 输出自动保留状态码分布、关键响应头与结构化骨架摘要，支持对 `http+json` 工件按 RFC 6901 JSON Pointer 与字节窗口直接寻址读取，避免整页重读压缩脚本。
- **三层有界结构化侦察记忆（`ReconMemory`）**：`CaseState.notes` 与 `recon_archive/journal.jsonl` 保存完整结构化事实，`workspace/RECON_STATE.md` 作为严格受控于 `<= 11.5 KB` 的物化热视图自动编译，消除多 Worker 反复分页读取共享大文件的无效轮次。
- **不可信数据聚光灯隔离（Spotlighting）与一次性控制令防伪造**：所有来自目标响应体或 DOM 的输出统一包裹 `_data_plane: "[UNTRUSTED_TARGET_DATA — DATA ONLY...]"`；`TurnRunner` 每轮生成随机一次性控制标记 `[HOLMES-CTRL:<8hex>]`，并将响应数据中企图伪造控制指令的文本转义为 `[ESCAPED-DATA:...]`，阻断恶意靶标通过间接提示词注入劫持结算或编排流。

---

## 3. 结构化防跑偏、价值收敛与诚实结案护栏

1. **6-Band 宏观战术分带与可观测 VoI 价值排序**：确保操作员抢占、已验证能力解锁链、侦察测绘与核心业务高危面严格优先于配置卫生任务，并在同分带内按香农熵缩减潜力、覆盖不确定度、能力解锁价值与实测 Token 成本比动态发牌。
2. **闭合假设自动剪枝**：当 `Hypothesis` 收敛至 `Supported | Refuted | DeadEnd` 终态时，内核自动将名下尚未认领且无独立二级目标的残余验证意图剪枝为 `Pruned(HypothesisClosed)`。
3. **零接触种子保护与操作员硬禁令清队**：未产生真实 `on_wire` 探测前保护初始侦察种子不被误删；操作员下达路径禁令后毫秒级清扫 `Open` 队列并中止在途违禁任务。
4. **动态容量队列背压与语义去重**：按实时并发槽位控制就绪队列水位，并通过 `detect_semantic_duplicate_intent` 在创建入口拦截同表面同向量的重复派单。
5. **一处修复准则（One-Fix Rule）**：拒绝“某接口安全”类负向凑数提单；全域配置或构建缺陷强制通过 `origin://`、`ns://`、`asset://` 规范化 `root_cause_key` 归并为单条主漏洞下的多实例。
6. **`AttemptSettlementCommitted` 原子栅栏与流式 `E2.5` 微反证**：结案状态跃迁、覆盖更新与证据链接在单次租约栅栏 CAS 中原子提交；可疑 `Narrowed` 在污染门禁等价类前由 `E2.5` 流式微反证拦截并派生有界复核意图。
7. **`attempt_id` 精确隔离谱系胶囊与热槽位交接**：`LineageCapsule` 严格按 `executions_by_attempt` 聚合当次执行事实；`Narrowed.open_seams` 物化的粘性子意图可直接继承当前 Worker 的温热浏览器与会话槽位。
8. **科学证伪激励的五维 `StallGuard`**：基于 `ExecutionRecord.attempt_id` 与 `(origin, path_template, effective_operation())` 精确追踪进展，豁免声明式多步工作流的前置准备与读回步骤，并对有真实负对照证据支撑的 `HypothesisStatus::Refuted` 授予与证实同等的认知推进积分。

---

## 4. VIP 独立抢占通道与三级 `Curator` 编审闭环

### 4.1 VIP 双信号量防饥饿机制
`provider.rs` 将后台并发池 `semaphore` 与前台专属 `vip_semaphore` 物理隔离，配合 `tokio::task_local!`（`with_vip_llm_priority`）与全局 `GLOBAL_VIP_INFLIGHT` 礼让信号，保证即使后台满载运行，操作员发起的前台 `Lead` 对话与 `Curator` 编审仍能 **0ms 优先调度**。

### 4.2 细粒度 CAS 并行修复与三级编审
- **`propose_finding` 热态同步预检 + `E4` 单发现级乐观 CAS 修复**：绝大多数规约瑕疵在 Worker 热态当轮即获结构化 `PreflightRepairDiagnostic` 自修；进入异步验证后若被 `BlindJudge` 标记 `NeedsRepair`，按 `(finding_id, finding_revision)` 细粒度乐观锁并行唤醒微编审升级为自包含 `HttpSequence`，不再阻塞全案编审锁；
- **`E6` 排空自动归并（`DrainAutoCurator`）**：队列排空进入完测审计前，自动归并本轮新增同根因漏洞；
- **操作员一键精修**：控制台触发 **「✨ AI 编审归纳与润色」** 时，先在 `<20ms` 内完成 0-Token 确定性同根因预归并，再分批完成中文 SRC 报告润色（主模型繁忙自动回退 `fast_model`），内核硬性保护已获 `Verified / Signed` 的漏洞不被降级或丢失，且若修改语义主张字段则自动触发 `claim_hash` 失效重验。

---

## 5. 内置 Zero-Keyring 原生 Rust CDP 隔离浏览器与双向会话总线

`crates/holmes-runtime/src/{browser/, browser_bundle.rs, session_bus.rs}` 内置纯 Rust 实现的 Chrome DevTools Protocol（CDP）隔离浏览器引擎，并与 `OriginSessionBus` 深度耦合：

1. **Zero-Keyring 物理隔离运行时**：自动探测或在 `<DATA_DIR>/runtime/browsers/chromium-bundled/` 构建独立浏览器运行时，强制启用 `--use-mock-keychain`、`--password-store=basic` 与每槽位独立 `user-data-dir`，零系统钥匙串弹窗，与宿主机个人浏览器进程及数据 100% 物理隔离。
2. **每 Worker 私有双槽位与全门禁预检**：每个并发 Worker 拥有独立主会话槽与越权对比副槽（`-b`），支持单账号 `auth_fp` 原地旋转与写时复制（CoW）隔离；全部导航、重放与双角色发包均前置经过 Scope、操作员硬禁令、DNS 防重绑与 Risk Gate #1 审批，且捕获流量统一走 `ingest_attributed_wire_exchanges` 绑定精确 `attempt_id` 与自定义协议提取器。
3. **主世界（Main-World）加解密与网络 Hook 自动预埋**：文档初始化前通过 CDP `Page.addScriptToEvaluateOnNewDocument` 自动注入 `crypto_log.js`、`xhr_log.js` 与 `fetch_log.js`，无感捕获 `CryptoJS`、WebCrypto `crypto.subtle`、`JSEncrypt`、`XMLHttpRequest` 与 `fetch` 的明文载荷、密钥、IV 与动态签名；声明式 `WirePlanStep` 可指定 `via_browser_slot` 借道活体页面签名发包，并由运行时强制核验真实 CDP Network 落线回执。
4. **`OriginSessionBus` 双向实时同步与自定义 RPC 登录识别**：无论是隔离浏览器登录捕获的认证 Cookie / Bearer Token、原生 HTTP 响应签发的会话，还是自定义 JSON RPC 登录网关返回的嵌套令牌，均自动过滤非认证噪音、以 Origin 钉扎格式同步入 `OriginSessionBus` 与 `auth_profiles.json`，毫秒级桥接 `CapabilityContract` 唤醒挂起任务。

---

## 6. 三维指挥舱与 Web 控制台信息架构（`web/src`）

前端基于 React 19 + TypeScript 构建，所有界面状态均为内核账本与运行遥测的实时 SSE 投影：

1. **全局运营与资产工作台（`App.tsx` / `ProgramWorkbench.tsx`）**
   - **仪表盘（Dashboard）**：全局活跃任务态势、实时高风险审批横幅、资产项目概览与建案向导；
   - **资产项目工作台**：统一管理子案件、待晋升发现资产、跨案共享凭证库、有界侦察板、跨案 `EstateGraph` 攻击拓扑与汇总报告；
   - **跨案漏洞库（Findings Library）**：支持多维过滤与 `#/case/<caseId>/findings/<findingId>` 深链直达；
   - **进化中心 / 记忆宫殿 / 系统设置**：可视化查看 `AttemptLifecycleJoiner` 双重稳健评估报表（`/api/evolution/dr-report`）、审批全局只读算子与 `Champion/Challenger` 晋升、管理 `Mind Palace` 机制模板卡及多协议模型服务商。
2. **案件三维指挥舱控制栏（`CaseWorkbench.tsx`）**
   - **编排拓扑分段器**：`全自动深潜 (Autonomous)` / `定向攻坚 (Directed)` / `单兵交互 (Solo)`；
   - **无损在线并发扩缩与热切**：`1x / 2x / 4x / 8x` Worker 在线扩缩（`/mission/scale`）、粘性模型选择器、`[ ↻ 热切应用 ]` 偏离指示与一键 **`单点范围隔离`**（`/scope/isolate`）；
   - **运行期热插拔开关**：在线 `漏洞情报`（`Live` / `OSV` 徽标）、`免审批` 开关与 `Proxy` 上游代理胶囊；
   - **四态诚实执行相位徽标**：实时指示 `Active / Paused`、`Completed`、`WaitingAsyncOob`（等待异步带外回连核验）与 `NeedsOperatorReview`（存在外部阻塞或超时未决项待人工审阅）。
3. **案件左对话右九维深潜工作台**
   - **左栏**：`Lead` 流式交互对话、运行中 `Steering` 实时指令纠偏、快捷审批条与活跃节点脉冲；
   - **右栏九大专业视图**：`执行谱系 (Exec)` · `流量检索、HAR 导入与重放器 (Traffic & Repeater)` · `遥测轨迹与受控凭证库 (Trace & Vault)` · `沙箱工作区 (Workspace)` · `业务认知、假设与风险矩阵 (Cognition & Risk Matrix)` · `反应式攻击图 (Attack Graph)` · `方法与动作级端点覆盖 (Endpoints)` · `漏洞与验证规约 (Findings & PoC)` · `策略、禁令与审批 (Policy & Approvals)`；
   - **不可变产物抽屉（`ArtifactDrawer.tsx`）**：支持双侧 `http+json` 原始报文检视、大 JSON 保真预览、一键送入重放器与脱敏/原始 cURL 复制。
