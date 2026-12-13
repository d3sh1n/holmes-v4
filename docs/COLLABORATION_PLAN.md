# Holmes v4 工程规范、质量门禁与自动化验收矩阵（Engineering Standards & Verification Matrix）

> 架构版本：`v4.6`
> 质量基线：全工作区 **`344/344` 裸并发单元与集成测试** · **`14/14` `enterprise-v3` 零 Token 标尺自检** · `cargo clippy -D warnings` 零警告 · `tsc && vite build` 零错误
> 关联文档：[项目设想与架构蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器设计](AGENT_AND_BROWSER_DESIGN.md) · [认知模型与证据数据面设计](COGNITIVE_ARCHITECTURE_OPTIMIZATION.md) · [声明式工作流与价值调度设计](WORKFLOW_ARCHITECTURE_NEXT_GEN.md)

---

## 1. 工程定位与完成定义（Definition of Done）

本文档定义 `holmes-v4` 的工程研发准则、安全脱敏红线、五道自动化质量门禁以及各子系统的回归测试验收矩阵。平台内任何架构能力均以**确定性代码落地 + 本地回环端到端自动化测试通过**作为唯一完成标准。

每项架构特性合入主分支必须同时满足以下四项刚性准则：

1. **结构化代码门禁优先**：凡涉及授权范围、角色权限边界、会话隔离、预算控制、正向复现验证或负向结案反证的不变量，均须在 `holmes-kernel`、`holmes-runtime` 或 `holmes-agent` 中实现确定性代码校验。
2. **纯本地回环夹具（Loopback Fixture）验证**：全量自动化测试严禁访问公网或第三方服务，统一在 `127.0.0.1:0` 上拉起临时 HTTP / TLS / SSE / WebSocket / OOB 模拟靶标，精确断言真实线缆报文与副作用计数。
3. **追加写账本向后兼容（Append-Only Replay Invariance）**：新增事件与结构体字段统一保证历史 `events.jsonl` 零改写无损重放（`#[serde(default)]` + 确定性兼容映射），且冷重放与热增量尾重放产出逐字节一致的规范化状态。
4. **五道全仓质量门禁全绿**：
   - **格式化检查**：`cargo fmt --all --check` 零差异；
   - **静态分析与跨层能力封锁**：`cargo clippy --workspace --all-targets -- -D warnings` 零警告（含 `clippy.toml` 与 `#![forbid(clippy::disallowed_methods)]` 编译期特权构造封锁）；
   - **全工作区裸并发回归测试**：`cargo test --workspace`（不限制测试线程数）全量通过（当前 **`344/344`**）；
   - **可证伪靶场标尺自检**：`cargo run -p holmes-server --bin holmes -- eval-ablation --self-check` 的 **`14/14`** 项确定性断言全部通过；
   - **前端类型与内嵌产物构建**：`npm --prefix web run build`（`tsc` 类型检查 + Vite 生产打包）零错误。

---

## 2. 核心工程与安全卫生准则

1. **靶标脱敏与零生产凭据红线**
   - 源码、注释、测试夹具、设计文档及提交历史中严禁出现真实客户企业域名、真实手机号、明文密码或生产环境认证 Token；所有测试统一采用 `127.0.0.1`、`example.com`、`acme.test`、`10000000000` 等合成标识符；
   - 账本与 `ParameterDataflowGraph` 严禁持久化明文 Cookie 或 Bearer 密钥，一律通过不透明 `SecretMaterialRef` 引用受控凭证保险箱或内存 `OriginSessionBus`。
2. **单一事实源与可重建衍生投影**
   - 严禁在 `holmes-server` 或前端引入绕过 `CaseStore` / `RuntimeBroker` 的状态变更路径；
   - `EstateGraphStore`（`estate.sqlite`）、`ProjectionSqliteIndex`（`projection_index.sqlite`）与 `RECON_STATE.md` 必须保持带原子 `(revision, head_hash)` 水位的可删除重建属性，投影异常时绝不推进成功水位。
3. **前缀缓存稳定性与不可信数据隔离**
   - 系统提示词、冻结工具 Schema 与 `ContextCompiler` 的 `messages[0]` 同源稳定前缀不得掺入随每次 `revision` 抖动的易变字段，亦不得在 `messages[0]` 与 `messages[1]` 之间重复序列化同一稳定透镜字段；
   - 所有来自目标网络、灰度文件或浏览器 DOM 的输出必须经过 `fold_tool_output` 协议感知折叠与 `spotlight_untrusted_tool_output` 不可信数据面标记。

---

## 3. 全栈子系统与自动化测试验收矩阵

工作区测试套件覆盖 `holmes-kernel`（`82` 项）、`holmes-runtime`（`63` 项）、`holmes-agent`（`162` 项：`161` 项库测试 + `1` 项跨层集成测试）与 `holmes-server`（`37` 项），总计 **`344` 项**：

| 模块编号 | 核心架构子系统 | 主要源码路径 | 代表性回归测试 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **K1** | BLAKE3 哈希链追加账本、篡改隔离、增量尾重放缓存与符号链接防逃逸 | `crates/holmes-kernel/src/{store.rs, cache.rs, events.rs}` | `ledger_integrity_tamper_detection_cache_tail_replay_and_queries`<br>`symlink_ledger_and_artifact_are_rejected_fail_closed` | ✅ |
| **K2** | 宏观 6-Band 战术秩序、可观测 VoI 价值调度器、闭合假设自动剪枝与 `Goal.created_by_role` 防自授特权 | `crates/holmes-kernel/src/{state/scheduler.rs, cognition.rs, projection/}` | `reactive_dag_gating_auto_gap_bridging_parked_wakeup_and_best_first_scoring`<br>`vo_i_scheduler_prioritizes_entropy_and_prunes_closed_hypothesis_intents` | ✅ |
| **K3** | `AssetProgram` 两级资产组织、单点 `solo-<case_id>` 硬隔离、统一脱敏器与 `MindPalace`（含 `MechanismTemplate`） | `crates/holmes-kernel/src/{program.rs, redact.rs, mind_palace.rs}` | `mind_palace_acl_ttl_revocation_and_case_import`<br>`asset_program_mounts_multiple_cases_and_shares_scope_vault_and_cognition` | ✅ |
| **K4** | 方法与动作级覆盖账本（`OriginProtocolExtractors`、256 `op:*` 独立槽位、动态业务信封现算）及二维风险矩阵 | `crates/holmes-kernel/src/{model/endpoint.rs, state/}` | `endpoint_ledger_folds_observations_by_template_vector_and_role`<br>`dynamic_envelope_recalibration_withdraws_soft_denied_200_from_coverage` | ✅ |
| **K5** | 冷热双层跨案资产关系图谱 `EstateGraphStore v2`（`SQLite WAL + petgraph`，技术栈指纹 `TechnologyFingerprint` + 认证机制 `AuthMechanism` 拓扑边、$k$-hop 与最短攻击路径检索） | `crates/holmes-kernel/src/estate/` | `estate_graph_sync_delta_khop_shortest_path_and_program_isolation`<br>`estate_multi_case_same_primitive_id_revocation_four_path_parity` | ✅ |
| **K6** | 三层受控自演进仓 `PlatformEvolutionStore`、`AttemptLifecycleJoiner` 含 SUTVA 膨胀的双重稳健 LCB Bandit 路由、`operator_pinned` 免疫通道、`SoftQuarantine` 与 `Champion/Challenger` 门禁 | `crates/holmes-kernel/src/{evolution.rs, experience_telemetry.rs}` | `evolution_store_operator_audit_hash_chain_and_playbook_matching`<br>`test_ws3_doubly_robust_lcb_bandit_r4_operator_pin_r5_soft_quarantine_and_palace_decay` | ✅ |
| **K7** | 一等 `Attempt`、`EvidenceLink`、`AttemptSettlementCommitted` 原子栅栏、`canonical_claim_hash` 绑定、七级覆盖权威、有界 `ReconMemory` 与常驻增量 `ProjectionSqliteIndex` | `crates/holmes-kernel/src/{attempt.rs, recon_memory.rs, projection_sqlite.rs, state/}` | `attempt_settlement_committed_fencing_blocks_zombie_zero_partial_mutations`<br>`hypothesis_deep_evidence_backing_and_finding_claim_hash_invalidation`<br>`wp6_projection_sqlite_index_delete_and_rebuild_and_atomic_watermark` | ✅ |
| **K8** | 零明文秘密 `ParameterDataflowGraph`（`SecretMaterialRef`）、二层按需 `WorkflowStateGraph`（写 A 读 B）、强类型 `CapabilityContract` / `PrerequisiteSet` / `CrossOriginTrustEdge` 与冻结验证规约编译 | `crates/holmes-kernel/src/{dataflow.rs, workflow_state.rs, wire_plan.rs, state/}` | `workflow_state_graph_activates_on_demand_and_pairs_cross_endpoint_denials`<br>`capability_contract_expiry_and_scoped_cross_origin_trust_edges` | ✅ |
| **R1** | Risk Gate #1（Scope 归一化、最小 CIDR 展开、DNS 防重绑、实时审批、透明代理首字节 TLS `0x16` 防走私、短信防轰炸与硬禁令全通道拦截） | `crates/holmes-runtime/src/{broker/, approval.rs, proxy/}` | `operator_bans_bind_every_actor_and_lifting_restores_access`<br>`egress_proxy_refuses_banned_paths_and_banned_hosts`<br>`wave2_dns_ssrf_streaming_redirects_sms_symlink_socks_and_verifier_guards` | ✅ |
| **R2** | 双层混合 Truth Gate #2（无副作用热态 Tier-1 预检 `finding_preflight_receipts`、干净上下文多域重放、Gate A/B 同形哨兵与独立信号量 `BlindJudge`） | `crates/holmes-runtime/src/broker/verifier/`<br>`crates/holmes-agent/src/graph/nodes/verifier.rs` | `tier2_narrative_blind_judge_anti_sycophancy_and_fn_rescue_e2e`<br>`multi_domain_verification_runner_promotes_verified_and_falsifies_fake_findings` | ✅ |
| **R3** | Zero-Keyring 原生 Rust CDP 隔离浏览器引擎、主世界加解密/网络 Hook 注入与统一归因线缆入账 | `crates/holmes-runtime/src/{browser/, browser_bundle.rs}` | `native_cdp_browser_hooks_attributed_capture_and_intel_guard_synergy` | ✅ |
| **R4** | 原生受控并发 `http_batch`、沙箱脚本回执采集与 `search_traffic` / HAR 1.2 检索管线 | `crates/holmes-runtime/src/{broker/http_client.rs, traffic.rs, sandbox.rs}` | `http_batch_is_gated_bounded_and_stops_on_waf`<br>`script_receipts_are_harvested_as_self_reported_evidence` | ✅ |
| **R5** | 在线情报出站防泄密守卫、公网 IP 钉扎 `web_fetch` 与摄入外部情报后的宿主机执行机械门禁 | `crates/holmes-runtime/src/{broker/, web_fetch.rs}`<br>`crates/holmes-agent/src/web_intel.rs` | `search_channels_apply_domain_contracts_and_zero_leak_egress_guard` | ✅ |
| **R6** | 有界闭合白名单灰盒路由发现（`web_greybox`）、独立端口因果 `PersistentOobDaemon` + 单次触发状态轮询 `AsyncStatePoll`、原生 RFC 9113 `H2SinglePacket` / `H1LastByte` 并发竞态（`raw_race_transport`）、按需白盒图谱切片 `code_graph_query` 与后台异步 Fuzzing `manage_fuzz_campaign` | `crates/holmes-runtime/src/{web_greybox.rs, oob_daemon.rs, code_graph.rs, fuzz_runner.rs, broker/raw_race_transport.rs}` | `test_ws2_true_rfc9113_h2_single_packet_coalescing_and_async_state_poll`<br>`test_ws4_code_graph_query_slicer_zero_blackbox_overhead_and_async_fuzz_crashtrace` | ✅ |
| **R7** | 图灵不完备 `WirePlanSpec` 执行器（`WirePlanExecution` 断点幂等恢复、三层安全 `{{graph:...}}` 解析）、`DifferentialExperiment` 对称编译执行与双向 `OriginSessionBus`（`via_browser_slot` CDP 落线校验） | `crates/holmes-runtime/src/{broker/wire_plan.rs, session_bus.rs, broker/passive_harvest.rs}` | `wire_plan_execution_idempotent_resume_and_differential_experiment_symmetry`<br>`origin_session_bus_cow_isolation_and_via_browser_slot_cdp_verification` | ✅ |
| **A1** | 多协议流式 LLM 客户端（OpenAI/OpenCode/GLM/DeepSeek、Anthropic、Gemini）、流退化看门狗与 `task_local` VIP 抢占双信号量 | `crates/holmes-agent/src/provider.rs` | `opencode_protocol_and_stream_degeneration_guards_work`<br>`streaming_accumulators_handle_fragmented_openai_anthropic_and_gemini_sse` | ✅ |
| **A2** | 事件驱动 `GraphReactor`（`E0`–`E8` + 流式 `E2.5` 微反证 + 流式 `E7.5 EstateChainSynthesizer` + 写者优先排空栅栏 `DrainBarrier`）、两阶段 `TurnRunner`、跨步变量规范化编译器与 `PortfolioBudgetController` | `crates/holmes-agent/src/{graph/, loop_engine/, tools/findings/}` | `test_ws1_cross_origin_r1_anchor_curator_r2_and_uniform_200_envelope`<br>`test_c4_origin_drain_barrier_livelock_elimination_and_r5_r6_interactions`<br>`v4_5_workflow_architecture` | ✅ |
| **A3** | 内容寻址双段前缀 `ContextCompiler`（`PrefixCacheAddress`）、协议感知输出折叠、聚光灯防注入与 `attempt_id` 精确 `StallGuard`（含 `Refuted` 科学证伪积分） | `crates/holmes-agent/src/{context/, prompts/, stall_guard.rs}` | `kv_cache_breakpoints_content_addressed_prefix_and_zero_duplicate_lens`<br>`stall_guard_attempt_exact_attribution_and_scientific_refutation_credit` | ✅ |
| **A4** | `0-Token` `AttemptWireReceipt` 机械预结算、`open_seams` 热浏览器槽位交接、Truth Gate #3 反证核验与 `Completed / WaitingAsyncOob / NeedsOperatorReview` 诚实完测 | `crates/holmes-agent/src/{tools/cognition/settlement.rs, graph/reactor/critic.rs}` | `truth_gate_3_mechanical_presettlement_e25_micro_critic_and_waiting_oob` | ✅ |
| **E1** | `enterprise-v3` 多源异构可证伪评测靶场（15 真值 `G1..G13, FN1..FN2` + 8 诱饵 `D1..D4, FN3..FN6` + `HttpRace / AsyncOob` L2 重放裁决 + `14/14` 零 Token 自检） | `crates/holmes-agent/src/bench_enterprise.rs` | `eval_arms_flags_and_markdown_only_carry_measured_numbers`<br>`eval_fixture_ground_truth_and_decoys_trigger_only_through_their_requests` | ✅ |
| **W1–W3** | 受控认证网关、默认脱敏 MD/JSON/SARIF 2.1.0 报告、两级资产工作台与三维指挥舱（`MissionMode`、在线无损并发热扩缩、热插拔情报与进化审批接口） | `crates/holmes-server/src/{auth.rs, routes/, report.rs}`<br>`web/src/components/` | `directed_mode_skips_blind_seed_and_enforces_e8_falsification_gate`<br>`mission_modes_online_scale_and_evolution_promotion_routes` | ✅ |

---

## 4. 后续架构演进待办（Backlog）

| 待办编号 | 演进方向 | 架构设计要点 | 优先级 |
| :--- | :--- | :--- | :---: |
| `ARCH-PRE-ROUTE-401-FILTER` | **全局前置 `401` 网关的鉴权缺口去噪** | 对路由匹配前统一返回 `401` 的网关（随机 Canary 亦返回 `401`），在非契约猜测路径上抑制 `Gap` 登记，仅针对有前端契约或流量锚点的真实路由触发凭证解锁自动链 | P1 |
| `ARCH-FRONTEND-BACKEND-ORIGIN-MAP` | **前后端多端口部署下的相对 API 契约归属消歧** | 当静态前端 Origin 的构建产物显式声明跨端口 API 基址时，自动将提取到的相对写路由绑定至后端 API Origin，避免在纯静态源下生成未探测写端点 | P1 |
| `ARCH-MULTI-MODEL-V3-BENCH` | **多模型家族 `enterprise-v3` 四臂标准化基准矩阵** | 在固定 Token 预算与隔离回环环境中运行 `holmes eval-ablation --arms A,B,C,D --runs 3`，采样多模型家族在 15 项多源真值上的 `L2` 召回率、`False Narrowed` 率与单洞成本 | P2 |
| `ARCH-UI-WIRE-DIFF-DRAWER` | **对照实验与跨角色报文左右分栏 JSON 字段级 Diff 视图** | 在前端 `Traffic` 与 `Findings` 抽屉中，对 `DifferentialExperiment`、`auth_diff_probe` 与 `HttpSequence` 的基线臂、扰动臂与读回臂提供字段级高亮对比 | P2 |
| `ARCH-STATE-STRUCTURAL-SHARING` | **超万级事件长会话 `CaseState` 持久化结构共享** | 在追加写快照缓存中引入结构共享集合（`im`）或冷热执行分区，进一步压低 `10k+` 事件规模下的单次折叠内存拷贝开销 | P2 |

---

## 5. 常用开发与验证命令参考

```bash
# 1. 代码格式化检查与全工作区零警告静态分析
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. 运行全工作区 344 项裸并发单元与跨层集成测试
cargo test --workspace

# 3. 运行 enterprise-v3 多源靶场零 Token 自检（14/14 断言）与四臂脚本化消融核验
cargo run -p holmes-server --bin holmes -- eval-ablation --self-check
cargo run -p holmes-server --bin holmes -- eval-ablation --scripted --runs 2 --out /tmp/holmes-eval-scripted

# 4. 构建前端静态包并编译内嵌单文件 Release 二进制
npm --prefix web run build
cargo build --release -p holmes-server --bin holmes

# 5. 预打包独立隔离的 Holmes Chromium 浏览器运行时（可选）
./target/release/holmes browser-pack --root <DATA_DIR>

# 6. 真实模型四臂消融评测（需配置 LLM Provider；可先通过 --plan 预览矩阵与预算）
./target/release/holmes eval-ablation --plan
./target/release/holmes eval-ablation --arms A,B,C,D --runs 3
```
