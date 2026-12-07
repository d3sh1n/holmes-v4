# Holmes v4 工程协作规范与演进工作台账（Collaboration Charter & Engineering Ledger）

> 状态：活跃维护（`v4.5` 基线全绿 · `198/198` 工作区测试 + `13/13` 标尺自检）
> 最后更新：2026-12-07（Asia/Shanghai，`#91`–`#107` 全量收口：四层反应式 `GraphReactor`、冷热 `EstateGraphStore`、零变异 KV 缓存与聚光灯防注入、Truth Gate #3 负向结案证伪与 `TacticalPhase` 五级战术分期、三维指挥舱 `MissionMode` 与运行期热插拔情报）
> 关联文档：[项目设想与产品蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器详细设计](AGENT_AND_BROWSER_DESIGN.md)

---

## 1. 文档定位与“完成定义（Definition of Done）”

本文档是 `holmes-v4` 仓库**工程协作纪律、模块验收状态与演进待办的唯一权威台账**。设计文档描述架构与机制原理，某项能力是否真正“完成”，严格以**源码落地 + 可复现自动化测试全绿**为准。

一项工程切片标记为 `✅ 已完成` 必须同时满足：
1. **结构化实现优先于纯提示词劝导**：涉及安全边界、角色分权、队列防跑偏、战术优先级或结案契约的改动，必须在 `holmes-kernel` / `holmes-runtime` / `holmes-agent` 代码层具备确定性门禁；
2. **本地回环夹具（Loopback Fixture）端到端验证**：所有自动化测试严禁向公网或真实第三方目标发包，一律使用 `127.0.0.1:0` 临时 TCP/HTTP/SSE/WebSocket 模拟服务验证真实线缆行为与副作用计数；
3. **历史账本无损重放兼容**：历史 `events.jsonl` 必须保持 100% 向后兼容重放（`corrupt_cases == 0`），新增结构字段统一提供 `#[serde(default)]` 与重放归一化；
4. **五项全仓门禁全绿**：
   - 代码格式化：`cargo fmt --all --check` 零差异；
   - 前端类型与打包（若触及 `web/`）：`cd web && npm run build`（`tsc` 零错误 + Vite 生产包输出成功）；
   - 静态分析门禁：`cargo clippy --workspace --all-targets -- -D warnings` 零警告；
   - 后端全量测试：`cargo test --workspace` 全工作区单元与端到端集成测试全部通过（当前基线 `198/198`）；
   - 可证伪标尺自检：`holmes eval-ablation --self-check` 的 `13/13` 项零 Token 确定性自检全部通过（返回 `0`）。

---

## 2. 研发与多智能体协作铁律

1. **一次一切片、指令驱动推进**
   - 每次迭代聚焦明确的工作项切片，先核对涉及的 Crate 与既有单测断言，修改后在同一批次完成五门禁回归校验，不在未经确认时擅自重构无关模块。
2. **严守靶标脱敏与隐私红线**
   - 代码注释、测试夹具、提交记录、设计文档及经验卡片中，**严禁硬编码真实客户企业域名、真实手机号、明文口令或生产环境会话 Token**；测试统一使用 `127.0.0.1`、`example.com`、`acme.test`、`10000000000` 等合成标识。
3. **单一事实源保护**
   - 禁止在 `holmes-server` 或前端引入绕过 `CaseStore` / `RuntimeBroker` 的状态写路径；衍生图谱（`EstateGraphStore`）必须保持可从 `events.jsonl` 100% 幂等重建。
4. **长会话上下文、KV 缓存与磁盘卫生**
   - `Lead`、`Strategist` 与 `Worker` 的系统提示词前缀与工具排序必须保持跨轮次静态零变异，严禁将随 `revision` 变化的字段塞回 System Prompt 破坏服务端 KV Cache；
   - 工具输出统一经过协议感知折叠（`fold_tool_output`）与不可信数据聚光灯标记（`spotlight_untrusted_tool_output`）；验证完成后及时清理临时编译缓存目录，避免数十 GB 编译产物堆积占满磁盘。

---

## 3. 核心能力模块与自动化测试验收矩阵

工作区包含覆盖 `holmes-kernel`（48 项）、`holmes-runtime`（40 项）、`holmes-agent`（82 项）与 `holmes-server`（28 项）共 **`198` 项**单元与端到端集成测试：

| 模块编号 | 子系统能力 | 核心源码位置 | 关键回归测试（节选） | 当前状态 |
| :--- | :--- | :--- | :--- | :---: |
| **K1** | 哈希链追加账本、篡改检测、增量尾重放缓存与符号链接防逃逸 | `crates/holmes-kernel/src/{store.rs, cache.rs, events.rs}` | `ledger_integrity_tamper_detection_cache_tail_replay_and_queries`<br>`symlink_ledger_and_artifact_are_rejected_fail_closed` | ✅ 已完成 |
| **K2** | 反应式 `Primitive ⇄ Gap` 攻击图、五级 `TacticalPhase` 字典序调度、`Goal.created_by_role` 防自授特权与 `ScopedContextLens` | `crates/holmes-kernel/src/{state.rs, projection.rs, cognition.rs}` | `reactive_dag_gating_auto_gap_bridging_parked_wakeup_and_best_first_scoring`<br>`issue_106_v45_truth_gate_3_tactical_phase_and_verdict_invariants` | ✅ 已完成 |
| **K3** | `AssetProgram` 顶层资产共享、统一内核脱敏器（`redact.rs`）与 `MindPalace` ACL/TTL/撤销机制 | `crates/holmes-kernel/src/{program.rs, redact.rs, mind_palace.rs}` | `mind_palace_acl_ttl_revocation_and_case_import`<br>`asset_program_mounts_multiple_cases_and_shares_scope_vault_and_cognition` | ✅ 已完成 |
| **K4** | 方法级端点覆盖账本（含 `req_header_names` / `req_body_keys` / `response_envelope_deny_hint` 与 $O(1)$ 双索引）、二维风险覆盖矩阵与 HAR 流量折叠 | `crates/holmes-kernel/src/{model.rs, state.rs, projection.rs}` | `endpoint_ledger_folds_observations_by_template_vector_and_role`<br>`risk_coverage_ledger_and_imported_traffic_fold_cleanly` | ✅ 已完成 |
| **K5** | 冷热双层跨案资产图谱 `EstateGraphStore`（`SQLite WAL` + 内存 `petgraph`，按 `program_id` 硬隔离与增量水位线投影） | `crates/holmes-kernel/src/estate.rs` | `estate_graph_sync_delta_khop_shortest_path_and_program_isolation` | ✅ 已完成 |
| **K6** | 平台三层受控自演进仓 `PlatformEvolutionStore`（BLAKE3 哈希链 `audit.jsonl`、Python/Bash 只读算子静态审计、版本化 Playbooks 与 `EvolutionTuning`） | `crates/holmes-kernel/src/evolution.rs` | `evolution_store_operator_audit_hash_chain_and_playbook_matching` | ✅ 已完成 |
| **R1** | Risk Gate #1（Scope 校验、最小 CIDR 展开、DNS 防重绑、实时审批流、透明代理首字节 TLS `0x16` 防走私、短信防轰炸、操作员硬禁令全通道拦截与在途即时中止） | `crates/holmes-runtime/src/{broker.rs, approval.rs, proxy.rs}` | `operator_bans_bind_every_actor_and_lifting_restores_access`<br>`egress_proxy_refuses_banned_paths_and_banned_hosts`<br>`wave2_dns_ssrf_streaming_redirects_sms_symlink_socks_and_verifier_guards` | ✅ 已完成 |
| **R2** | 双层混合 Truth Gate #2（Tier 1 五域确定性重放含 `HttpSequence` 多步状态差分 + Gate A/Gate B 随机同形哨兵 + Tier 2 `BlindJudge` 去叙事盲审 Wire-First 铁律） | `crates/holmes-runtime/src/broker.rs`<br>`crates/holmes-agent/src/graph/nodes/verifier.rs` | `issue_88_tier2_narrative_blind_judge_anti_sycophancy_and_fn_rescue_e2e`<br>`multi_domain_verification_runner_promotes_verified_and_falsifies_fake_findings` | ✅ 已完成 |
| **R3** | Zero-Keyring 原生 Rust CDP 隔离浏览器引擎（`browser_*` + `mcp__chrome-hook__*` 兼容、主世界加解密/XHR/Fetch Hook 注入与 Origin 钉扎会话入库） | `crates/holmes-runtime/src/{browser_cdp.rs, browser_bundle.rs, vault.rs}` | `issue_93_intel_guard_synergy_and_native_browser_tools` | ✅ 已完成 |
| **R4** | 原生并发 `http_batch`、`tools/holmes_http.py` 脚本回执采集与 `search_traffic` / HAR 1.2 导入引擎 | `crates/holmes-runtime/src/{broker.rs, traffic.rs, sandbox.rs}` | `http_batch_is_gated_bounded_and_stops_on_waf`<br>`script_receipts_are_harvested_as_self_reported_evidence` | ✅ 已完成 |
| **R5** | 在线情报出站防泄密守卫、公网 IP 钉扎 `web_fetch`、摄入后宿主机执行机械门禁与模式审批协同 | `crates/holmes-runtime/src/{broker.rs, web_intel.rs}`<br>`crates/holmes-agent/src/web_intel.rs` | `issue_90_search_channels_apply_their_domain_contracts_and_require_a_real_search_call`<br>`issue_90_review_fixes_structured_routing_supervisor_mcp_gate_xsearch_and_incomplete_budget` | ✅ 已完成 |
| **A1** | 多协议流式 LLM 客户端（OpenAI/OpenCode/GLM/DeepSeek、Anthropic、Gemini）、流退化防护与 `task_local` VIP 抢占双信号量 | `crates/holmes-agent/src/provider.rs` | `opencode_protocol_and_stream_degeneration_guards_work`<br>`streaming_accumulators_handle_fragmented_openai_anthropic_and_gemini_sse` | ✅ 已完成 |
| **A8** | 事件驱动 `GraphReactor`（`E0`–`E8` 纯谓词触发、持久化游标、`E4/E6` 自动编审、`E7` 资产图谱同步）与统一两阶段 `TurnRunner` | `crates/holmes-agent/src/{graph/, loop_engine/}` | `issue_101_slice4_worker_propose_to_e3_e4_closed_loop_cursor_restart_and_joinset_drain`<br>`issue_101_slice2_turn_runner_two_phase_settlement_and_worker_stream_watchdog` | ✅ 已完成 |
| **A9** | 零变异 KV 缓存前缀、多协议缓存断点、ADK 协议折叠、数据面聚光灯防注入与 `E5:metacognitive_pivot` 元认知转向 | `crates/holmes-agent/src/{context/, prompts/, loop_engine/runner.rs}` | `issue_102_slice1_kv_cache_breakpoints_frozen_tools_and_cached_token_metrics`<br>`issue_103_adk_context_pipeline_protocol_folding_spotlighting_and_decluttered_prompts` | ✅ 已完成 |
| **A10** | Truth Gate #3 五态 `SettlementVerdict` 六项负向反证门禁、`E8 FalsificationCritic` 反证抽检与 `Completed / NeedsOperatorReview` 诚实收敛 | `crates/holmes-kernel/src/state.rs`<br>`crates/holmes-agent/src/{tools.rs, graph/reactor.rs}` | `issue_106_v45_truth_gate_3_e8_critic_and_tactical_priority_e2e` | ✅ 已完成 |
| **E1** | `enterprise-v2` 可证伪靶场标尺（11 真值含 `FN1/FN2/G9` + 4 诱饵 + `False Narrowed` 计数 + 四臂 `A/B/C/D` + `13/13` 零 Token 自检） | `crates/holmes-agent/src/bench_enterprise.rs`<br>`crates/holmes-server/src/main.rs` | `eval_arms_flags_and_markdown_only_carry_measured_numbers`<br>`eval_fixture_ground_truth_and_decoys_trigger_only_through_their_requests` | ✅ 已完成 |
| **W1–W3** | 安全网关、脱敏 SRC/JSON/SARIF 报告、双层工作台与 **三维指挥舱（`MissionMode`、`ActiveMissionProfile`、`TurnHooks::refresh_tools` 热插拔情报）** | `crates/holmes-server/src/{auth.rs, routes.rs, report.rs}`<br>`web/src/components/CaseWorkbench.tsx` | `issue_107_directed_mode_skips_blind_seed_and_enforces_e8_falsification_gate`<br>`issue_107_mission_modes_persistence_active_profile_and_hot_web_intel_toggle` | ✅ 已完成 |

---

## 4. 已交付关键演进台账（Milestone Log）

| 日期 | 切片 / 工单 ID | 交付摘要 | 验证结果 |
| :--- | :--- | :--- | :--- |
| 2026-11-24 | `BROWSER-FUSE-1` / `CURATOR-1` | 内置隔离 Chromium 动态 Hook 体系与第五角色 `ActorRole::Curator` 同源归并编审落地 | 55/55 工作区测试全绿 |
| 2026-11-25 | `CURATOR-VIP-2` / `ARCH-GOV-6` | `tokio::task_local!` VIP 抢占双信号量通道、`<20ms` 规则预归并、`Supervisor` 硬工具隔离、单一规划权、`2x` 队列背压与反学术普查门禁 | 57/57 工作区测试全绿 |
| 2026-11-27 | `P4-S0` ~ `P4-S3` | 操作员禁令下沉内核 `deny_rules` 全通道拦截、`enterprise-v1` 可证伪标尺、方法级端点覆盖账本、原生 `http_batch`、谱系胶囊与 0-Token `StallGuard` | 82/82 工作区测试全绿；自检 11/11 |
| 2026-11-30 | `GH-ISSUES-1-82` | 多轮全栈安全与并发审计收口：DNS 防重绑、首字节 TLS `0x16` 防明文走私、MITM CA 优先证书链、`leases.json` 租约旁路持久化、多级公共后缀防撞库与报告默认脱敏 | 93/93 工作区测试全绿；`cargo audit` 0 告警 |
| 2026-12-02 | `GH-ISSUES-84-87` | 一处修复准则（`origin_config` / `namespace_policy` / `root_cause_key` 同根因自动归并）、`web_surface_probe` 两跳动态 Chunk 与 API 前缀拼接、Gate A/Gate B 随机同形哨兵反伪越权 | 112/112 工作区测试全绿；自检 11/11 |
| 2026-12-03 | `GH-ISSUES-88-90` | 双层混合 Truth Gate #2（`HttpSequence` 多步序列 + `BlindJudge` 去叙事盲审与 `NeedsRepair` 自愈）、跨源同批次端点聚合防遮蔽、受防泄密守卫与宿主机执行门禁保护的原生在线 `Web Intel` | 128/128 工作区测试全绿；自检 11/11 |
| 2026-12-04 | `GH-ISSUES-91-96` | 零接触种子保护与战略摘要瘦身（`#91`）；Zero-Keyring 原生 Rust CDP 浏览器引擎（`#93`）；统一内核脱敏器与 Origin 钉扎外部凭证库；二维实证风险覆盖矩阵、HAR 流量导入与 `search_traffic`（`#94/#95`）；平台三层受控自演进仓 `PlatformEvolutionStore`（`#83`）；OpenCode 多路由协议与流退化守卫（`#96`） | 152/152 工作区测试全绿；自检 11/11 |
| 2026-12-05 | `GH-ISSUES-97-101` | IP/网段最小 CIDR 精确展开（`#97`）、同应用族主机别名归并（`#98`）、主动搁置披露 `### 被搁置方向`（`#99`）、推理耗尽自愈与原子遥测（`#100`）；**`#101` 四层反应式架构重构**（两阶段 `TurnRunner`、事件驱动 `GraphReactor` `E0`–`E7` 与冷热双层跨案图谱 `EstateGraphStore`） | 175/175 工作区测试全绿；自检 11/11 |
| 2026-12-06 | `GH-ISSUES-102-105` | 零变异静态提示词前缀、多协议 KV Cache 断点、洁净室情报与信息匮乏元认知转向（`#102`）；ADK 协议感知折叠与数据面聚光灯防注入（`#103`）；认知到参谋闭环与消除 `E1/E5` 脑裂（`#104`）；基于覆盖账本的 `E8` 完测门禁与执行相位审计（`#105`） | 190/190 工作区测试全绿；自检 11/11 |
| 2026-12-07 | `GH-ISSUE-106` (`d7e497c`) | **Holmes v4.5 方法论核心落地**：Truth Gate #3 五态 `SettlementVerdict` 与 6 项负向结案反证铁律（请求头/体键对称、响应信封拒绝识别、$O(1)$ 线缆索引）、`E8 FalsificationCritic` 抽检与 `int-critic-*` 打回重测、`NeedsOperatorReview` 诚实阶段收敛、五级 `TacticalPhase` 字典序调度、`Goal.created_by_role` P0 守卫与 `enterprise-v2` 标尺（11 真值 / `13/13` 自检 / Arm D） | 196/196 工作区测试全绿；自检 13/13 |
| 2026-12-07 | `GH-ISSUE-107` (`5262329`) | **三维指挥舱（3D Mission Control Pod）全栈重构**：新增持久化 `MissionMode`（`Autonomous` 全自动深潜 / `Directed` 定向攻坚 / `Solo` 单兵交互）、`ActiveMissionProfile` 运行态偏离检测与 `[ ↻ 热切应用 ]`、`TurnHooks::refresh_tools` 零缓存退化运行期 `漏洞情报` 热插拔及内置 `OSV` 降级徽标 | **198/198** 工作区测试全绿；`clippy -D warnings` 0 警告；自检 **13/13**；`tsc && vite build` 通过 |

---

## 5. 下一阶段演进待办池（Backlog）

后续新需求请先在此表登记编号、触及模块与可证伪验收标准后再行编码：

| 待办 ID | 演进方向 | 设计要点与预期收益 | 优先级 |
| :--- | :--- | :--- | :---: |
| `P45-PRE-ROUTE-401-GAP` | **全局前置 `401` 路由的 `auto-gap` 智能去噪** | 针对未登录时在路由匹配前统一返回 `HTTP 401` 的后端（连随机 Canary 路径与猜测路径均返回 `401`），对 `holmes-canary-*` 及非契约盲猜路径跳过 `auto-gap-auth-*` 登记，消除凭证解锁后派发无效 `404` Autochain 任务的轮次损耗 | P1 |
| `P45-VERDICT-ERGONOMICS` | **`complete_intent` 裁决 Schema 容错顺滑化** | 为 `OpaqueBlockerKind::Soft404OrFault` 补充 `#[serde(alias = "soft_404_or_fault")]` 兼容常见大模型蛇形输出，并在 `Broken.evidence_hashes` 中统一支持 `12` 位短哈希前缀自动展开，减少结算阶段 `1~2` 轮自愈重试 | P1 |
| `P45-FRONTEND-ORIGIN-API` | **双端口前后端分离场景下相对 API 契约归属消歧** | 当 `:18080` 前端 Bundle 声明了明确跨端口 `NEXT_PUBLIC_API_URL`（如 `:3333`）时，避免将纯后端相对写路径重复挂在前端静态/SSR Origin 名下产生幽灵 `unprobed_write_endpoints` | P1 |
| `P45-MULTI-MODEL-BENCH` | **多模型家族 `enterprise-v2` 四臂消融基准表** | 在固定 Token 预算与一次性沙箱中运行 `holmes eval-ablation --arms A,B,C,D --runs 3`，产出 GLM / Claude / GPT / Gemini 的中位数检出率、`False Narrowed` 率与单洞成本横向基线 | P2 |
| `P4-UI-DIFF-VIEW` | **多角色越权报文并排字段级 Diff 视图** | 在前端 `Traffic` 与 `Findings` 详情抽屉中，对 `auth_diff_probe` 与 `HttpSequence` 的 `owner / attacker / anonymous` 报文组提供左右分栏 JSON 字段级高亮对比 | P2 |
| `P4-LEDGER-APPEND-COST` | **万级事件超长会话账本追加结构共享优化** | 当前追加写会克隆 `CaseState` 集合视图；可通过 `im` 持久化数据结构或冷热执行列表分层进一步降低 `10k+` 事件规模下的单次追加耗时 | P2 |

---

## 6. 常用开发与验证命令速查

```bash
# 1. 代码格式化与全工作区零警告静态检查
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. 运行全工作区 198 项单元与端到端集成回归测试
cargo test --workspace

# 3. 修改前端后重新打包并编译内嵌单文件 Release 二进制
cd web && npm run build && cd ..
cargo build --release -p holmes-server --bin holmes

# 4. 预打包独立隔离的 Holmes Chromium 浏览器运行时（可选，首次启动也会自动探测）
./target/release/holmes browser-pack --root <DATA_DIR>

# 5. enterprise-v2 标尺自检（零 Token，13/13 项）与四臂脚本化消融核验
./target/release/holmes eval-ablation --self-check
./target/release/holmes eval-ablation --scripted --runs 2 --out /tmp/holmes-eval-scripted

# 6. 真实模型四臂消融（需要 LLM API Key；先用 --plan 确认矩阵与预算上限）
./target/release/holmes eval-ablation --plan
./target/release/holmes eval-ablation --arms A,B,C,D --runs 3
```
