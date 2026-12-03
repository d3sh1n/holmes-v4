# Holmes v4 工程协作规范与演进工作台账（Collaboration Charter & Engineering Ledger）

> 状态：活跃维护（`v4.0` 基线全绿）
> 最后更新：2026-12-03（Asia/Shanghai，`#90` 原生在线漏洞与技术情报检索落地；`#85`/`#86`/`#87`/`#88` 双层混合 Truth Gate、两跳前端契约拼接与方法级覆盖账本已收口）
> 关联文档：[项目设想与产品蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器详细设计](AGENT_AND_BROWSER_DESIGN.md)

---

## 1. 文档定位与“完成定义（Definition of Done）”

本文档是 `holmes-v4` 仓库**工程协作纪律、模块验收状态与演进待办的唯一权威台账**。设计文档描述目标架构与机制原理，而某项能力是否真正“完成”，严格以**源码落地 + 可复现自动化测试通过**为准。

一项工程切片标记为 `✅ 已完成` 必须同时满足：
1. **结构化实现而非纯提示词修补**：涉及安全边界、角色分工、队列防跑偏或 Schema 约束的改动，必须在 `holmes-kernel` / `holmes-runtime` / `holmes-agent` 代码层具备确定性门禁；
2. **本地回环夹具（Loopback Fixture）端到端验证**：所有自动化测试严禁向公网或真实第三方目标发包，一律使用 `127.0.0.1:0` 临时 TCP/HTTP/SSE 模拟服务验证真实线缆行为与副作用计数；
3. **账本无损重放兼容**：历史 `events.jsonl` 必须保持 100% 向后兼容重放（`corrupt_cases == 0`），严禁破坏既有事件反序列化契约；
4. **前后端构建与测试门禁全绿**：
   - 前端（若触及 `web/`）：`cd web && npm run build`（`tsc` 零类型错误 + Vite 打包成功）；
   - 静态嵌入同步（若触及 `web/` 或 `embedded/`）：`touch crates/holmes-server/src/lib.rs` 触发 `rust-embed` 重新内嵌最新产物，再执行 `cargo build --bin holmes`；
   - 后端全量门禁：`cargo fmt --all --check && cargo test --workspace` 全部通过（全量单元与端到端集成测试必须零失败）；
   - 评测类改动：`./target/debug/holmes eval-ablation --self-check` 的 11 项零 token 自检必须全过（返回 0）。

---

## 2. 研发与多智能体协作铁律

1. **一次一切片、指令驱动推进**
   - 每次迭代聚焦单一明确的工作项切片，先核对涉及的 Crate 与既有单测断言，修改后在同一批次完成编译与回归校验，不在未经确认时擅自重构无关模块。
2. **严守靶标脱敏与隐私红线**
   - 代码注释、测试夹具、提交记录、设计文档及经验卡片中，**严禁硬编码真实客户企业域名、真实手机号、明文口令或生产环境会话 Token**；测试统一使用 `127.0.0.1`、`example.com`、`10000000000` 等合成标识。
3. **单一事实源保护**
   - 禁止在 `holmes-server` 或前端引入绕过 `CaseStore` / `RuntimeBroker` 的状态写路径；新增事件变体必须在 `events.rs`、`state.rs`、`projection.rs` 同步补齐折叠逻辑与旧日志兼容默认值（`#[serde(default)]`）。
4. **长会话性能与大图卫生**
   - `Strategist`、`Curator` 与 `Worker` 的单轮提示词必须严格受控（避免全量倾倒原始多 MB `.js` 包或十万字 JSON）；工具输出统一经过 `fold_tool_output` 头尾保留折叠并附带 `artifact:<blake3_hash>` 引用。

---

## 3. 核心能力模块与自动化测试验收矩阵

工作区包含覆盖 `holmes-kernel`、`holmes-runtime`、`holmes-agent` 与 `holmes-server` 四层的全量单元与端到端集成测试套件：

| 模块编号 | 子系统能力 | 核心源码位置 | 关键回归测试（节选） | 当前状态 |
| :--- | :--- | :--- | :--- | :---: |
| **K1** | 哈希链追加账本、篡改检测、增量尾重放缓存与符号链接防逃逸 | `crates/holmes-kernel/src/{store.rs, cache.rs, events.rs}` | `ledger_integrity_tamper_detection_cache_tail_replay_and_queries`<br>`symlink_ledger_and_artifact_are_rejected_fail_closed` | ✅ 已完成 |
| **K2** | 反应式 `Primitive ⇄ Gap` 攻击图、自动唤醒、防重复 Autochain 与 `ScopedContextLens` | `crates/holmes-kernel/src/{state.rs, projection.rs, model.rs}` | `reactive_dag_gating_auto_gap_bridging_parked_wakeup_and_best_first_scoring`<br>`dual_frequency_blackboard_sticky_affinity_primitive_gap_and_scoped_lens` | ✅ 已完成 |
| **K3** | `AssetProgram` 顶层资产共享与 `MindPalace` ACL/TTL/撤销机制 | `crates/holmes-kernel/src/{program.rs, mind_palace.rs}` | `mind_palace_acl_ttl_revocation_and_case_import`<br>`asset_program_mounts_multiple_cases_and_shares_scope_vault_and_cognition` | ✅ 已完成 |
| **K4** | 结构化端点覆盖账本（`origin + 路径模板 → 方法 → 向量 → 角色`）、意图谱系字段（`parent_intent_id` / `lineage_capsule_hash`）；旧账本 `serde(default)` 兼容，upsert 省略谱系时保留 | `crates/holmes-kernel/src/{model.rs,state.rs,projection.rs,cognition.rs}` | `endpoint_ledger_folds_observations_by_template_vector_and_role`<br>`intent_lineage_fields_validate_persist_across_upserts_and_replay_old_ledgers` | ✅ 已完成 |
| **R1** | Risk Gate #1（Scope 校验、通配排除、OSINT 白名单、实时审批流、透明出站代理 DNS/私网 IP 防重绑校验、短信防轰炸、**操作员硬禁令**：`BoundaryPolicy.deny_rules` 经百分号解码与斜杠规约后在 broker / EgressProxy / 浏览器导航与重放 / shell 命令文本强制执行并约束全部 actor，对话点名的路径自动登记，在途 Worker 即时中止） | `crates/holmes-kernel/src/{model.rs, store.rs}`<br>`crates/holmes-runtime/src/{broker.rs, approval.rs, proxy.rs}`<br>`crates/holmes-agent/src/{tools.rs, engine.rs}` | `deny_rules_match_validate_and_stay_compatible_with_old_ledgers`<br>`operator_bans_bind_every_actor_and_lifting_restores_access`<br>`egress_proxy_refuses_banned_paths_and_banned_hosts`<br>`wave2_dns_ssrf_streaming_redirects_sms_symlink_socks_and_verifier_guards`<br>`operator_ban_stops_an_in_flight_worker_at_the_runtime_boundary` | ✅ 已完成 |
| **R2** | Truth Gate #2 五域独立验证器、2MB 大报文捕获、过期凭证自动轮换重放；`Verifier` 仅对幂等读请求免审批，未获执行的重放（禁令 / 策略 / 审批超时）记 `Inconclusive`；`propose_finding` 必须显式携带与 `target` 同源且含非空断言的可重放规约（兜底 `GET /` + 200 与抓包首行推导均已移除） | `crates/holmes-runtime/src/broker.rs`<br>`crates/holmes-agent/src/tools.rs` | `multi_domain_verification_runner_promotes_verified_and_falsifies_fake_findings`<br>`verifier_replays_state_changing_requests_only_with_approval`<br>`propose_finding_needs_replayable_evidence_or_an_explicit_spec` | ✅ 已完成 |
| **R3** | 内置隔离 Chromium 打包器（`browser-pack`）与内嵌 `chrome-hook` JS 加解密/XHR Hook 引擎 | `crates/holmes-runtime/src/browser_bundle.rs`<br>`crates/holmes-runtime/embedded/chrome_hook/` | `bundled_chromium_chrome_hook_jev_xhr_hook_replay_and_session_sync_e2e` | ✅ 已完成 |
| **R4** | 原生并发 `http_batch`（≤ 64 条、并发 ≤ 8、逐条门禁、需审批即整批拒、WAF / 限流即停）；原生 HTTP / 代理 / 被拒请求的线缆端点观测；`tools/holmes_http.py` 脚本回执以独立 media type 登记为自述证据 | `crates/holmes-runtime/src/{broker.rs,proxy.rs,sandbox.rs,embedded/tools/holmes_http.py}` | `http_batch_is_gated_bounded_and_stops_on_waf`<br>`script_receipts_are_harvested_as_self_reported_evidence`<br>`http_requests_and_proxy_traffic_fold_on_wire_endpoint_observations` | ✅ 已完成 |
| **A1** | 原生三协议流式 LLM 客户端（OpenAI/GLM/DeepSeek、Anthropic、Gemini）与 `task_local` VIP 抢占信号量 | `crates/holmes-agent/src/provider.rs` | `provider_wire_formats_round_trip_for_openai_anthropic_and_gemini`<br>`streaming_accumulators_handle_fragmented_openai_anthropic_and_gemini_sse` | ✅ 已完成 |
| **A2** | `Lead` 主控硬隔离（`Supervisor` 模式）、P0 优先级抢占与末轮强制中文汇报 | `crates/holmes-agent/src/{engine.rs, tools.rs}` | `artex_cyberstrike_supervisor_isolation_backpressure_anti_census_playbooks_and_vault_guard_e2e`<br>`pause_queues_steering_and_resume_wakes_lead_immediately` | ✅ 已完成 |
| **A3** | 单一规划权、操作员指令/禁令双脑直通、队列背压限流、反学术普查与负向伪漏洞门禁 | `crates/holmes-agent/src/{tools.rs, engine.rs}` | `artex_cyberstrike_supervisor_isolation_backpressure_anti_census_playbooks_and_vault_guard_e2e` | ✅ 已完成 |
| **A4** | 协议级战法手册（GraphQL/XSS）、工具结晶（`crystallize_tool`）与受控凭证保险箱（`save_auth_profile`） | `crates/holmes-agent/src/{engine.rs, tools.rs}` | `worker_crystallize_and_run_automated_enum_tool_plus_zero_ceremony_finding`<br>`veteran_slimming_spa_probe_waf_immunity_auth_diff_and_lead_auto_wakeup_e2e` | ✅ 已完成 |
| **A5** | 第五角色 `Curator`（毫秒级规则预去重 + 8 条/批 VIP 编审 + `fast_model` 兜底 + 规约修补） | `crates/holmes-agent/src/{engine.rs, tools.rs}`<br>`crates/holmes-kernel/src/state.rs` | `curator_role_deduplicates_merges_artifacts_repairs_verification_and_enforces_truth_gate_e2e`<br>`curator_vip_semaphore_bypass_pre_dedup_chunked_batches_and_fast_fallback_e2e` | ✅ 已完成 |
| **A6** | 谱系胶囊（`lineage.rs`）：Worker 收尾把工具调用索引 / 产物 / 发现存为内容寻址工件并注入下一次尝试；`upsert_intent` 的 `parent_intent_id` 与交接文本自动链接。消融开关全关时 Worker 系统提示词与改造前逐字节一致 | `crates/holmes-agent/src/{lineage.rs,engine.rs,tools.rs}` | `lineage_capsule_hands_the_tier_two_worker_what_tier_one_already_tried`<br>`parent_intent_id_hands_a_continuation_the_parents_capsule`<br>`worker_prompt_baseline_is_byte_identical_and_each_switch_changes_only_its_part` | ✅ 已完成 |
| **A7** | 0-Token StallGuard（`stall_guard.rs`）：意图内熔断（连续 3 次干活前失败 / 连续 6 次无新信息 → 提前结算）与案例级停摆（最近 3 次零产出尝试 → 暂挂就绪队列并提示操作员，仅操作员输入释放），全部不调用模型 | `crates/holmes-agent/src/{stall_guard.rs,engine.rs}` | `stall_guard_ends_an_attempt_that_keeps_crashing_or_repeating_the_same_probe`<br>`stall_guard_parks_the_queue_after_three_zero_yield_attempts_and_releases_on_operator_input`<br>`stall_and_lineage_helpers_classify_results_without_a_model` | ✅ 已完成 |
| **E1** | 可证伪靶场标尺 `holmes eval-ablation`：回环合成企业靶场（8 真值 + 4 诱饵）、服务端 Wire Oracle、两级真值评分、禁令 canary、消融开关（`AblationSwitches`）、11 项零 token 自检 | `crates/holmes-agent/src/bench_enterprise.rs`<br>`crates/holmes-server/src/main.rs` | `eval_ruler_self_check_passes_end_to_end`（11 项自检）<br>`eval_fixture_ground_truth_and_decoys_trigger_only_through_their_requests`<br>`eval_arms_flags_and_markdown_only_carry_measured_numbers`<br>`http_batch_and_coverage_tools_follow_the_ablation_switches` | ✅ 已完成 |
| **W1** | Loopback/Host 防 DNS 重绑安全网关、REST/SSE 路由与内联原始报文 SRC/SARIF 报告导出 | `crates/holmes-server/src/{auth.rs, routes.rs, report.rs}` | `dns_rebinding_non_loopback_and_wrong_port_hosts_are_rejected_with_403`<br>`bans_api_is_operator_only_and_wired_into_the_runtime`<br>`end_to_end_workflow_program_vault_wakeup_post_verifier_oob_and_raw_src_report` | ✅ 已完成 |
| **W2** | React 19 双层工作台、`Curator` 实时进度横幅与跨案「漏洞库 → 单条漏洞详情」深链跳转 | `web/src/{App.tsx, components/CaseWorkbench.tsx, components/ProgramWorkbench.tsx}` | `npm run build` + `full_server_rest_auth_spa_shell_findings_sarif_and_mind_palace` | ✅ 已完成 |

---

## 4. 已交付关键演进台账（Milestone Log）

| 日期 | 切片 ID | 交付摘要 | 验证结果 |
| :--- | :--- | :--- | :--- |
| 2026-11-24 | `BROWSER-FUSE-1` | 内置免配置 `chrome-hook` 与隔离 Chromium 运行时（`holmes browser-pack`、APFS 克隆、主世界 `isolated_context=False` 加解密 Hook 转储、13 工具桥接与会话自动同步 `auth_profiles.json`） | 真实无头 Chromium 端到端测试全绿 |
| 2026-11-24 | `AUDIT-FIX-7` | 实战日志复盘 7 项修复：`Strategist` 提示词去重瘦身（59KB→15KB）与两轮强制提交、HTTP 文本捕获升至 2MB + 过期凭证轮换重放、Autochain 防重复派单、Worker 浏览器槽位硬隔离与自动关闭、跨类同概念去重、内联 Python Heredoc 自动物化、真实手机号短信防轰炸 | 54/54 工作区测试全绿 + 存量数千条真实事件无损重放 |
| 2026-11-24 | `CURATOR-1` | 新增第五角色 `ActorRole::Curator` 与内核事件 `Event::FindingCurated`，支持同源合并（`merged_into` 产物无损转移）、复现规约修补与中文 SRC 报告精修，严守 Truth Gate #2 不越权删除 `Verified` 漏洞 | 55/55 工作区测试全绿 |
| 2026-11-25 | `CURATOR-VIP-2` | 根治高并发 Swarm 下点击 AI 编审无响应/超时：引入 `tokio::task_local!` 独立 VIP 信号量通道、`<20ms` 规则预归并、`8 条/批` 增量单轮直出、`fast_model` 自动降级兜底及前端实时批次进度条横幅 | 56/56 工作区测试全绿（5 路慢请求占满常规槽位下 VIP `<800ms` 完成） |
| 2026-11-25 | `ARCH-GOV-6` | 对标 ARTEX / CyberStrikeAI 落地 6 大结构化防跑偏门禁：`Lead` Swarm 主控工具硬隔离 + P0 抢占置顶 + 末轮强制中文汇报、`Lead ⇄ Strategist` 操作员指令与禁令直通 + 0-Token 存量队列清扫、`2 × workers` 队列背压、单一规划权、反学术普查与负向伪漏洞门禁、GraphQL/XSS 战法手册及 `save_auth_profile` 受控保险箱归一化 | 57/57 工作区测试全绿 |
| 2026-11-27 | `P4-S0-ENFORCE` | 切片 0：运行时强制执行缺口收口。操作员端点禁令下沉为内核 `deny_rules`（`serde(default)` 兼容旧账本），在 broker / EgressProxy / 浏览器渲染 / shell 命令文本强制执行并约束全部 actor；对话点名的两级及以上路径自动登记、在途 Worker 中止、`POST·DELETE /api/cases/{id}/bans` 与策略面板可添加 / 解除；`Verifier` 非幂等重放需审批，未执行的重放记 `Inconclusive`；移除兜底 `GET 200` 验证；`set_upstream_proxy` 移出 agent 工具集 | 66/66 工作区测试全绿 + `tsc && vite build` + 真实二进制无头浏览器冒烟 12/12（禁令列表 / 解除 / 添加 / 保存策略不丢禁令） |
| 2026-11-27 | `P4-EVAL-RULER` | 切片 1：可证伪靶场标尺。`127.0.0.1:0` 合成企业靶场（8 真值 + 4 诱饵）、agent 读不到的服务端 Wire Oracle、按规约重放判定的两级真值、禁令 canary、`holmes eval-ablation`（`--self-check` / `--plan` / `--scripted`）与 `MissionConfig.ablation` 消融开关。真实模型基线**尚未运行** | 11 项零 token 自检全过；3 项测试；切片门禁 69/69 |
| 2026-11-27 | `P4-ENDPOINT-LEDGER` + `P4-HTTP-BATCH` | 切片 2：结构化端点覆盖账本（观测搭在 `ExecutionRecorded` 上，`Event::EndpointsObserved` 承载脚本回执与路由发现）、`read_endpoint_coverage` 工具、原生 `http_batch`、`tools/holmes_http.py` 回执、`GET /api/cases/{id}/endpoints` 与控制台「端点覆盖」页签。测试中修掉两个真实缺陷：`http_batch` 的惰性 future 从不被轮询（必然死锁）；“只被拒绝过”的端点被算作已探测 | 76/76 工作区测试全绿；自检 9/9；`tsc && vite build` |
| 2026-11-27 | `P4-LINEAGE-CAPSULE` + `P4-STALLGUARD` | 切片 3：意图谱系字段、内容寻址胶囊与下一次尝试的注入、`parent_intent_id`（含交接文本自动链接）；意图内熔断与案例级零收益停摆。控制台意图行显示父意图 / 胶囊 / StallGuard 标记。测试中修掉一个真实缺陷：胶囊落盘后用过期版本号写回，冲突被静默丢弃 | 82/82 工作区测试全绿；自检 11/11；`tsc && vite build` |
| 2026-11-26 | `UI-DEEP-LINK-1` | 修复跨案「漏洞库」与资产页点击单条漏洞未跳转详情页问题：打通 `#/case/<id>/findings/<fid>` 深链路由、新增独立漏洞详情视图（含修复建议展示与上下条翻阅）及 `← 漏洞库` 原路返回 | `tsc && vite build` + 内嵌二进制热更新验证通过 |
| 2026-11-30 | `GH-ISSUES-1-55` | 全量收口 GitHub Issues `#1`–`#55`：`url 2.5.9` 安全升级与 MIT `LICENSE`；`EgressProxy` DNS/私网 IP 防重绑与编码禁令防绕过；`AssetProgram` 跨根域防撞库与 Scope 收窄同步权威；凭证库/侦察板原子合并；导出报告与 `Mind Palace` 默认脱敏及同资产 ACL；`chrome-hook` `WebCrypto subtle` 明文捕获与 `browser_replay` 预检；LLM 流式错误/超时/预算加固；前端竞态、大产物查看与策略模式管理修复 | `cargo audit` 0 告警；93/93 工作区测试全绿；自检 11/11；`tsc && vite build` 零错误 |
| 2026-12-02 | `GH-ISSUE-85` | 黑盒深水区防漏报与防误报加固（`#85`）：① 方法级端点覆盖账本（`EndpointCoverageNode::method_probed` / `unprobed_methods`，`fold_endpoint_observation` 区分 `Discovered`，模板路径 `:param`/`{param}`/`${param}` 统一归一至 `{id}`，终结 `GET 404` 掩盖 `DELETE`/`PATCH`/`PUT`）；② `web_surface_probe` 前端调用契约（具名动词 + 请求体键/枚举提示）与内联 base64 SourceMap 受控提取（跨 4KB 预览与 `node_modules/` eval 块）；③ Truth Gate #2 反误报双门禁（禁止 `BrokenAccessControl`/`PrivilegeEscalation` 用 `>= 400` 报错态通过，对已认证幂等读 `BrokenAccessControl` 增加哨兵不存在 ID 对照拦截路径 ID 忽略型假阳性）；④ `read_endpoint_coverage(unprobed_methods)`、Strategist 写面优先调度与 IDOR/认证状态机战法协同 | 104/104 工作区测试全绿；`cargo fmt --check` 零差异；`eval-ablation --self-check` 11/11 全过 |
| 2026-12-02 | `GH-ISSUE-86` | `web_surface_probe` 两跳动态读取与前端 Chunk / API 前缀自动拼接（`#86`）：① 过滤纯运行时/vendor 壳（`polyfills`/`react-refresh`/`framework`/`chunk-vendors`）避免挤占扫描预算，将 Hop 1 分为 manifest/loader 优先 + 应用入口脚本；② Hop 2 支持 Next.js dev `_devPagesManifest.json`、Next.js prod `_buildManifest.js`（`\u002F` 反转义与 `[id]` 编码）、Webpack 4/5 `publicPath` 双表/ID+Hash/单表及 Vite/Rollup ESM `import("./...")` 同源动态拼接，按安全权重排序并受 `max_dynamic_chunks`（默认 12，上限 24）与 WAF/429 熔断（`waf_halted`）约束；③ 仅对 `GET *.js`/`*.mjs`（`javascript` Content-Type）开放 4 MiB 有界流式捕获（常规 HTTP 保持 2 MiB），新增 SWC/Babel `.concat()` 与 React SWR 回调式调用提取，自动探测 `${BASE_URL}/v1${path}` / `.concat(BASE_URL, "/v1")` / `baseURL` 前缀并拼接业务契约（保留 `/auth/*` 等根挂载路径不变），同步登记同源/伴生在围 API origin 的方法级覆盖账本 | 106/106 工作区测试全绿（新增 2 项 `#86` 回环/单测）；`cargo fmt --check` 零差异；`eval-ablation --self-check` 11/11 全过 |
| 2026-12-03 | `GH-ISSUE-88` | 双层混合 Truth Gate（`#88`）：① Tier 1 确定性重放升级：新增 `VerificationSpec::HttpSequence`（`2..=4` 步 `Before -> Attack -> After` 多角色状态序列，支持 `extract_json_pointers` 与 `{{var}}`/`{{stepN.var}}` 插值，原生验证 `DELETE 204` 空响应体与忽略 `:orgId` 伪写越权）、`HttpReplay` 响应头断言（`expect_header_contains` / `negative_control_must_not_contain_header`）与 `204` 负面对照状态差分、`BrowserCheck` 同源限定凭证注入（HTTP 临时回环头注入代理 + HTTPS MV3 `declarativeNetRequest`，严禁跨源泄露 Cookie/Bearer）；② Tier 2 去叙事盲审 AI 裁决与错杀救援：新增 `SemanticTruthJudge` / `LlmSemanticTruthJudge` 与 `BlindJudgePacket`（物理剥离 Worker `title`/`summary`/`impact`/`remediation`/`symptom`，仅注入脱敏 `role_identity_anchors`、Tier 1 线缆报文、`CommandPoC` 脚本源码+代理流量及原始抓包），强制执行 Wire-First 铁律（`!tier1_passed` 时哪怕模型返回 `verified` 也强制钳制为 `NeedsRepair` 保持 `Candidate`，附 `repair_hint` 交由 `Curator` 自动修补为自包含 `HttpSequence` 后重验晋升）；③ 报告导出与历史 `events.jsonl` 100% 无损兼容 | 116/116 工作区测试全绿（新增 4 套 `#88` 单测与回环 E2E）；`tsc && vite build` 零错误；`cargo fmt --check` 零差异；`eval-ablation --self-check` 11/11 全过 |
| 2026-12-03 | `GH-ISSUE-89` | 收口 `#87` 五类残余缺陷（`#89`）：① 跨源端点聚合仅在同一发现批次（`discovery_revisions`）且同主机/同注册根域的同伴节点间生效，彻底杜绝多主机范围下探测 `app1` 隐藏无关主机 `app2` 的未探测端点，同时新增 `probed_substantively()` 阻止 `Soft404`（SPA fallback）清除同伴主机的 `Discovered` 节点；② `Verifier` Gate B 哨兵仅在 `2xx` 正例上启用，消除参数先校验返回 `400`、未认证对照 `401` 的报错差分被 Gate B 误杀；③ `expand_contracts_with_api_prefixes` 与 `api_routes` 改为追加保留模式（`/graphql` 与 `/v1/graphql` 同时登记），并区分客户端包装器与原生同源 `fetch("/...")` 绑定，单文件 JS 采集与总语料库上限收紧至 `5 MiB / 6 MiB`；④ `rewrite_url_object_id(QueryParam)` 改为原位替换目标参数值字节区间，线缆其余参数（`%20`、`~`、`&e=`）逐字节无损保留；⑤ `object_id_location` 越界与旧账本通用弱结构 needle（如裸 `email`）统一返回 `Inconclusive` 并附明确原因 | 119/119 工作区测试全绿（新增 3 套覆盖 6+ 验收场景的 `#89` 回环/单测）；`cargo fmt --check` 零差异；`eval-ablation --self-check` 11/11 全过 |
| 2026-12-03 | `GH-ISSUE-90` | 原生在线漏洞与技术情报检索（`#90`）：① `BoundaryPolicy.web_intel`（默认关闭；Case / Program 策略接口与控制台面板可查看、修改，老 Case 可动态开启）与账本折叠计量（`web_searches_used` / `web_fetches_used` / `has_ingested_external_intel` / `allowed_intel_fetch_urls`，重启无损）；② `web_search`（xAI / OpenAI Responses 服务端搜索适配器，响应无 `web_search_call` 即报错而不返回模型记忆；策略域名单优先于模型入参；未配置搜索 Provider 时走免 Key 的 OSV / GitHub Advisories / NVD 结构化通道）与 `web_fetch`（永不经过 `upstream_proxy`：`.no_proxy()` + 纯公网 IP 钉死、默认主机白名单、仅跟随同主机重定向、跨主机重定向返回 `CrossHostRedirect` 并按脱敏 / 公网预检授予一跳许可）；③ 与报告脱敏共源的数据驱动出站防泄密守卫：`web_search` 全部入参与 `web_fetch` 完整 URL / `focus_topic` 命中目标域名 / 主机、`discovered_assets`、目标地址与网段内地址（按值比对，任意 IPv6 写法均识别）、组织名 / 别名、`program_id`、项目显示名或凭据原文即 `Denied`（零网络出站）；名称两侧去除分隔符后比对（`+` / `_` / `-` / `.` / 百分号编码 / 驼峰写法均无法绕过），凭据按大小写敏感比对；项目显示名随 `CaseOpened` / `ProgramLinked` 进入 Case 账本（`CaseState.program_names`，改名后旧名仍受保护，停用的 Case 同样刷新）；④ 摄入外部情报后宿主机执行机械门禁（`LocalWorkspace` 与联网 Docker 下非操作员 `shell_exec` / `crystallize_tool` / `CommandPoC` 一律 `Denied`，不依赖脚本是否引用情报产物）与 `NetworkWrite` / `CredentialUse` 回落审批，两个风险接受开关默认关闭；⑤ 内核实测证据来源守卫：摄入情报或引用 `vnd.holmes.web-*` 产物后，候选漏洞（`FindingProposed` / `FindingInstanceAppended` / `FindingCurated`）必须至少关联 1 个靶标实测来源产物；⑥ `AblationSwitches.web_intel` 与 `holmes eval-ablation --no-web-intel`；检测到 `XAI_API_KEY` 时把搜索 Provider 追加到列表末尾（默认主力 Provider 不变，模型取 `XAI_SEARCH_MODEL` / `XAI_MODEL` / 策略 `search_model`） | 128/128 工作区测试全绿（新增 kernel 2 / runtime 3 / agent 3 / server 1，全部 `127.0.0.1:0` 回环夹具）；`cargo fmt --check` 通过；`cargo clippy --workspace --all-targets` 相对基线零新增告警；`cargo audit` 0 漏洞；`eval-ablation --self-check` 11/11；`tsc && vite build` 零错误且与 `web/dist` 字节一致 |

---

## 5. 下一阶段演进待办池（Phase 4 Backlog）

后续新需求请先在此表登记切片编号、预期触及文件与验收标准后再行编码：

| 待办 ID | 演进方向 | 设计要点与预期收益 | 优先级 |
| :--- | :--- | :--- | :---: |
| `P4-STICKY-WORKER` | **同模块驻留型分支专家（Sticky Branch Worker）** | 已交付：`run_swarm_worker` 内置 `StickyBranchState`，同一 Worker 优先连续认领 `parent_intent_id`、`depends_on_intent_ids` 或刚解锁 `source_primitive_ids` 的下游关联意图，注入 `[STICKY BRANCH HOT CONTEXT]` 热交接摘要并在同靶标连续认领期间保持浏览器槽位温热（退出或切靶时自动回收） | ✅ 已完成 |
| `P4-PLAYBOOK-EXT` | **扩展垂直协议实战战法库与对象状态机认知** | 已交付：`build_worker_tactical_playbook_and_context` 新增 Mass-Assignment 提权、前端 Bundle 加解密逆向、SSRF 链与路径穿越、布尔/报错差分 SQLi 战法模板；`Strategist` 注入对象状态机（`ProductModel` / `Hypothesis`）建模引导 | ✅ 已完成 |
| `P4-WATCHDOG` | **独立低频语义巡检员（Semantic Watchdog）** | 以独立只读上下文定时审阅 `trace.jsonl` 与攻击图增量，自动识别“脚本反复报语法错”“所有 Worker 卡死在同一 WAF 规则”并向 `Lead` / 操作员推送 P2 纠偏建议 | P2 |
| `P4-UI-DIFF-VIEW` | **双角色越权报文并排高亮对比视图** | 在前端 `Traffic` 与 `Findings` 详情抽屉中，对 `auth_diff_probe` 产生的 `none / user_a / user_b` 证据组提供左右分栏 JSON 字段级 Diff 高亮 | P2 |
| `P4-BENCH-SUITE` | **多模型实战靶场回归评测集** | 基于本地隔离靶场与 `bench_tsec` 框架沉淀标准化 Web 越权 / 前端加密 / GraphQL 评测集，量化对比不同主/快模型组合的漏洞检出率、误报率与单洞 Token 成本 | P2 |
| `P4-S0-ENFORCE` | **切片 0：运行时强制执行缺口收口** | 操作员点名的端点禁令下沉为内核 `BoundaryPolicy.deny_rules`（旧账本 `serde(default)` 兼容），在 `RuntimeBroker::http_request` / `browser_render` / `shell_exec` 命令文本 / `EgressProxy` 强制执行，对 `Verifier` 重放与操作员重放同样生效；在途 Worker 每轮检查并中止；`Verifier` 仅对幂等读请求免审批，策略拒绝/审批超时记 `Inconclusive`；移除兜底 `GET 200` 验证；`set_upstream_proxy` 移出 agent 工具集。预期触及：`holmes-kernel/{model,store}.rs`、`holmes-runtime/{broker,proxy}.rs`、`holmes-agent/{tools,engine}.rs`、`holmes-server/routes.rs`、`web/src`。验收：禁令后违禁端点实收包数为 0（代理可见路径）、兜底验证不再产生 `Verified`、`cargo test --workspace` 全绿 | ✅ 已完成 |
| `P4-EVAL-RULER` | **切片 1：可证伪企业靶场标尺** | 已交付：合成靶场、Wire Oracle、两级真值评分、禁令 canary、`holmes eval-ablation`。实测：11 项零 token 自检全过；脚本化 3 臂 × 2 次报表可一条命令复现（见 PROJECT_VISION §7.3）。**真实模型基线尚未运行**（`P4-REALMODEL-BASELINE`） | ✅ 已完成 |
| `P4-ENDPOINT-LEDGER` | **切片 2a：结构化端点覆盖账本** | 已交付：按 `origin + 路径模板 → 方法 → 向量 → 角色` 折叠；线缆观测不另起事件（实测每次账本追加在 1k / 5k / 20k 条记录时约 4.8 / 5.9 / 10.0 ms，见 `P4-LEDGER-APPEND-COST`）；Worker / Strategist 提示注入、`read_endpoint_coverage`、分页 API 与控制台页签 | ✅ 已完成 |
| `P4-HTTP-BATCH` | **切片 2b：原生并发批量探测与脚本回执收割** | 已交付：`RuntimeBroker::http_batch` 与 `http_batch` 工具（逐条门禁、需审批即整批拒、WAF / 限流即停）；`tools/holmes_http.py` 回执以 `application/vnd.holmes.script-receipt+jsonl` 落盘并标记自述（`on_wire = false`） | ✅ 已完成 |
| `P4-LINEAGE-CAPSULE` | **切片 3a：跨 Intent 热上下文胶囊** | 已交付：`Intent.parent_intent_id` / `lineage_capsule_hash`（旧账本兼容，upsert 省略时保留）；收尾存胶囊并注入下一次尝试；`parent_intent_id` 与交接文本自动链接。实测（脚本化）：第二次尝试 LLM 调用 28 → 17、工具调用 24 → 13，检出不变 | ✅ 已完成 |
| `P4-LOGIN-HOOKS` | **登录后白屏（React #310）** | 已修复：将 `web/src/App.tsx` 中 `groupedPrograms` 的 `useMemo` 上移至 `if (!authed)` 提前返回之前，保证登录前后顶层 Hook 顺序与数量恒定 | ✅ 已完成 |
| `P4-PROG-ID-GUARD` | **`program_id` 路径穿越** | 已修复：内核 `valid_id` 拒绝纯点号、`AssetProgramStore::program_dir` 拒绝前导点，且 `/api/programs/{id}` 全入口统一强制 `valid_case_id` 校验，回归单测覆盖 `%2e%2e` / `%2e` / `.hidden` | ✅ 已完成 |
| `P4-CHROMEHOOK-PARAM-GUARD` | **chrome-hook 桥接参数白名单与角色门禁** | 已修复：阻断 `Strategist` / `Curator` 调用 `execute_mcp`；剥离 `user_data_dir`、`fresh`、`executable_path`、`args`、`host`、`port` 等高危透传参数；文件路径参数强制收束至 Case `workspace_dir` 内并自动绑定 Case `upstream_proxy` | ✅ 已完成 |
| `P4-SCOPE-SYNC-AUTHORITY` | **Program 同步不得覆盖操作员决定** | 已修复：`CaseState.suppressed_target_keys` 持久记录操作员移除的靶标与拒绝的资产，`AssetProgram` 双向同步自动跳过已抑制/拒绝及通配排除项，杜绝下一轮被写回撤销 | ✅ 已完成 |
| `P4-AUTOPROMOTE-DEFAULT` | **`auto_promote_high_confidence_assets` 默认关闭** | 已修复：`BoundaryPolicy` 与 `AssetProgram` 的 `auto_promote_high_confidence_assets` 默认值统一改为 `false`，模型发现的外部资产默认停留在 `Pending` 等待操作员确认 | ✅ 已完成 |
| `P4-BROWSER-MARKER-TRUST` | **浏览器二进制标记文件的可信边界** | 已修复：`resolve_sandbox_browser_env` 仅向 `locate_best_browser_binary` 传入 `platform_root`，且 `.bundled-exe-path` 目标经 `canonicalize` 后必须位于 `<platform_root>/runtime/browsers/` 内才会被信任执行 | ✅ 已完成 |
| `P4-SHELL-SCOPE-ADVISORY` | **shell 出站的 scope 代理边界收紧** | 已移除 `EgressProxy` 启用时 `LocalWorkspace` / `Docker` 沙箱中的 `NO_PROXY=127.0.0.1,localhost` 绕过；注意 `--noproxy` 与原始 TCP socket 在未启用内核网络命名空间隔离时仍不经 HTTP 代理（已在公理一声明） | ✅ 已收紧 |
| `P4-TLS-VERIFY-UPSTREAM` | **上游代理优先注入 MITM CA 证书** | 已修复：移除默认写入 `.curlrc insecure` 与 `PYTHONHTTPSVERIFY=0` / `NODE_TLS_REJECT_UNAUTHORIZED=0`；优先注入 `HOLMES_UPSTREAM_CA_BUNDLE` / `<workspace>/mitm-ca.pem` 至全套标准证书环境变量，仅在显式设置 `HOLMES_UPSTREAM_TLS_INSECURE=1` 时降级 | ✅ 已完成 |
| `P4-LEASE-PERSISTENCE` | **Worker 租约续期跨重放持久化** | 已修复：`renew_intent_lease` 同步原子写入 `<case_dir>/leases.json` 旁路文件并在全量重放时自动合并恢复，保持零 `revision` 膨胀与零账本噪音的同时避免缓存淘汰/重启后双 Worker 抢锁 | ✅ 已完成 |
| `P4-BUNDLED-BROWSER-OPTOUT` | **内嵌 chrome-hook 禁用开关** | 已修复：支持环境变量 `HOLMES_DISABLE_BUNDLED_BROWSER=1` 或在 `mcp.json` 中将 `chrome-hook` 设为 `disabled: true` 以跳过启动自动重连 | ✅ 已完成 |
| `P4-STALLGUARD` | **切片 3b：0-Token 停滞熔断** | 已交付并在 2026-11-29 二次加固：补齐 `http_batch` 无增量计数、同状态码下响应体大小差分的盲注/遍历豁免、已发现路由首次实测的案例级产出计入、长会话 `trip_rev` 时间戳兜底及停摆期间阻断 `Strategist`/`Lead` 空唤醒。未覆盖：真实模型下的误触发率（`P4-REALMODEL-BASELINE`） | ✅ 已完成 |
| `P4-REALMODEL-BASELINE` | **真实模型消融基线** | 用真实模型跑 `holmes eval-ablation`（A / B / C 三臂，每臂 ≥ 3 次，取中位数与首报时延）。**尚未运行**：需先确认 Token 预算，并建议在一次性环境里跑。拿到数据前不对任何子系统的实战收益下结论 | P1 |
| `P4-TRUTH-GATE-VACUOUS-SPEC` | **空洞规约、公开诱饵与自回显误判加固** | 已修复：`Verifier` 拒绝无非空断言且无负面对照的纯状态码 `HttpReplay`、非 HTML 或转义反射的 `CrossSiteScripting`、无负面对照且匿名基线同返公开数据的 `BrokenAccessControl`/`PrivilegeEscalation`（`D2`/`D4` 诱饵防护），以及空洞或命令参数自回显的 `CommandPoC`；标尺脚本化 `Verified FP` 从 `2.0` 降至 `0.0` | ✅ 已完成 |
| `P4-LEDGER-APPEND-COST` | **账本追加是 O(n)** | 每次追加都克隆整个 `CaseState` 并复制全部事件视图：已有 1k / 5k / 20k 条执行记录时约 4.8 / 5.9 / 10.0 ms 一次（macOS，debug 构建）。长会话里每个 HTTP 请求要付两次。方向：增量视图 / 结构共享 / 冷热分层 | P2 |
| `P4-APEX-SUFFIX-LIST` | **`extract_apex_domain` 多级公共后缀扩展** | 已修复常见国家二级后缀（`com.au`、`co.nz`、`com.br`、`co.kr`、`gov.uk` 等）与多租户云托管后缀（`vercel.app`、`pages.dev`、`github.io` 等），防止互不相关的租户或公司被并入同一 `AssetProgram` | ✅ 已完成 |
| `P4-CURATOR-MERGE-VERIFIED` | **`Curator` 禁止将 `Verified` 并入 `Candidate`** | 已修复：非操作员角色调用 `merged_into` 时禁止把 `Verified`/`Signed` 漏洞归档进未验证的 `Candidate` | ✅ 已完成 |
| `P4-SLICE14-HARDEN` | **切片 1–4 深度审计缺陷收口（2026-11-29）** | 修复 `fs_read("artifact:<12位前缀>")` 拒读、`http_batch` 自定义请求头被包双引号、子目录 `cwd` 下 `HOLMES_HTTP_RECEIPTS` 丢回执与无代理 Docker 缺 `PYTHONPATH`、`holmes_http.py` 将本地代理 `403` 禁令记成已探测 `AuthWall`、胶囊产物按十六进制字典序截断、`IntentUpserted` 重置 `attempt_count`、标尺空闲收尾及控制台禁令 `host` 输入与账本防抖分页 | ✅ 已完成 |
| `P4-EVAL-STRATEGIST` | **标尺未覆盖 `Strategist` 路径** | 脚本化运行关闭了 `Strategist`。父意图胶囊、StallGuard 与 `Strategist` 的交互只有引擎级测试，没有靶场数字 | P2 |
| `P4-TSEC-FLAG-NOTE` | **TSecBench 提交 flag 的记录写不进账本** | 已修复：`tsec_submit_flag` 改为写入 `calibrated_confirmed: None` 的 `Learning` 笔记，通过内核折叠校验并持久落盘 | ✅ 已完成 |

---

## 6. 常用开发与验证命令速查

```bash
# 1. 代码格式化与静态检查
cargo fmt --all && cargo check --workspace

# 2. 运行全工作区单元与端到端回归测试
cargo test --workspace

# 3. 修改前端后重新打包并强制刷新 Rust 内嵌静态资源
cd web && npm run build && cd ..
touch crates/holmes-server/src/lib.rs && cargo build --bin holmes

# 4. 预打包独立隔离的 Holmes Chromium 浏览器运行时（可选，首次启动也会自动探测）
./target/debug/holmes browser-pack --root <DATA_DIR>

# 5. 标尺自检（零 token，11 项）与脚本化消融报表（证明尺子量得出差别，不是模型基线）
cargo build --bin holmes && ./target/debug/holmes eval-ablation --self-check
./target/debug/holmes eval-ablation --scripted --runs 2 --out /tmp/holmes-eval-scripted

# 6. 真实模型消融（需要 LLM API key；先确认 Token 预算，建议在一次性环境里跑）
./target/debug/holmes eval-ablation --plan                      # 只打印矩阵与上限，不调用模型
./target/debug/holmes eval-ablation --arms A,B,C --runs 3    # 每臂 >= 3 次，报表取中位数
```
