# 多智能体编排、内置浏览器逆向与前端工作台详细设计

> 文档版本：v4.0
> 适用范围：`crates/holmes-agent` · `crates/holmes-runtime/src/browser_bundle.rs` · `crates/holmes-runtime/embedded/chrome_hook` · `web/src`
> 关联文档：[项目设想与产品蓝图](PROJECT_VISION.md) · [系统架构设计](ARCHITECTURE_DESIGN.md) · [工程协作与演进台账](COLLABORATION_PLAN.md)

---

## 1. 五角色职责隔离与工具权限矩阵

Holmes v4 在 `crates/holmes-agent/src/{engine.rs, tools.rs}` 中实现了严格按角色裁剪的工具暴露与运行期执行拦截。任何角色调用未授权工具均在 `ToolExecutor` 层直接失败返回，不依赖提示词自觉。

| 工具类别 / 具体工具 | `Lead` (`Swarm` 主控模式) | `Lead` (`Solo` 单兵模式) | `Strategist` (全局参谋) | `Worker` (并发工蜂) | `Verifier` (独立验证器) | `Curator` (漏洞编审官) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **任务规划**：`upsert_intent` / `upsert_goal` / `upsert_gap` | ✅ (`prio>=400`) | ✅ | ✅ | ❌ **硬禁用** | ❌ | ❌ |
| **深度业务建模**：`upsert_product_model` / `invariant` / `hypothesis` | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| **一线主动探测**：`web_surface_probe` / `http_request` / `auth_diff_probe` / `oob_probe` | ❌ **硬禁用** | ✅ | ❌ | ✅ | ✅ (仅按规约重放) | ❌ |
| **沙箱命令与结晶工具**：`shell_exec` / `crystallize_tool` / `run_crystallized_tool` | ❌ **硬禁用** | ✅ | ❌ | ✅ | ✅ (仅按规约重放) | ❌ |
| **内置动态浏览器**：`mcp__chrome-hook__*` (精选 13 项) / `browser_render` | ❌ **硬禁用** | ✅ | ❌ | ✅ (私有槽位) | ✅ (仅按规约重放) | ❌ |
| **受控工作区读写**：`fs_read` / `fs_write` / `fs_list` / `fs_search` | 仅受限 `fs_read` (禁读 `.js/.json`) | ✅ | 仅受限 `fs_read` (`<=4KB`) | ✅ (隔离于 `intents/<id>/`) | 仅读证据脚本 | 仅 `fs_read` (读产物/笔记) |
| **受控凭证入库**：`save_auth_profile` | ✅ | ✅ | ❌ | ✅ | ❌ | ❌ |
| **任务结单与原语回写**：`complete_intent` / `record_primitive` / `discover_asset` / `record_dead_end` | ✅ | ✅ | ✅ (不含结单) | ✅ | ❌ | ❌ |
| **漏洞提交**：`propose_finding` | ✅ | ✅ | ❌ | ✅ | ❌ | ❌ |
| **漏洞账本编审**：`list_findings_detail` / `curate_findings` / `dispatch_curator` | ✅ | ✅ | ❌ | ❌ **硬禁用** | ❌ | ✅ (前两项专职) |

### 关键设计考量
1. **为什么开启 `Swarm` 时物理剥离 `Lead` 的执行工具？**
   - 当 8 个并发 Worker 在线时，`Lead` 持有前台交互高优先级锁（`lead_inflight`）。若允许 `Lead` 直接调用 `shell_exec` 或浏览器，它一旦陷入 30～40 步的本地 `grep` 或单线程调试，不仅会撞上步数上限中断回复，还会长时间阻塞后台并发池。剥离执行工具后，`Lead` 只能在 **1～8 步内**完成“查阅黑板 → 下发 `priority >= 400` 置顶任务 → 裁剪违禁队列 → 中文回复操作员”；若满步仍未输出文本，自动进入无工具的 **Mandatory Settlement** 回合向操作员输出阶段汇报。
2. **为什么禁止 `Worker` 调用 `upsert_intent`（单一规划权）？**
   - 防止多 Worker 在执行过程中各自裂变子任务造成队列指数级膨胀与目标重叠。Worker 发现跨模块线索时统一以 `[LEAD-FOR-PLANNER]` 单行摘要追加至 `RECON_STATE.md`，由掌握全局视角的 `Strategist` 或 `Lead` 去重排期。

---

## 2. 八道结构化防跑偏与队列治理门禁

针对长程渗透测试中常见的“双脑失联、队列爆炸、学术普查、死循环复测与伪漏洞入库”，引擎在 `tools.rs` 与 `engine.rs` 落地了八道硬门禁：

1. **`Lead ⇄ Strategist` 操作员指令与禁令实时直通**
   - `extract_operator_directives_and_bans` 自动从 `CaseState.chat_messages` 提取最近操作员指令与明确负向禁令（如“不要再去爆破验证码了”），同时注入 `Strategist` 规划摘要与 `Worker` 置顶系统提示；
   - `strategist_cognitive_signature` 纳入操作员消息计数与 `Goal` 状态哈希，操作员发话后 `Strategist` 立即感知。
2. **操作员负向禁令秒级清队（0-Token Queue Hygiene）**
   - 在任务启动与每次收到操作员消息时，`enforce_hygiene_and_operator_bans_on_open_queue` 自动扫描存量 `Open` 队列，将命中禁令或学术普查规则的积压任务直接置为 `Pruned`，并将关联活跃自定义 `Goal` 的任务自动提权至 `priority = 450`；
   - 清队只是第一层。自 2026-11-27 起，点名的路径还会登记为 `BoundaryPolicy.deny_rules`，在运行时强制执行（见 ARCHITECTURE_DESIGN §4 第 4 条）。
3. **ARTEX 式队列背压限流（Queue Backpressure）**
   - 当就绪可认领的 `Open` 任务数已达到 `2 × max_concurrent_workers`（例如 8 Worker 已有 16 个待办）且所有活跃 `Goal` 均已有对应排期、无新原语突破时，`Strategist` 自动跳过周期性扩列，等待 Worker 池消化前沿任务。
4. **反学术普查门禁（Anti-Census Gate · One-Proof-Per-Root-Cause）**
   - 在 `upsert_intent` 入口直接拦截 `census`、`普查`、`offline quantification`、`离线量化`、`offline join`、`离线关联` 等统计型任务，强制智能体在拿到单条可复现证据后立即转向未测端点或纵深利用链。
5. **复测职责隔离门禁（Retest-Isolation Gate）**
   - 拦截 `Strategist` 向普通探索 Worker 派发 `promote-verify` / `Candidate→Verified` 类任务（普通 Worker 无权修改既有 Finding，避免形成“派单 → 改不动 → 再派单”死循环；旧单复现规约修补统一归口 `Curator`）。
6. **负向结果拒单门禁（Negative-Result Gate）**
   - `propose_finding` 直接拒绝 `-negative`、`bounded-negative`、`无 ATO`、`确实被强校验` 等“证明目标无漏洞”的记录，引导改用 `record_dead_end` 或认知笔记记录安全基线。
7. **谱系胶囊（Lineage Capsule）**
   - Worker 的上下文窗口随意图结束而消失，以前只有一句话结论留下来，下一位 Worker 只是从头再来。
   - 现在每次尝试结束都会留下内容寻址的胶囊（工具调用索引、产物、发现）；同一意图的下一次尝试（T1 → T2）和带 `parent_intent_id` 的续接意图，在系统提示里拿到有界的渲染，并被告知不要重复。`upsert_intent` 的交接文本里点名了已结束的意图 id 时会自动链接。
8. **0-Token StallGuard（停滞熔断）**
   - 意图内：连续 3 次工具调用在干活前就失败，或连续 6 次 HTTP 探测没有带回账本里没有的东西，立即结束探测进入结算，不再把剩余回合花在同一条死路上。
   - 案例级：最近 3 次已结算的尝试都做了真实探测却零产出时，就绪队列被暂挂并提示操作员；只有操作员的新输入才释放。
   - 两者都不调用模型。四个子系统（连同端点覆盖账本与 `http_batch`）各有一个消融开关，见 ARCHITECTURE_DESIGN §7。

---

## 3. VIP 独立并发通道与 `Curator` 首席漏洞编审官

### 3.1 为什么常规信号量会导致前台饥饿超时？
`tokio::sync::Semaphore` 严格遵循 FIFO 排队。在受并发数限制（如 `DEFAULT_LLM_CONCURRENCY = 2`）的编码计划 API 上，当 2 个 Worker 正在执行长耗时推理（各 60s）且另有 5 个 Worker 已排队阻塞在 `.acquire().await` 时，后来点击的 `Curator` 或 `Lead` 若共用同一信号量，必须排在队尾苦等 150s 以上直至超时。

### 3.2 `with_vip_llm_priority` 双信号量插队与两阶段分批编审
Holmes v4 在 `provider.rs` 中为三类大模型客户端同时维护 `semaphore`（常规后台槽位）与独立的 `vip_semaphore`（前台专属槽位），配合 `tokio::task_local!` 零侵入路由与 `GLOBAL_VIP_INFLIGHT` 礼让锁：

```mermaid
sequenceDiagram
    participant UI as Web 控制台 (漏洞与 PoC 面板)
    participant API as holmes-server (curate_case_findings)
    participant Cur as Curator (ActorRole::Curator)
    participant Store as CaseStore (events.jsonl)
    participant VIP as Provider VIP Semaphore

    UI->>API: POST /api/cases/{id}/findings/curate
    API->>Cur: try_claim_curator_job (防重入锁, running=true)
    API-->>UI: 200 OK (立即点亮实时进度横幅 + 2s 轮询)
    Note over Cur,Store: 阶段 1 (<20ms, 0 Token): 本地同源规则预去重
    Cur->>Store: auto_merge_duplicate_findings_in_ledger (优先保留 Verified 主洞, 无损合并产物)
    Store-->>UI: SSE CaseUpdated (重复数瞬间下降)
    loop 阶段 2: 按同目标聚类后 8 条/批 (单批 <8KB)
        Cur->>VIP: GLOBAL_VIP_INFLIGHT++ & with_vip_llm_priority (0ms 绕过排队 Worker)
        alt 主模型 90s 内正常返回
            VIP-->>Cur: 返回 curate_findings 工具调用
        else 主模型超时或 429 繁忙
            Cur->>VIP: 自动切换 fast_model (如 glm-5.3-flash) 重试本批
            VIP-->>Cur: 返回 curate_findings 工具调用
        end
        Cur->>Store: 提交 FindingCurated 事件 + 单轮直出跳过冗余确认轮
        Store-->>UI: 更新 batches_done/batches_total 与合并/润色计数
    end
    Cur->>Store: 对修补了 verification 的候选单自动派生 Verifier 复验
    Cur-->>UI: running=false, 展示完成摘要横幅并推送左侧通知
```

**Truth Gate #2 保护铁律**：`CaseState::apply` 在内核层保证 `FindingCurated` 若未修改 `verification` 复现契约，已获 `Verified` / `Signed` 的状态**绝不降级**；且任何 `Verified` / `Signed` 漏洞在未指定 `merged_into` 目标主洞时**严禁被归档为 `Rejected`**，防止 AI 误删真实战果。

---

## 4. 内置隔离 Chromium 与 `chrome-hook` 动态逆向引擎

为解决外部浏览器插件安装繁琐、污染个人日常浏览器配置以及无法在无头沙箱中拦截前端加解密函数的问题，Holmes v4 在 `crates/holmes-runtime/src/browser_bundle.rs` 与 `embedded/chrome_hook/` 内置了完整的浏览器动态分析栈：

### 4.1 独立浏览器打包与自动发现（`holmes browser-pack`）
- **探测优先级**：环境变量 `HOLMES_CHROME_BIN` → `<DATA_DIR>/runtime/browsers/chromium-bundled/` → 可执行文件同级 `browsers/chromium-bundled/` → 本机 Chrome/Chromium 自动克隆隔离包；
- 在 macOS APFS 上优先使用 `cp -cR` 写时复制（Copy-on-Write）秒级生成独立应用包与私有 Profile，与操作员个人浏览器进程、Cookie 及钥匙串 **100% 物理隔离**。

### 4.2 自动预埋 JS Hook 与 Worker 槽位隔离
当 `Worker` 调用精选的 13 个 `mcp__chrome-hook__*` 工具之一（如 `browser_launch`）时，`ToolExecutor` 在底层自动完成四项透明注入：
1. **命名空间与代理绑定**：强制注入 `project = <case_id>` 与案件当前 `upstream_proxy`（如 Burp `127.0.0.1:8080`）；
2. **每 Worker 私有会话槽位与重放预检**：将 `slot` 自动重写为 `worker-N`（及双账号对比槽位 `worker-N-b`），并在该 Worker 结束当前 `Intent` 时自动调用 `browser_close` 回收 Chromium 标签与内存；调用 `browser_replay` 时先通过 `resolve_only=true` 提取实际待发 URL 与 HTTP Method，经过 Scope、操作员硬禁令与 Risk Gate #1 审批通过后才允许浏览器真正发包；
3. **主世界（Main-World）JS 加解密与网络 Hook 自动预载**：启动页面前自动将 `tools/hooks/{crypto_log.js, xhr_log.js, fetch_log.js}` 作为 `init_script` 注入，原生 Hook `CryptoJS`、`WebCrypto crypto.subtle.{encrypt,decrypt,sign,importKey}`、`JSEncrypt`、`JSON.stringify`、`XMLHttpRequest` 与 `fetch`；Worker 只需调用 `browser_eval(dump_hooks=true)`（以 `isolated_context=False` 运行于页面主世界）即可直接读取 UTF-8 明文入参、密钥、IV 与调用栈；
4. **登录态精准鉴别与入库唤醒**：每当 `browser_action` / `browser_storage_save` 捕获到目标域的新有效认证 Cookie（自动排除 `_ga`、`csrf_token`、`locale` 等匿名追踪/CSRF 辅助 Cookie）或真实 `Authorization` JWT/Bearer 令牌时，`sync_chrome_hook_session_to_case` 才将其归一化合并写入 `workspace/auth_profiles.json` 并登记 `auth_session` 原语，瞬间唤醒所有挂起的鉴权后任务。

---

## 5. 协议级实战战法手册（Playbooks）与受控凭证保险箱

### 5.1 按意图自动挂载协议 Playbook 与驻留分支热上下文（`build_worker_tactical_playbook_and_context` + `StickyBranchState`）
- **同分支驻留热上下文延续（Sticky Branch Worker）**：当同一 `Worker` 结束前序意图并产生新 `Primitive`、续接意图（`parent_intent_id`）或同目标下游 `Chain` / `DeepDive` 任务时（且消融开关 `ablation.lineage_capsule` 开启），优先认领关联下游节点，自动携带前一步提取的原语摘要、结论与工具轨迹，并在同目标连续攻坚期间保持隔离浏览器会话槽位不断开，打通“前端逆向提取密钥 → 加密登录 → 鉴权后深挖”与“配置泄露 → 内网 SSRF”等多步攻击链。
- **GraphQL / 批量数据导出战法**：当任务命中 `graphql` 或 `batchExport` 时，自动挂载四步实战规程（① 明确区分破坏性写操作与 `pageSize: 1` / `limit: 1` 最小化只读查询，严禁自我阉割为只发缺参报错包；② 探测 `__schema` / `__type` 内省与近似字段名错误回显；③ 测试未授权敏感字段投影、关联对象嵌套穿透与跨租户过滤条件篡改；④ 结合 `auth_diff_probe` 做多主体差分与查询参数注入）。
- **批量赋值与对象状态提权战法**：当任务涉及 `profile` / `account` / `role` / `user` / `setting` 等状态接口时，对比 `GET` 返回的权限/归属字段并测试在 `POST`/`PUT`/`PATCH` 中注入 `role` / `isAdmin` / `tenantId` 等敏感属性，随后二次 `GET` 验证状态持久化。
- **前端 JS 包与客户端加解密逆向战法**：当任务涉及登录加密、签名或前端 Bundle 时，自动引导定位硬编码 AES/RSA/HMAC 密钥与 IV，编写 `holmes_http` 脚本复现加签登录并通过 `save_auth_profile` 落盘新会话。
- **二阶 SSRF 与路径穿越战法**：当任务涉及头像/Webhook/URL 抓取或文件下载参数时，自动关联已发现的内网配置地址（Metadata/内部端口）与 `oob_probe`，并对文件读取参数执行路径穿越差分校验。
- **布尔/差分注入与后台 XSS 战法**：对搜索/过滤参数对比永真与永假布尔条件响应长度差异；对 XSS 候选点强制验证真实 HTML/DOM 渲染上下文，排除纯 `application/json` 转义回显误报。
- **反工作区考古预算**：启动时直接向 Worker 注入已注册 `crystallized_tools` 清单，硬性规定本地文件读取 `<= 2` 轮，立即进入实网探测或复用结晶脚本。

### 5.2 受控凭证保险箱与侦察板无损合并（Controlled Credential Vault & Recon Merge）
- 提供一等工具 `save_auth_profile(role, header_name, header_value, headers?, notes?)`；
- 对任何经由 `fs_write("auth_profiles.json")` 或 Web 控制台写入的多形态结构（前端 `role`/`header_name`/`header_value`、Agent `name`/`bearer`/`cookies` 以及旧式对象字典）统一在服务端锁保护下执行无损归一化合并（显式删除时才传 `replace: true`），并对 `RECON_STATE.md` 按章节段落去重合并，杜绝控制台陈旧草稿覆盖后台 Worker 刚写入的侦察成果。

---

## 6. Web 控制台信息架构与交互设计（`web/src`）

控制台基于 React 19 + TypeScript 构建，围绕“全局态势 → 资产项目 → 专项工作台 → 单点证据深潜”组织：

1. **顶层导航页（`App.tsx`）**
   - **仪表盘（Dashboard）**：全局活跃任务、待审批横幅、资产项目卡片与快速新建向导；
   - **资产项目（Programs · `ProgramWorkbench.tsx`）**：下辖子案件编排、Scope 与 OSINT 发现晋升、跨案共享认知图谱、资产级共享凭证库与资产汇总报告导出；
   - **跨案漏洞库（Findings Library）**：支持关键词与严重度筛选，点击任意漏洞行通过深链路由 `#/case/<caseId>/findings/<findingId>` **直接跳转打开对应漏洞的独立详情视图**，左上角一键 **`← 漏洞库`** 原路返回；
   - **记忆宫殿（Mind Palace）** 与 **系统设置（LLM Providers & MCP）**。
2. **案件战术工作台（`CaseWorkbench.tsx` · 左对话右八维面板）**
   - **左栏**：与 `Lead` 实时流式对话、中途 `Steering` 纠偏、快捷审批条与活跃工具脉冲指示；
   - **右栏 9 大页签**：`执行记录 (Exec)` · `HTTP 流量与重放器 (Traffic & Repeater)` · `轨迹与凭证保险箱 (Trace & Vault)` · `沙箱工作区浏览编辑 (Workspace)` · `业务认知板 (Cognition)` · `反应式攻击图可视化 (Attack Graph)` · `端点覆盖 (Endpoints)` · `漏洞与 PoC（含 AI 编审实时进度条、独立详情页与上一条/下一条翻阅）` · `策略与审批 (Policy & Approvals)`；
   - **端点覆盖页签**：按 origin + 路径模板列出每个端点的方法、最近状态与角色矩阵，可按“仅未请求 / 仅单身份 / 仅脚本自述”过滤；带 `?` 的状态来自脚本自述回执，只是线索。
   - **右侧滑出抽屉（`ArtifactDrawer.tsx`）**：点击任意 `Artifact <blake3>` 徽章即时检视不可变原始 HTTP 报文或终端输出。
