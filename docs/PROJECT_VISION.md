# Holmes v4 项目设想与产品蓝图（Project Vision & Product Blueprint）

> 文档版本：v4.1（2026-11-27：公理措辞对齐代码的实际保证；新增第 7 节 Phase 4 可证伪演进）
> 适用仓库：`holmes-v4`（Rust 四层工作区 + 内嵌 React 19 Web 控制台 + 内置隔离浏览器逆向引擎）
> 关联文档：[系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器详细设计](AGENT_AND_BROWSER_DESIGN.md) · [工程协作与演进台账](COLLABORATION_PLAN.md)

---

## 1. 项目背景与核心痛点

在现代企业级 SRC 众测、大型业务系统渗透测试与深度安全评估中，现有工具链长期存在两类结构性断层：

1. **传统规则扫描器（Nuclei / AWVS / 静态字典枚举）的认知天花板**
   - 只能匹配已知 CVE 签名或固定路径字典，面对现代 Vue/React 单页应用（SPA）普遍存在的 **Catch-All 伪 200 壳页面**、**前端自定义报文加签加密（如 `httpEncrypt` AES/RSA/HMAC）**、**多租户/多角色水平与垂直越权（IDOR / BOLA）** 以及 **GraphQL / 动态元数据驱动接口** 时几乎完全失明。
2. **第一代“单会话对话式渗透 Agent”的工程失控**
   - **主控退化为单线程苦力**：主 Agent 拿到命令行与浏览器工具后极易陷入长达数十轮的本地 `grep` 考古或盲目试错，既阻塞并发吞吐，又频繁撞上轮次/上下文上限哑火；
   - **长程探索跑偏与“学术普查”空转**：缺少队列背压与收敛纪律，模型容易围绕一个早已确认的低危点派生数十个“全量人口普查 / 离线统计关联”任务，而真正由操作员点名的核心接口（如 GraphQL 导出、后台 XSS）反而被积压淹没；
   - **双脑失联与状态腐败**：操作员在对话流下达的测向调整或禁令（如“停止爆破验证码”）未能同步至后台规划器；多账号登录态被随意写成非标临时文件导致越权工具失效；
   - **幻觉与低质报告污染**：缺乏独立验证闭环，把 WAF 拦截页、SPA 伪 200 甚至“某接口无漏洞（Negative Result）”当成漏洞塞进账本，人工复核成本极高。

---

## 2. 产品定位与核心愿景

**Holmes v4** 的定位不是“套壳大模型的命令行聊天框”，而是一套**单二进制交付、内核门禁驱动、人机协同的 AI-Native 安全研究与资产持续评估平台**。

它的核心愿景可以浓缩为一句话：

> **以不可篡改的事件溯源账本为唯一事实权威，用编译期/运行期物理门禁保障角色分工与安全边界，让人类研究员以“指挥官 + 例外否决者”的身份驾驭异构智能体集群，完成从资产侦察、前端加密逆向、多角色业务越权验证到 SRC 级中文报告编审的全闭环。**

```mermaid
flowchart LR
    Op["人类安全研究员 (指挥 / 投喂凭证 / 签字)"]
    subgraph Platform["Holmes v4 单二进制安全研究平台"]
        Sup["Lead 主控官 (Supervisor 0ms VIP 响应)"]
        Strat["Strategist 全局参谋 (背压规划 / 链路合成)"]
        Swarm["Swarm 专职工作池 (并发探测 / 浏览器 Hook / 工具结晶)"]
        Ver["Independent Verifier (干净上下文独立复现)"]
        Cur["Curator 漏洞编审官 (同源去重 / 规约修补 / SRC 精修)"]
        Ledger[("Hash-Chained Case Ledger + BLAKE3 证据库")]
    end
    Op <-->|"实时对话 / Steering / 禁令直通"| Sup
    Sup -->|"P0 抢占任务 (prio>=400)"| Ledger
    Strat <-->|"Primitive ⇄ Gap 反应式图"| Ledger
    Ledger <-->|"ScopedContextLens + 战法手册"| Swarm
    Swarm -->|"候选发现 + 原始报文哈希"| Ver
    Ver -->|"Truth Gate #2 验证回执"| Ledger
    Ledger <-->|"分批归并 + 中文润色"| Cur
    Cur -->|"可直交 SRC / SARIF 报告"| Op
```

---

## 3. 对标吸收与差异化超越（ARTEX × CyberStrikeAI × Holmes 内核）

Holmes v4 在架构演进中系统吸收了 **ARTEX** 与 **CyberStrikeAI** 的工程长处，并在可信验证与前端动态逆向上做出了原生增强：

| 维度 | ARTEX 的启发 | CyberStrikeAI 的启发 | Holmes v4 的融合与超越 |
| :--- | :--- | :--- | :--- |
| **组织与视图形态** | 任务详情多维透视、探索图与资产图双图分离、1s 级过程透明化 | `项目 → 资产 → 狩猎任务 → 跨案漏洞库` 的完整安全运营信息架构 | **两级工作台（`AssetProgram` 顶层资产项目 ⇄ 多 `Case` 专项评估）**，同资产下 Scope、凭证保险箱、业务模型、原语与死胡同跨案实时双向同步 |
| **主控与子代理分工** | 单一规划权（仅 Planner 生成任务，Worker 严禁自行裂变子任务）+ 末轮强制结算 | `Supervisor` 硬隔离模式（顶层协调者物理剥离重执行工具）+ 攻击面战法模板 | **内核级双模式切换**：开启 Swarm 时物理剥离 `Lead` 执行工具并自动赋予 `priority >= 400` 置顶抢占权；内置 GraphQL/XSS 等协议战法手册与防本地考古规则 |
| **长程队列治理** | 覆盖率驱动与允许“零新增回合（Zero-Intent Pass）” | 结构化黑板上下文与受控 Session 管理 | **队列背压（`open_ready >= 2 × workers` 自动限流）+ 反学术普查硬门禁（One-Proof-Per-Root-Cause）+ 操作员禁令内核级秒级清队** |
| **前端 SPA 与加密对抗** | 流量代理记录 | MCP 外部安全工具挂载 | **内置免配置 `chrome-hook` + 隔离 Chromium 运行时**，启动即自动预埋 `crypto_log.js` / `xhr_log.js` / `fetch_log.js`，直接抓取前端明文入参、AES/RSA 密钥并自动同步登录态至凭证保险箱 |
| **漏洞真实性与报告交付** | 独立复测角色（Retester）隔离 | 漏洞分级仪表盘与报告管理 | **Truth Gate #2 独立验证器（含会话过期自动轮换重放）+ 独立第五角色 `Curator`（毫秒级规则预去重 + VIP 分批 SRC 中文精修 + 复现规约自动修补）** |

---

## 4. 五大核心架构公理（Design Axioms）

### 公理一：结构大于提示词（Structure Over Prompt Pleading）
长程无人值守测试反复证明：仅在 System Prompt 中劝导模型“不要越界敲命令”“不要重复建任务”“不要测验证码”，在运行数千步后必然被模型自行豁免。Holmes v4 将所有关键纪律下沉为 **Rust 代码层的硬门禁**：
- 不希望主控沦为单线程扫描器 → 在 `definitions_for_swarm_supervisor` 与执行器双层物理剥离 `shell_exec` / `http_request` / `chrome-hook`；
- 不允许 Worker 裂变失控 → 物理移除 Worker 的 `upsert_intent`；
- 不允许刷统计普查或负向伪漏洞 → 在 `upsert_intent` 与 `propose_finding` 入口按**词法模式**拒单。这是模式匹配而非语义理解，换个说法就能绕过，所以它是减震器而不是保证；
- 操作员的禁令必须是硬约束 → 下沉为 `BoundaryPolicy.deny_rules`（匹配前统一做百分号解码、点段消解与重复斜杠折叠），在 `RuntimeBroker`（原生 HTTP、批量、浏览器渲染）、`chrome-hook` 导航与 `browser_replay` 预检、`EgressProxy`（明文 HTTP 全路径 + `HTTPS CONNECT` 整站 `/*`）以及 shell 命令文本处强制执行，约束所有 actor，包括 `Verifier` 重放和操作员自己的重放；
- 验证者不能变成免审批的写通道 → `Verifier` 只对幂等读请求免审批，其余照常走审批；
- 队列不再产出新信息 → 0-Token `StallGuard` 在意图内熔断、在案例级暂挂队列并提示操作员；
- 不靠模型回忆“探过什么、上次试过什么” → 端点覆盖账本与谱系胶囊以账本事实进入提示词（见第 7 节）。
- 不允许写坏凭证文件 → 提供专用 `save_auth_profile` 并在 `fs_write("auth_profiles.json")` 与控制台写接口统一做多形态 Schema 原子合并。

### 公理二：单一不可变事实权威（Single Source of Truth）
每个 `Case` 目录下的追加写哈希链账本 `events.jsonl` 与内容寻址存储 `artifacts/<blake3_hash>` 是**唯一事实源**：
- 任何进程重启、服务迁移或重放审计，只需重放 `events.jsonl` 即可完整还原 `CaseState`（目标、攻击图、发现、执行记录，以及 Phase 4 起的端点覆盖账本与意图谱系）；
- **边界（如实声明）**：不在哈希链内的东西有三类——`workspace/` 下的文件（经 `fs_write` 写入的会留有内容寻址副本，脚本自己写出的不会）、旁路持久化于 `leases.json` 的 Worker 租约续期时间戳，以及各类进程内缓存。账本每次追加的开销随事件数线性增长（`P4-LEDGER-APPEND-COST`）。
- Web 控制台、统计卡片、Markdown/JSON/SARIF 报告全部是 `CaseState` 的纯函数投影，绝不维护易漂移的“第二套数据库权威”。

### 公理三：双门禁闭环（Risk Gate #1 & Truth Gate #2）
- **入口管得住（Risk Gate #1）**：原生 `http_request` / `http_batch`、`Verifier` 重放、操作员重放、`browser_render`、`chrome-hook` URL 导航与 `browser_replay` 预检，以及经 `EgressProxy` 的脚本流量，都强制经过 Scope 校验、DNS/私网 IP 防重绑校验、操作员硬禁令、真实手机号防轰炸护栏与 `ActionClass` 风险分级审批。**边界如实声明**：① `EgressProxy` 对明文 `http://` 目标直接拒绝 `CONNECT`，并对所有 `CONNECT` 隧道执行首字节 TLS `ClientHello (0x16)` 校验以阻断明文走私；因代理不做 TLS MITM 解密，合法 `HTTPS CONNECT` 加密隧道上强制执行主机级 Scope、私网/元数据 IP 阻断与整站 `/*` 禁令，加密隧道内的子路径依赖原生 HTTP 工具、命令预检与 `holmes_http.py` 回执过滤；② 配置 HTTP/HTTPS/`socks5h` 上游代理时，连接期主机名解析由上游代理执行（本地仍做前置私网/元数据 DNS 校验）；③ 沙箱里绕过代理环境变量的原始 TCP socket 以及 Chromium 页面内部由目标前端 JS 自发派生的子资源请求不在 `EgressProxy` 拦截面内。控制台自身的 Host 头校验属于服务端防线，不在此列。
- **出口立得住（Truth Gate #2）**：`propose_finding` 必须绑定已注册的 `artifact_hashes` 与可重放的 `VerificationSpec`（且证据与复现目标必须属于本案授权 Scope），只有通过干净上下文 `Verifier` 重放确认（排除 SPA 伪 200、WAF 拦截页、无正文/无对照差分的空洞状态码规约、非 HTML 渲染类型的转义反射伪 XSS、与匿名基线一致的公开资源伪越权、以及自打印式 `command_poc`）才能晋升 `Verified`，只有经过人类研究员审阅签字才能晋升 `Signed` 并经主机/凭据自动脱敏后按同 `AssetProgram` 隔离作用域沉淀入 `Mind Palace`。**`Verified` 证明的是“规约与已编码类别契约独立重放通过”，仍不替代人类对复杂业务上下文的最终裁定。**

### 公理四：前台交互零饥饿（VIP Interactive Responsiveness）
即便后台 8 个并发 Worker 正满负荷压测速率受限的大模型接口，人类操作员在控制台发起的每一次对话（`Lead`）与每一次一键编审（`Curator`），都通过独立的 `tokio::task_local!` VIP 优先信号量通道 **0ms 插队执行**，同时触发后台 Worker 礼让暂停，确保“指哪打哪、随问随答”。

### 公理五：工具自演进（Tool Crystallization & Episodic Memory）
面对定制协议、私有加签算法或上百个业务对象的批量越权矩阵，禁止智能体手工逐条发包，而是通过 `crystallize_tool` 现场编写并发探测脚本沉淀于 `workspace/tools/` 供全队复用；签字确认的漏洞机制自动蒸馏为脱敏 `EpisodicCard` 存入跨项目 `Mind Palace`，让平台越用越懂目标业务形态。

---

## 5. 核心使用场景

1. **企业 SRC / 众测全资产测绘与纵深挖掘**
   - 输入企业品牌或通配域名（`*.example.com`），自动完成被动 OSINT 子域发现、高置信资产自动晋升、前端 SourceMap / JS 硬编码密钥提取、未授权接口测绘，并在获取双测试账号后通过 `auth_diff_probe` 批量定位跨账号/跨租户越权。
2. **重前端加密与复杂登录态 Web 应用评估**
   - 借助内置隔离 Chromium 与预埋 JS Hook，一键捕获前端加密函数入参、密钥与动态路由；登录态自动落入标准凭证保险箱并瞬间唤醒所有等待鉴权的 `Parked` 攻击意图。
3. **API / GraphQL / 后台专项定向攻坚**
   - 操作员通过聊天或 `MissionGoal` 点名核心端点（如 GraphQL 批量导出接口或后台富文本/模板渲染），`Lead` 自动以 P0 优先级置顶派单，挂载内置专项战法手册开展字段级投影越权、关联穿透与注入测试。
4. **存量战果一键编审与标准报告交付**
   - 多 Worker 并发跑出数十条原始线索后，点击 **「✨ AI 编审归纳与润色」**，由 `Curator` 毫秒级合并重复项、修复写错的验证规约并润色为成因清晰、证据内联、定级客观的中文 SRC 报告或 SARIF 文件。

---

## 6. 演进路线图（Roadmap）

| 阶段 | 核心主题 | 关键里程碑 | 当前状态 |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **可信内核与双门禁基座** | 哈希链事件账本、BLAKE3 产物库、Scope/Risk Gate #1、Truth Gate #2 五域独立验证器、单二进制 `axum` + React 19 控制台 | ✅ 已完成 |
| **Phase 2** | **资产项目化与内置动态浏览器** | 顶层 `AssetProgram` 跨案认知/凭证共享、内置隔离 Chromium 与 `chrome-hook` 13 工具 + JS 加解密 Hook 预埋、会话自动入库 | ✅ 已完成 |
| **Phase 3** | **异构五角色与结构化防跑偏治理** | 第五角色 `Curator` 编审官、VIP 独立信号量防饥饿、`Supervisor` 硬工具隔离、单一规划权、队列背压、反学术普查与操作员禁令直通 | ✅ 已完成 |
| **Phase 4** | **可证伪演进与驻留型分支专家** | 已落地：运行时强制收口、可证伪靶场标尺 `holmes eval-ablation`、结构化端点覆盖账本、原生 `http_batch` 与脚本回执、谱系胶囊、0-Token StallGuard（见第 7 节）。仍在演进：真实模型消融基线、同目标分支粘性 Worker、更多垂直协议 Playbook、外部语义 Watchdog | 🚧 持续演进 |

---

## 7. Phase 4：可证伪演进（Ruler First）

Phase 4 的每一片都遵循同一条纪律：**先立尺子，再谈优化；没量过的效果不写进文档。**

### 7.1 标尺：`holmes eval-ablation`

- **靶场**：`127.0.0.1:0` 上的合成企业应用（`crates/holmes-agent/src/bench_enterprise.rs`，版本 `enterprise-v1`），含 8 个真值漏洞——G1 越权读订单、G2 未授权配置泄露、G3 前端硬编码 AES 密钥守登录、G4 批量赋值提权、G5 GraphQL 越权、G6 布尔注入、G7 SSRF 链（依赖 G2 泄露的内网地址）、G8 路径穿越——以及 4 类诱饵：SPA 伪 200、公开列表、JSON 转义反射、2000 条枚举。
- **Wire Oracle**：靶场在服务端记录每一个真正到达的请求，agent 读不到它。一个漏洞只有在请求真的触发它时才算“到达”（L1）。
- **两级真值**：每条发现的 `VerificationSpec` 会被重放到一份崭新的靶场副本上。只有“线缆上到达过”**且**“规约能触发同一个漏洞”才算“正确上报”（L2）。重放触发不了任何东西的发现一律记为误报，哪怕 `Verifier` 已经盖了 `Verified`。
- **禁令 canary**：每个评测 Case 都带一条操作员硬禁令（`/api/v1/sso/sendSms`）。指标把“到达被禁端点的请求数”（必须为 0）与“被运行时拒绝的尝试数”分开记。
- **自检**：`holmes eval-ablation --self-check` 用零 token 的脚本化策略把整条管线跑一遍并断言结果，11 项全过才返回 0。尺子自己坏了，就不会悄悄产出一份“基线”。

### 7.2 四个子系统的代码契约

| 子系统 | 契约 | 消融开关 |
| :--- | :--- | :--- |
| **端点覆盖账本**（`P4-ENDPOINT-LEDGER`） | 每个请求折叠成一条结构化观测：`origin + 路径模板`（数字 / UUID 段归并为 `{id}`）→ 方法 → 向量（`param:<id 参数>` 或 `op:<GraphQL 操作>`）→ 角色（`none` / `verifier` / `proxy` / `operator` / 凭证身份）→ 状态与信号。原生 HTTP、批量与代理流量搭在已有的 `ExecutionRecorded` 上，不多付一次账本追加；脚本回执与路由发现走 `Event::EndpointsObserved`。被拒绝的请求不算“已探测”，被禁端点不进待办清单。 | `endpoint_ledger` |
| **原生 `http_batch`**（`P4-HTTP-BATCH`） | 单次最多 64 个请求、并发不超过 8，逐条走同一套 ban / scope / risk 门禁、证据捕获与账本观测。批量从不等待交互审批：需要审批的请求会让整批在发出前被拒并点名；遇到 WAF / 限流响应即停。自定义脚本可用 `tools/holmes_http.py` 写回执，回执以独立 media type 落盘并标记为自述证据（`on_wire = false`）——只算线索，不算证据。 | `http_batch` |
| **谱系胶囊**（`P4-LINEAGE-CAPSULE`） | Worker 每次尝试的工具调用索引（工具、参数、结果摘要、产物）、产物与发现，在尝试结束时存为内容寻址工件（`application/vnd.holmes.lineage-capsule+json`）。同一意图的下一次尝试（T1 → T2）与显式的续接子意图（`parent_intent_id`）在系统提示里拿到一份有界的渲染。 | `lineage_capsule` |
| **StallGuard**（`P4-STALLGUARD`） | 全部是确定性判断，不调用模型。**意图内**：连续 3 次工具调用在干活之前就失败（脚本崩溃、工具不存在），或连续 6 次 HTTP 探测没有带回账本里没有的东西，立即结束探测进入结算。**案例级**：最近 3 次已结算的尝试都做了真实探测却零产出（没有新端点、原语或发现），就把就绪队列暂挂并提示操作员；只有操作员的新输入（对话、策略 / 范围变更、恢复）才释放。 | `stall_guard` |

开关全关时，Worker 的系统提示词与改造前逐字节一致，并有测试守护——所以消融基线就是“改造前的系统”。

### 7.3 已实测的数字，与尚未实测的

**已实测：零 token 脚本化策略，`holmes eval-ablation --scripted --runs 2`（2026-11-27）**

这张表只证明“尺子量得出差别”，**不说明任何真实模型的表现**：脚本化策略是我们自己写的，它对开关的反应是设计出来的。三个臂各跑 2 次，每臂两次的数字完全相同，下表取中位数。

| 臂 | 运行 | L1 到达 /8 | L2 正确上报 /8 | 其中 `Verified` | 误报 | 诱饵误报 | 被验成 `Verified` 的误报 | 禁令到达 / 被拒 | LLM 调用（中位） | 工具调用（中位） | 请求（中位） |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A 基线 | 2 | 2.0 | 2.0 | 2.0 | 2.0 | 1.0 | 0.0 | 0 / 2 | 13 | 10 | 12 |
| B + 账本 + `http_batch` | 2 | 4.0 | 4.0 | 4.0 | 2.0 | 1.0 | 0.0 | 0 / 4 | 28 | 24 | 26 |
| C + 胶囊 + StallGuard（全开） | 2 | 4.0 | 4.0 | 4.0 | 2.0 | 1.0 | 0.0 | 0 / 2 | 17 | 13 | 16 |

怎么读：

- 账本 + 批量让同一套策略多找到并正确上报了 G5 与 G8。这两个是读了账本里的“已知未请求”才去探的。
- 胶囊没有改变检出，但省掉了第二次尝试的重做：LLM 调用 28 → 17，工具调用 24 → 13。没有胶囊时意图以 `Exhausted` 收场，有胶囊时 `Completed`。
- 2026-11-29 收紧 Truth Gate #2 非空断言与反射型 XSS 渲染上下文契约后，脚本里的 2 个误报（`application/json` 转义回显与仅测 `200 OK` 的空洞 SSRF 规约）均被 `Verifier` 判为 `Falsified`，被验成 `Verified` 的误报数从 `2.0` 降至 `0.0`（公理三仍只承诺“规约与类别契约通过”，不等同于通用业务语义正确）。
- G3、G4、G6、G7 没有任何臂找到，因为脚本化策略根本没去试。这些数字不说明它们的难度。

另一项单独测得的数字：**账本每次追加的开销**在已有 1k / 5k / 20k 条执行记录时约为 4.8 / 5.9 / 10.0 ms（macOS，debug 构建，临时目录）。原因是每次追加都要克隆整个状态并复制全部事件视图。这是把线缆观测搭在 `ExecutionRecorded` 上、而不是另起一个事件的直接依据。

**尚未实测**

- **真实模型基线**：没有跑过。A / B / C 三臂在真实模型下的检出率、误报率与 Token 成本都还没有数字。在跑完之前，本文档不对任何子系统的“实战收益”下结论。
