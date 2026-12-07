# Holmes v4 系统架构与核心内核设计文档（System & Kernel Architecture Design）

> 文档版本：v4.5（2026-12-07：同步 `GraphReactor` `E0`–`E8` 事件驱动拓扑、冷热 `EstateGraphStore`、`PlatformEvolutionStore`、双层混合 Truth Gate #2、负向证伪 Truth Gate #3 与三维指挥舱 `MissionMode`）
> 适用范围：`crates/holmes-kernel` · `crates/holmes-runtime` · `crates/holmes-agent` · `crates/holmes-server`
> 关联文档：[项目设想与产品蓝图](PROJECT_VISION.md) · [多智能体与浏览器详细设计](AGENT_AND_BROWSER_DESIGN.md) · [工程协作与演进台账](COLLABORATION_PLAN.md)

---

## 1. 总体分层架构

Holmes v4 采用严格的**四层 Rust Crate 单向依赖架构**，前端单页应用（`web/dist`）、主世界 JS Hook 脚本与内置预置工具均在编译期静态嵌入单一可执行文件 `holmes` 中，开箱即用，无需外部数据库服务。

```mermaid
flowchart TB
    subgraph UI["前端交互层 (web/ · React 19 + TypeScript + Vite)"]
        SPA["安全研究控制台 (3D Mission Control Pod · AssetProgram ⇄ CaseWorkbench · SSE 实时流)"]
    end

    subgraph Server["服务与报告层 (crates/holmes-server)"]
        Auth["Loopback/受控绑定 + Host 防 DNS 重绑 + 常量时间 Bearer 鉴权 (auth.rs)"]
        Routes["REST 控制面 + ActiveMissionProfile 遥测 + SSE 广播 (routes.rs)"]
        Report["统一内核脱敏 Markdown / JSON / SARIF 2.1.0 报告引擎 (report.rs)"]
    end

    subgraph Agent["反应式图编排与认知层 (crates/holmes-agent)"]
        Reactor["事件驱动 GraphReactor: E0..E8 拓扑调度 (graph/reactor.rs & triggers.rs)"]
        Runner["统一两阶段 TurnRunner + 零变异 KV 缓存前缀 + 聚光灯防注入 (loop_engine/)"]
        Tools["六主体分权工具执行器 + Truth Gate #3 裁决校验 + 战法挂载 (tools.rs)"]
        Prov["多协议流式 LLM 客户端 (OpenAI/OpenCode/Anthropic/Gemini) + VIP 双信号量 (provider.rs)"]
        Intel["受控在线漏洞情报适配器 (Responses API + OSV/GHSA/NVD · web_intel.rs)"]
    end

    subgraph Runtime["受控执行与门禁层 (crates/holmes-runtime)"]
        Broker["RuntimeBroker: Risk Gate #1 + 防泄密守卫 + Tier 1/Tier 2 验证器 (broker.rs)"]
        Sandbox["工作区路径监禁沙箱 + 外部受控凭证库同步 + 脚本回执采集 (sandbox.rs / vault.rs)"]
        Proxy["案件级透明 HTTP/HTTPS CONNECT 出站审计代理 + TLS 首字节防走私 (proxy.rs)"]
        CDP["Zero-Keyring 原生 Rust CDP 隔离浏览器管理器 + 主世界 JS Hook (browser_cdp.rs)"]
    end

    subgraph Kernel["确定性事实与图内核层 (crates/holmes-kernel)"]
        Store["排他锁追加写 BLAKE3 哈希链账本 + 增量尾重放缓存 (store.rs / cache.rs)"]
        State["CaseState + TacticalPhase 五级调度 + O(1) 报文索引 + 统一脱敏器 (state.rs / redact.rs)"]
        Estate["EstateGraphStore: SQLite 冷存储 + petgraph 热图谱 (estate.rs)"]
        Evo["PlatformEvolutionStore: 哈希链审计全局算子 / 战法 / 调优仓 (evolution.rs)"]
        Prog["AssetProgram 顶层资产共享与 MindPalace 经验卡片库 (program.rs / mind_palace.rs)"]
    end

    SPA <-->|"HTTP REST + Fetch SSE (Bearer Header)"| Auth
    Auth --> Routes
    Routes --> Report
    Routes --> Reactor
    Routes --> Broker
    Reactor --> Runner
    Runner --> Tools
    Runner --> Prov
    Tools --> Intel
    Tools --> Broker
    Broker --> Sandbox
    Broker --> Proxy
    Broker --> CDP
    Broker --> Store
    Broker --> Estate
    Broker --> Evo
    Store --> State
    Routes --> Prog
```

### 各 Crate 边界契约
| Crate | 核心职责 | 严禁越界红线 |
| :--- | :--- | :--- |
| **`holmes-kernel`** | 定义领域模型、哈希链事件 `Event`、确定性状态折叠 `CaseState::apply`、`TacticalPhase` 五级调度、`SettlementVerdict` 六项负向证伪校验、$O(1)$ 线缆索引、统一脱敏器、`EstateGraphStore`、`PlatformEvolutionStore`、`AssetProgram` 与 `MindPalace` | **零网络与零子进程确定性内核**：禁止任何网络请求、外部命令执行或大模型调用；相同 `events.jsonl` 在任意机器重放必须得到逐字节一致的 `CaseState` |
| **`holmes-runtime`** | 强制执行 Scope 与禁令校验、DNS 防内网穿透/防重绑、出站情报防泄密守卫、`ApprovalHub` 实时审批、沙箱隔离、原生 HTTP / `http_batch` / HAR 导入流量检索、原生 Rust CDP 浏览器控制及 Tier 1 `VerificationSpec` 重放 | 不含任何业务提示词或规划推理逻辑；任何未通过 `BoundaryPolicy` 门禁的请求默认拒绝（Fail-Closed） |
| **`holmes-agent`** | 驱动 `GraphReactor`（`E0`–`E8`）与两阶段 `TurnRunner`，调度 `Lead`、`Strategist`、`Worker`、`Verifier/BlindJudge`、`Curator` 与 `FalsificationCritic`，维护静态 KV Cache 前缀与工具权限边界 | 一切目标网络交互与文件系统落盘**必须**经由 `RuntimeBroker` 与 `CaseStore`，严禁绕过 Broker 直接发包或起子进程 |
| **`holmes-server`** | 提供受控 HTTP API、SSE 实时流、`ActiveMissionProfile` 运行态托管、策略热更新与多格式脱敏报告导出 | 仅做协议适配、生命周期托管与只读视图投影，不绕过账本直接篡改案件事实 |

---

## 2. 事件溯源账本、跨案图谱与平台存储模型（`holmes-kernel`）

### 2.1 磁盘目录布局
平台根目录（`--root <DATA_DIR>`，默认权限 `0700`）采用自描述分层结构：

```text
<DATA_DIR>/
├── platform/
│   ├── providers.json                 # 模型服务商配置（0600，API Key 前端自动掩码）
│   ├── mcp.json                       # 外部扩展 MCP 服务配置
│   ├── programs/<program_id>/         # 顶层资产项目（共享 Scope / auth_profiles.json / RECON_STATE.md）
│   ├── estate/estate.sqlite           # 跨案资产关系图谱冷存储（可由各 Case 账本 100% 重建）
│   ├── evolution/                     # 平台三层受控自演进仓（audit.jsonl 哈希链 + 全局只读算子 + 战法 + 调优参数）
│   └── mind-palace/                   # 跨项目脱敏机制卡片库（含同资产 ACL、TTL 与撤销状态）
├── runtime/
│   └── browsers/chromium-bundled/     # Zero-Keyring 物理隔离的 Holmes Chromium 浏览器运行时
└── case-<id>/
    ├── .lock                          # 跨线程/跨调用 flock 排他/共享锁文件
    ├── events.jsonl                   # 唯一事实权威：BLAKE3 前后哈希链接的追加写事件流
    ├── leases.json                    # 旁路原子持久化的 Worker 租约续期时间戳（零账本噪音防双抢锁）
    ├── artifacts/<2-char>/<blake3>    # 不可变内容寻址证据池（HTTP 原始报文、Shell 输出、谱系胶囊、情报快照）
    ├── logs/
    │   ├── trace.jsonl                # 原子追加的运行遥测（LLM 缓存命中/延迟、工具耗时、GraphReactor 边触发轨迹）
    │   └── graph_cursors.json         # GraphReactor 持久化水位线游标（重启不重跑已完成编审或战略轮次）
    └── workspace/                     # 案件沙箱工作区
        ├── RECON_STATE.md             # 跨角色共享结构化侦察结论板（三路无损合并）
        ├── auth_profiles.json         # 受控多角色凭证保险箱（Origin 钉扎 + 标准 JSON 数组原子合并）
        ├── tools/                     # 内置辅助库（holmes_http.py / hooks/*）与案件现场结晶工具
        └── intents/<intent_id>/       # 每个 Worker 意图的独立私有目录与超长交接简报（brief.md）
```

### 2.2 哈希链防篡改、增量尾重放与 $O(1)$ 内存索引
每一条写入 `events.jsonl` 的记录均为 `LedgerEntry`：
$$\text{hash}_n = \text{BLAKE3}\bigl(\text{revision}_n \parallel \text{timestamp\_ms}_n \parallel \text{prev\_hash}_{n-1} \parallel \text{actor} \parallel \text{actor\_id} \parallel \text{canonical\_json}(\text{event})\bigr)$$

- **防篡改校验与原子截断回滚**：读取时逐行核验 `revision` 连续性、`prev_hash` 与条目自身 `hash`，损坏账本立即 Fail-Closed 隔离至 `corrupt_cases`；追加写入失败时自动 `set_len(prior_len)` 回滚并失效缓存。
- **亚毫秒级增量缓存（`cache.rs`）**：内存维护 `(file_len, head_hash) -> Arc<CaseState>` 快照，前缀吻合时仅从上次字节偏移增量折叠尾部新事件，并通过 `watch::Receiver<u64>` 零轮询唤醒 `GraphReactor`。
- **双增量 $O(1)$ 线缆索引（`#[serde(skip)]`）**：`CaseState::fold_endpoint_observation` 在折叠阶段实时维护 `obs_by_artifact: HashMap<String, EndpointObservation>` 与 `method_wire_index: HashMap<(String, String, String), MethodWireStats>`，使 Truth Gate #3 结案反证校验与 `FalsificationCritic` 证据包构建保持严格 $O(1)$ 查询复杂度，无需在结案时回扫 `executions` 历史表。
- **冷热双层跨案资产图谱（`EstateGraphStore`）**：以 `rusqlite` WAL 模式持久化节点（域名、WebOrigin、端点模板、认证角色、技术组件、原语、漏洞根因）与有向边，内存同步维护按 `program_id` 分区的 `petgraph` 热索引，支持 `<5ms` 增量投影（`E7`）及 $k$-hop 邻域与最短路径查询，且严格执行 `program_id` 边界隔离。

---

## 3. 事件驱动执行图（`GraphReactor`）与五级战术调度

### 3.1 `GraphReactor` 九条声明式触发边（`E0`–`E8`）
`crates/holmes-agent/src/graph/{reactor.rs, triggers.rs}` 以单一 `tokio::task::JoinSet` 替代传统轮询循环，所有调度决策收敛为 `CaseState` 与持久化游标 `GraphCursors` 上的纯函数谓词：

| 触发边 | 触发条件与职责 | `MissionMode` 模式门控 |
| :--- | :--- | :--- |
| **`E0` (`OriginBaselineSeed`)** | 检测未覆盖的授权靶标并播下初始快速侦察种子（`int-seed-recon-*`），同时执行存量队列硬禁令与普查清扫 | `Autonomous` 全开；`Directed` 仅清扫禁令、跳过盲扫种子；`Solo` 跳过盲扫种子 |
| **`E1` (`LeadCheckpointWakeup`)** | 当并发池排空前沿队列且出现新原语/新漏洞突破或命中鉴权阻塞墙时，自动唤醒 `Lead` 输出阶段战报（含 `### 被搁置方向`） | `Autonomous` / `Directed` 开启 |
| **`E2` (`WorkerIntentClaim`)** | 空闲 Worker 按五级 `TacticalPhase` 字典序原子 CAS 认领就绪 `Intent`（含 `StallGuard` 预检与驻留分支亲和性） | `Autonomous` / `Directed` 开启；`Solo` 物理关闭 Worker 池 |
| **`E3` (`PendingVerification`)** | 候选漏洞入账或修补 `VerificationSpec` 后，立即在干净上下文中派生独立 `Verifier`（+ `BlindJudge`）复验 | 全模式开启 |
| **`E4` (`UrgentMicroCurator`)** | 任意候选被判 `NeedsRepair` 或同一 Origin 累积 $\ge 3$ 条未合并候选时，无需等待队列排空即刻在 VIP 通道唤醒增量微编审 | 全模式开启（受 `auto_curator` 控制） |
| **`E5` (`StrategistSchedule`)** | 覆盖初始侦察完成后的 `500ms` 合并扇出（`E5:recon_fanout`）、常规认知增量排期，以及连续低产出前夕的**元认知转向（`E5:metacognitive_pivot`）** | 仅 `Autonomous` 开启 |
| **`E6` (`DrainAutoCurator`)** | 所有活跃节点空闲且存在新提报漏洞时，唤醒全盘 `Curator` 按“一处修复准则”归并同根因漏洞 | 全模式开启 |
| **`E7` (`EstateDeltaProject`)** | 账本推进后在后台 `spawn_blocking` 增量同步跨案 `EstateGraphStore`（`<5ms`，不阻塞主流程） | 全模式开启 |
| **`E8` (`CompletionGate`)** | 队列、验证器、审批与定时器全部排空后：按需派发 `1` 次覆盖补盲 Sweep、调度 **`FalsificationCritic`** 抽检结案证据包，最终判定 `Completed` 或诚实收敛至 `NeedsOperatorReview` | `Autonomous`（全站覆盖审计）与 `Directed`（仅审计已指派目标、跳过全站盲扫）开启 |

### 3.2 五级战术相位调度（`TacticalPhase`）与防自授特权
为确保智能体像资深红队专家一样“先拿地图与钥匙、再打核心业务高危面、最后收尾低危配置”，`CaseState::derive_tactical_phase` 与 `next_claimable_intents` 实施五级字典序发牌：

1. **`Phase0CriticCounterProbe`（最高优）**：`E8 FalsificationCritic` 驳回可疑负向结案后派发的定点反证探针（`int-critic-*`），或操作员 / `Lead` 直接下发的 P0 抢占指令（`priority >= 400`）；
2. **`Phase1ReconAndKeyUnlock`**：初始 `web_surface_probe` 快速测绘、前端 SourceMap/加密逆向、开放注册/登录会话获取与阻断下游的 `Gap` 解锁任务；
3. **`Phase2CoreImpact`**：多租户/多角色 BOLA/IDOR、认证绕过与令牌伪造、SQLi/RCE/SSRF/SSTI/XXE、文件上传及多步业务状态机逻辑测试；
4. **`Phase3HygieneAndConfig`**：CORS 头部反射、Cookie 属性、版本横幅与一般信息泄露（内核在 `upsert_intent` 层对 `Strategist` 创建的此类任务强制施加 `priority <= 110` 上限；`Goal.created_by_role` 校验确保 `Strategist` 自建 `Goal` 无法豁免该钳制，仅 `Operator` 或 `Lead` 创建的 `Goal` 享有 P0 豁免权）；
5. **`Phase4CoverageSweep`**：`E8` 完测门禁派发的尾声未测方法与单身份缺口补盲任务。

### 3.3 五态意图结案状态机
```mermaid
stateDiagram-v2
    [*] --> Open: Lead (P0>=400) / Strategist / E0 / FalsificationCritic 创建
    Open --> Claimed: E2 Worker 原子 CAS 认领 (带 leases.json 旁路续期)
    Open --> Pruned: 零接触种子保护通过后的队列清扫 / 操作员硬禁令裁剪
    Open --> Merged: Strategist 归并指向活跃 Open/Claimed 主意图
    Claimed --> Completed: complete_intent(ReconMapped | Broken | Narrowed) 通过 Truth Gate #3
    Claimed --> Parked: complete_intent(GateBlocked) 登记鉴权/外部前置 Gap
    Claimed --> Open: Opaque(瞬态阻塞 <2 次) 或 T1 未结案升阶 T2 (fast_settlement_only)
    Claimed --> Exhausted: Opaque(持久阻塞, 超限自动转 DeferredDirection) 或 T2 耗尽未提交裁决
    Parked --> Open: 新 Primitive (如 auth_session) 落盘 0ms 自动桥接唤醒
```

---

## 4. 第一道门禁：范围、风险与防泄密控制（Risk Gate #1 · `holmes-runtime`）

所有外部网络与宿主机副作用操作全部收口于 `RuntimeBroker`：

1. **严格 Scope 归一化、最小 CIDR 展开与 DNS 防重绑**
   - 支持 `Organization`（仅限被动 OSINT 白名单主机）、`DomainWildcard`（含 `exclude_hosts`）、`WebOrigin`、`HostPort`、`Cidr`（支持 IP 区间最小 CIDR 集合精确展开）、`RepoPath`、`BinaryFile` 与 `ContainerLab`；
   - 公网域名发包前强制解析并核验目标 IP，解析至未授权回环 `127.0.0.0/8`、云元数据 `169.254.169.254` 或私网地址时立即阻断。
2. **分级风险门控（`ActionClass`）与模式化审批（`ApprovalHub`）**
   - 动作划分为 `LocalAnalysis`、`NetworkRead`、`NetworkWrite`、`CredentialUse`、`ExploitDelivery`、`DestructiveOp`、`OutOfScopeEgress`；命中 `RequireApproval` 时挂起协程并通过 SSE 推送前端快捷审批条，支持单次批准与 `METHOD https://host/prefix*` 模式放行。
3. **操作员硬禁令（`BoundaryPolicy.deny_rules`）与业务保护护栏**
   - 路径匹配前统一执行百分号解码、点段消解与重复斜杠折叠，在 `RuntimeBroker`、原生 CDP 浏览器导航与 `browser_replay`、`EgressProxy` 及命令行文本预检处先于 Scope 强制生效，约束全部角色并在途即时中止；
   - 内置真实手机号 OTP/短信防轰炸限流与 `LocalWorkspace` 符号链接防逃逸路径监禁。
4. **在线情报出站防泄密守卫与摄入后宿主机执行门禁（`#90` / `#100`）**
   - **零出站泄密拦截**：与报告脱敏器共源，对 `web_search` 所有查询参数及 `web_fetch` 目标 URL / `focus_topic` 扫描目标域名、已发现资产、目标 IP/网段（含任意 IPv6 等价表示）、组织名/别名、`program_id`、历史项目显示名及凭据原文；去除分隔符与编码变形后一旦命中即本地直接 `Denied`；
   - **公网 IP 钉扎直连**：`web_fetch` 强制 `.no_proxy()` 直连并钉扎预校验通过的公网 IP，仅允许白名单技术站点与受控一跳跨主机预检；
   - **宿主机代码执行机械门禁**：一旦本案摄入过任何外部情报（`has_ingested_external_intel == true`），在未启用离线容器隔离且操作员未显式签署风险接受开关前，非操作员调用 `shell_exec`、`crystallize_tool`、`run_global_operator` 与 `CommandPoC` 均被机械阻断，防止被投毒的公开 PoC 在测试机执行。
5. **透明代理强制边界（如实声明）**
   - `EgressProxy` 对明文 `http://` 目标拒绝 `CONNECT`，并对所有 `CONNECT` 隧道执行首字节 TLS `ClientHello (0x16)` 校验以零字节阻断明文走私；合法 `HTTPS CONNECT` 隧道强制执行主机级 Scope、私网 IP 阻断与整站 `/*` 禁令，隧道内子路径禁令由原生 HTTP 工具、命令预检与 `holmes_http.py` 协同保障；
   - 沙箱内绕过代理环境变量的原始 TCP socket 及浏览器页面内目标站点前端脚本自发派生的第三方子资源请求不在 `EgressProxy` 拦截面内。

---

## 5. 第二道门禁：双层混合正向验证（Truth Gate #2 · `Verifier` & `BlindJudge`）

> **`Verified` 表示复现规约经干净上下文独立线缆重放通过了确定性正负对照与去叙事盲审语义契约；最终复杂业务定性仍由人类研究员 `Sign` 裁定。**

```mermaid
flowchart LR
    P["Worker / Lead 调用 propose_finding"] --> Pre["校验实测 BLAKE3 产物 + 同源非空规约\n+ 一处修复准则 root_cause_key 校验"]
    Pre --> Cand["写入账本: Finding (Candidate)"]
    Cand --> T1["E3 派生干净上下文 Tier 1 Verifier\n(HttpReplay / HttpSequence / CommandPoC / BrowserCheck / StaticCode / Crash)"]
    T1 --> Gate{"Tier 1 线缆断言 + Gate A 错误码差分\n+ Gate B 随机同形哨兵对照?"}
    Gate -- "401/会话过期" --> Rot["自动轮换 auth_profiles.json 会话\n全过期则记 Inconclusive"]
    Gate -- "边界/需语义核验" --> T2["Tier 2 去叙事盲审 BlindJudge\n(剥离标题/描述, 仅看脱敏身份锚点与线缆报文)"]
    Gate -- "明确通过" --> Ver["晋升 Verified (附独立回执哈希)"]
    T2 -- "tier1_passed 且语义成立" --> Ver
    T2 -- "!tier1_passed 但线缆有真实漏洞信号" --> Repair["判 NeedsRepair + 修复提示\n自动触发 E4 UrgentMicroCurator 修补为 HttpSequence"]
    T2 -- "伪阳性/诱饵/自回显" --> Fals["判 Falsified (拦截误报)"]
    Ver --> Sign["操作员审阅点击 Sign -> 脱敏入库 Mind Palace"]
```

- **多步状态序列重放（`VerificationSpec::HttpSequence`）**：支持 `2..=4` 步跨角色序列（`Before -> Attack -> After`），内置 `extract_json_pointers` 与 `{{var}}` / `{{stepN.var}}` 模板插值，可确定性重放 `DELETE 204` 空响应写越权与多步订单退款状态机漏洞（如 `G9`）。
- **声明优先反假阳性双门禁（Gate A & Gate B）**：拒绝将 `>= 400` 报错态判为越权成功；在 `2xx` 幂等读越权验证中，自动构造保持 UUID/ULID/正整数 INT4/前缀标识符同形结构的随机不存在哨兵 ID（Gate B），精准剔除“后端忽略路径 ID 恒返固定公开列表”的伪越权。
- **Wire-First 盲审铁律**：`BlindJudgePacket` 物理剥离 Worker 提交的 `title`、`summary`、`impact` 等一切主观游说文本，防止大模型“顺从附和”；当 `!tier1_passed` 时，即便盲审认为原始抓包存在漏洞，内核也强制将其钳制为 `NeedsRepair`（绝不越过失败的线缆重放直接盖 `Verified`），并自动唤醒 `E4 Micro-Curator` 修补规约后重新走 Tier 1 复验。
- **一处修复准则（One-Fix Rule · `FindingGranularity`）**：支持 `EndpointLogic`、`NamespacePolicy`（`ns://`）、`OriginConfig`（`origin://`）与 `SharedAsset`（`asset://`）四级粒度，同根因全域配置或构建缺陷（如全域 CORS、开发态 SourceMap 暴露）在内核层按规范化 `root_cause_key` 自动归并为单条主漏洞下的多实例（`instances`），杜绝症状拆单刷屏。

---

## 6. 第三道门禁：负向结案证伪与完测反证审计（Truth Gate #3 · `holmes-kernel` & `E8`）

针对复杂业务评估中最致命的**“草率测完即报安全（False Narrowed）”**漏报根源，`v4.5` 在意图结案入口与案件完测出口建立了对称的第三道硬门禁：

### 6.1 五态结构化结案裁决（`SettlementVerdict`）与六项反证铁律
开启 `falsification_gate` 时：
1. **堵死无裁决逃逸后门**：禁止通过 `upsert_intent` 直接写入 `Completed / Exhausted`；Worker 纯文本退出不再静默标为 `Completed`，而是自动升阶进入 `fast_settlement_only` 强制提交结构化裁决，仍未提交则诚实标记为 `Exhausted`。
2. **`ReconMapped` 范围锁定**：仅限 `IntentKind::Explore` 侦察意图使用，且目标主机必须存在至少 `1` 条真实 `on_wire` 探测记录。
3. **`Broken` 正向对齐**：引用的 `finding_ids` 必须真实存在于本案账本且非 `Rejected`。
4. **`Narrowed`（接口防线有效）六项负向反证铁律**（任一不满足立即拒单）：
   - `guard_evidence_hashes` 必须全部对应本案真实 `on_wire` 线缆报文（通过 $O(1)$ `obs_by_artifact` 核验）；
   - **禁止将外层未到达业务的响应包装成业务防线**：命中 `401`、`301/302/307/308` 登录重定向、`WAF/429`、`Soft-404`、`5xx` 服务端故障或 HTTP `200` 业务拒绝信封提示（`response_envelope_deny_hint`，除非显式绑定同路径 `2xx` 正向基线对照）的哈希一律拒单，强制改报 `Opaque` 或补齐前置条件；
   - **`idor_bac` 正向对照强制绑定**：越权类 `Narrowed` 必须提供 `owner_control_artifact_hash`（同一 `(origin, path_template, method)` 上的 `2xx` 非伪 200 正向成功报文），且拦截报文与正向报文不得使用同一匿名身份；
   - **`404/405` 防掩耳盗铃校验**：以 `404` 结案必须证明 Owner 在完全相同的具体路径上返回 `2xx`（防止敲错 URL 把路由不存在当成对象级鉴权隐藏）；以 `405` 结案要求同路径模板在该 HTTP 动词上曾测到过非 `405/404` 响应；
   - **写动词 `2xx` 读回校验**：对 `POST/PUT/PATCH/DELETE` 凭 `2xx` 报文宣称“写操作被静默忽略/未生效”时，必须附带 `readback_artifact_hash` 读回验证产物。
5. **`Opaque` 收敛预算**：按目标表面累计非瞬态 `Opaque` 次数达到 `max_opaque_pivots_per_surface`（默认 `2`）时，内核自动登记 `DeferredDirection` 并拒绝继续盲目派生第 3 条重复重试意图。

### 6.2 `E8` 完测门禁与独立 `FalsificationCritic`
当所有活跃角色与验证器空闲时，`evaluate_e8_completion_gate_with_options` 按序执行：
1. **按需单次补盲（`SeedCoverageSweep`）**：在 `Autonomous` 模式下若仍存在未探测写端点、单身份鉴权缺口或 `needs_follow_up` 风险格，自动派发 `1` 次 `Phase4CoverageSweep` 补盲意图（`Directed` 模式下仅针对已登记的 `needs_follow_up` 风险格，绝不触发整站盲扫）。
2. **独立报文反证官（`FalsificationCritic`）**：抽取高风险 `Narrowed / Opaque / GateBlocked` 意图的线缆证据包（含 `owner_control` 与 `probes` 的 `req_header_names`、`req_body_keys`、状态码与头中尾保真切片 `middle_preserving_clip_utf8`），核查“攻击包是否漏带了正向包具备的 `X-CSRF-Token` / 必填 JSON 键”等假阴性破绽。所有驳回必须绑定数据包内精确的 64 位证据哈希与具体反证探针（格式非法支持 `1` 次纠错重试）；有效驳回自动派生最高优 `Phase0CriticCounterProbe`（`int-critic-*`）打回重测。
3. **诚实结案相位（`CaseExecutionPhase`）**：仅当已结算意图、端点/风险覆盖与反证审计全部满足且无 `Opaque` / `GateBlocked` 遗留阻塞时才盖章 `Completed`；若存在外部鉴权墙、WAF/Opaque 死胡同或反证未决项，诚实落入 **`NeedsOperatorReview`（阶段性收敛）** 并输出待人工介入清单。

---

## 7. 方法级覆盖账本、二维风险矩阵、流量检索与受控进化

| 子系统 | 核心架构契约 | 消融开关 |
| :--- | :--- | :--- |
| **方法级端点覆盖账本** | 按 `(origin, path_template) -> method -> vector -> role` 折叠；区分被动发现（`Discovered`）与真实线缆探测（`on_wire`），记录请求头名集合、JSON 顶层键名集合与响应信封拒绝提示，精准暴露“仅测了 `GET` 未测 `PATCH/DELETE`”的写面盲区。 | `endpoint_ledger` |
| **二维实证风险覆盖矩阵** | `CaseState.risk_coverage` 以 `{surface_key}#{risk_area}`（12 类规范化风险域）记录 `reported / no_issue_observed / ruled_out / not_applicable / needs_follow_up` 及正负对照产物哈希，并动态投影 `verified_guard_mechanisms` 至 `ScopedContextLens`。 | `risk_coverage_ledger` |
| **线缆与 HAR 流量检索** | 支持导入 Burp / 浏览器 HAR 1.2 流量（标记 `on_wire = false` 引导测绘而不伪造实测证据），并通过 `search_traffic` 按路径模板、方法、状态、角色、请求头、参数名与响应体子串检索。 | `traffic_search` |
| **原生并发 `http_batch`** | 单批 $\le 64$ 条、并发 $\le 8$，发包前整批门禁预检，命中 WAF/429 自动熔断；配合 `tools/holmes_http.py` 采集自定义脚本回执。 | `http_batch` |
| **谱系胶囊（Lineage Capsule）** | Worker 尝试结束时将工具调用轨迹、关键产物与发现写为不可变胶囊工件，自动注入 `T1 -> T2` 升阶尝试与 `parent_intent_id` 续接子意图。 | `lineage_capsule` |
| **0-Token StallGuard** | 意图内连续 3 次干活前崩溃或连续 6 次零增量探测即刻转入结算；案例级连续零产出前先触发 `E5:metacognitive_pivot` 元认知换道，仍无增量则暂挂队列等待操作员输入。 | `stall_guard` |
| **双层盲审 / 自动编审 / 在线情报 / v4.5 三支柱** | `blind_truth_gate`（Tier 2 去叙事盲审）、`auto_curator`（`E4/E6` 事件驱动编审）、`web_intel`（受控漏洞情报）、`falsification_gate`（Truth Gate #3 五态裁决）、`falsification_critic`（`E8` 反证抽检）、`tactical_priority`（五级战术相位调度）。 | 对应同名开关（生产默认全开） |
