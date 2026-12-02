# Holmes v4 系统架构与核心内核设计文档（System & Kernel Architecture Design）

> 文档版本：v4.0
> 适用范围：`crates/holmes-kernel` · `crates/holmes-runtime` · `crates/holmes-agent` · `crates/holmes-server`
> 关联文档：[项目设想与产品蓝图](PROJECT_VISION.md) · [多智能体与浏览器详细设计](AGENT_AND_BROWSER_DESIGN.md) · [工程协作与演进台账](COLLABORATION_PLAN.md)

---

## 1. 总体分层架构

Holmes v4 采用严格的**四层 Rust Crate 单向依赖架构**，前端单页应用（`web/dist`）与浏览器 Hook 运行时（`embedded/chrome_hook`）均在编译期静态嵌入最终单一可执行文件 `holmes` 中，无需额外部署 PostgreSQL、Redis 或外部脚本目录。

```mermaid
flowchart TB
    subgraph UI["前端交互层 (web/ · React 19 + TypeScript + Vite)"]
        SPA["单页安全研究控制台 (AssetProgram ⇄ CaseWorkbench · SSE 实时流)"]
    end

    subgraph Server["服务与报告层 (crates/holmes-server)"]
        Auth["Loopback 绑定 + Host 防 DNS 重绑 + Bearer 鉴权 (auth.rs)"]
        Routes["REST 控制面 + SSE 事件广播 + 任务生命周期管理 (routes.rs)"]
        Report["SRC 内联报文 Markdown / JSON / SARIF 2.1.0 导出器 (report.rs)"]
    end

    subgraph Agent["多智能体认知与编排层 (crates/holmes-agent)"]
        Engine["五角色双频编排引擎: Lead / Strategist / Worker / Verifier / Curator (engine.rs)"]
        Tools["角色分权工具执行器 + 战法手册 + 结构化治理门禁 (tools.rs)"]
        Prov["多协议原生 LLM 客户端 + task_local VIP 双信号量通道 (provider.rs)"]
        MCP["JSON-RPC 2.0 MCP 客户端注册表 + 内置 chrome-hook 桥接 (mcp.rs)"]
    end

    subgraph Runtime["受控执行与门禁层 (crates/holmes-runtime)"]
        Broker["统一运行时代理 + Scope/Risk Gate #1 + 独立验证执行器 (broker.rs)"]
        Sandbox["工作区路径监禁沙箱 + 进程组超时回收 (sandbox.rs)"]
        Proxy["案件级透明 HTTP/HTTPS CONNECT 出站审计代理 (proxy.rs)"]
        Browser["隔离 Chromium 打包管理与内置 chrome-hook 释放器 (browser_bundle.rs)"]
    end

    subgraph Kernel["确定性事实与图内核层 (crates/holmes-kernel)"]
        Store["排他锁追加写哈希链账本 + 内存增量重放缓存 (store.rs / cache.rs)"]
        State["CaseState 状态机 + 反应式 Primitive ⇄ Gap 攻击图 (state.rs / model.rs)"]
        Prog["AssetProgram 顶层资产跨案共享存储 (program.rs)"]
        Palace["MindPalace 跨项目脱敏机制卡片库 (mind_palace.rs)"]
    end

    SPA <-->|"HTTP REST + Fetch SSE (Bearer Header)"| Auth
    Auth --> Routes
    Routes --> Report
    Routes --> Engine
    Routes --> Broker
    Engine --> Tools
    Engine --> Prov
    Tools --> MCP
    Tools --> Broker
    MCP --> Browser
    Broker --> Sandbox
    Broker --> Proxy
    Broker --> Store
    Store --> State
    Routes --> Prog
    Routes --> Palace
```

### 各 Crate 边界契约
| Crate | 核心职责 | 严禁越界红线 |
| :--- | :--- | :--- |
| **`holmes-kernel`** | 定义领域模型、哈希链事件 `Event`、确定性状态折叠 `CaseState::apply`、反应式 DAG 就绪判定、`ScopedContextLens` 投影、`AssetProgram` 与 `MindPalace` 存储 | **纯同步确定性内核**：零网络 I/O、零子进程调用、零大模型依赖；相同 `events.jsonl` 在任何机器重放必须得到逐字节一致的 `CaseState` |
| **`holmes-runtime`** | 强制执行 Scope 边界校验、DNS 解析防内网穿透/防重绑、`ApprovalHub` 人工审批阻塞唤醒、沙箱命令/文件隔离、HTTP 报文捕获、OOB 监听及 `VerificationSpec` 确定性重放 | 不包含任何提示词或 LLM 推理逻辑；任何未通过 `BoundaryPolicy` 的请求必须默认拒绝（Fail-Closed） |
| **`holmes-agent`** | 原生对接 OpenAI-Compatible / Anthropic / Gemini 流式接口，驱动 `Lead`、`Strategist`、`Worker`、`Curator` 循环，管理角色工具集与结构化治理门禁 | 所有对目标或文件系统的副作用操作**必须**经由 `RuntimeBroker` 与 `CaseStore`，严禁绕过 Broker 直接用 `reqwest` 或 `std::process::Command` 访问目标 |
| **`holmes-server`** | 提供本地 `127.0.0.1` HTTP API、SSE 实时推送、多 `LiveCase` 任务句柄托管、报告渲染与静态资源托管 | 仅做协议适配与视图投影，不自行篡改调查事实 |

---

## 2. 事件溯源账本与存储模型（`holmes-kernel`）

### 2.1 磁盘目录布局
平台根目录（`--root <DATA_DIR>`，默认权限 `0700`）采用“目录即注册表”的自描述结构：

```text
<DATA_DIR>/
├── platform/
│   ├── providers.json                 # 模型服务商配置（0600，API Key 前端展示自动掩码）
│   ├── mcp.json                       # 外部扩展 MCP 服务配置
│   ├── programs/<program_id>/         # 顶层资产项目（共享 Scope / auth_profiles.json / RECON_STATE.md / 认知图）
│   └── mind-palace/                   # 跨项目经验卡片库（含 TTL、ACL 与撤销状态）
├── runtime/
│   ├── browsers/chromium-bundled/     # 独立隔离的 Holmes Chromium 浏览器包
│   └── chrome-hook/                   # 自动释放并做完整性校验的内置 chrome-hook 引擎
└── case-<id>/
    ├── .lock                          # 跨线程/跨调用 flock 排他/共享锁文件
    ├── events.jsonl                   # 唯一事实权威：BLAKE3 前后哈希链接的追加写事件流
    ├── artifacts/<2-char>/<blake3>    # 不可变内容寻址证据池（HTTP 原始请求响应、Shell 输出、DOM 快照）
    ├── logs/trace.jsonl               # 运行诊断遥测（每轮 LLM Token/延迟/折叠状态与工具耗时，非事实权威）
    └── workspace/                     # 案件沙箱工作区
        ├── RECON_STATE.md             # 跨角色共享结构化侦察结论板
        ├── auth_profiles.json         # 受控多角色测试凭证保险箱（强制标准 JSON 数组 Schema）
        ├── tools/                     # 预置辅助脚本（holmes_auto_enum.py / js_search.py / hooks/*）与结晶工具
        └── intents/<intent_id>/       # 每个 Worker 任务的独立私有临时目录（杜绝写 /tmp 冲突）
```

### 2.2 哈希链防篡改与增量尾重放（Tail Replay Cache）
每一条写入 `events.jsonl` 的记录均为 `LedgerEntry`：
$$\text{hash}_n = \text{BLAKE3}\bigl(\text{revision}_n \parallel \text{timestamp\_ms}_n \parallel \text{prev\_hash}_{n-1} \parallel \text{actor} \parallel \text{actor\_id} \parallel \text{canonical\_json}(\text{event})\bigr)$$

- **防篡改校验**：读取时逐行核验 `revision` 连续性、`prev_hash == last_hash` 与条目自身 `hash`；任何中间篡改或损坏立即触发 Fail-Closed 告警并隔离在 `corrupt_cases` 列表中；
- **亚毫秒级增量缓存（`cache.rs`）**：内存维护 `(file_len, head_hash) -> Arc<CaseState>` 快照。当新事件追加或外部读取时，若前缀长度与哈希吻合，仅从上次字节偏移处增量重放新增尾部事件；写入失败时自动 `set_len(prior_len)` 回滚截断并失效缓存，保证强原子性。

---

## 3. 反应式攻击图与任务状态机（Reactive `Primitive ⇄ Gap` Graph）

Holmes v4 摒弃了静态线性任务列表，在 `CaseState` 内维护由**正向原子能力（`Primitive`）**与**反向前置缺口（`Gap`）**驱动的反应式有向无环攻击图（DAG）：

```mermaid
stateDiagram-v2
    [*] --> Open: Lead (P0>=400) 或 Strategist 创建
    Open --> Claimed: Worker 原子 CAS 认领 (带租约 Lease)
    Open --> Pruned: 队列卫生门禁 / 操作员负向禁令裁剪
    Open --> Merged: Strategist 归并重复意图
    Claimed --> Completed: complete_intent(completed / dead_end)
    Claimed --> Parked: 遇鉴权/签名墙 complete_intent(parked + Gap)
    Claimed --> Open: T1 轮次耗尽自动升阶重试 (escalation_tier++) 或租约超时回收
    Claimed --> Exhausted: T2 强模型结算后仍未完结 (等待 Strategist 切片续接)
    Parked --> Open: 新 Primitive (如 auth_session) 落盘 0ms 自动桥接唤醒!
```

### 核心图调度机制
1. **自动缺口桥接与唤醒（Reactive Wakeup & Autochain）**
   - 当 Worker 探测后台接口遇到 `401`/SSO 登录墙或缺少特定签名密钥时，调用 `complete_intent(outcome="parked", blocker_capability="auth_session")`；内核自动将任务置为 `Parked` 并登记 `Gap(status=Open, required_capability="auth_session")`；
   - 一旦操作员在「凭证保险箱」保存账号、`chrome-hook` 浏览器完成登录同步、或另一名 Worker 调用 `save_auth_profile` / `record_primitive(kind="auth_session")`，`CaseState::apply` 在事件落盘同一毫秒内自动将匹配 `Gap` 置为 `Bridged`，把所有被阻塞的 `Parked` 任务重新翻回 `Open`，并在必要时合成纵深利用任务。
2. **Best-First 优先级评分与操作员抢占**
   - `next_claimable_intents` 综合基础 `priority`、是否解锁下游 `Gap`、是否绑定已验证 `Primitive` 以及目标亲和性（`Sticky` vs `Stateless`）排序；
   - `Lead` 代表操作员创建的任务在内核层强制提权至 `priority >= 400`，绑定活跃自定义 `Goal` 的任务自动提权至 `priority = 450`，确保操作员意志永远第一顺位执行。
3. **目标作用域透镜（`ScopedContextLens`）**
   - 为避免把全案数千条历史记录塞爆单个 Worker 的上下文窗口，`store.scoped_lens(target)` 仅投影与当前目标主机/子域直接相关的 `TargetSpec`、`ProductModel`、`Primitive`、`Gap`、`DeadEnd` 与近期观测摘要，实现“全局图共享、局部上下文极简”。

---

## 4. 第一道门禁：范围与风险控制（Risk Gate #1 · `holmes-runtime`）

所有可能产生外部或宿主机副作用的操作（`http_request`、`web_surface_probe`、`auth_diff_probe`、`browser_render`、`shell_exec`、`EgressProxy`）全部收口于 `RuntimeBroker`：

1. **严格 Scope 归一化与通配排除校验**
   - 支持 `Organization`（仅限 `osint_allowed_hosts` 被动情报源查询，禁止直接向未晋升目标发主动包）、`DomainWildcard`（如 `*.example.com`，严格执行 `exclude_hosts` 黑名单过滤）、`WebOrigin`（自动兼容同主机标准 Web 端口兄弟路由）、`HostPort`、`Cidr`、`RepoPath` 与 `BinaryFile`；
   - **DNS 重绑定与内网逃逸防护**：对公网域名目标发起连接前解析真实 IP，若非显式声明为私网/回环目标而解析到 `127.0.0.0/8`、`169.254.169.254`（云元数据）或 RFC1918 私网地址，立即按越界阻断。
2. **五级动作分类（`ActionClass`）与模式化人工审批（`ApprovalHub`）**
   - 动作划分为 `LocalAnalysis`、`NetworkRead`、`NetworkWrite`、`CredentialUse`、`ExploitDelivery`、`DestructiveOp`、`OutOfScopeEgress`；
   - 默认策略放行授权范围内的常规读写与凭证测试，硬性阻断越界流量与破坏性操作；当命中 `RequireApproval` 规则时，协程挂起在 `ApprovalHub` 通道上并通过 SSE 向前端推送实时审批条，支持操作员选择 **单次放行**、**按方法+主机前缀模式放行（Pattern Grant）** 或 **拒绝**。
3. **业务主体保护护栏（SMS 防轰炸与沙箱文件监禁）**
   - **真实手机号短信防轰炸**：`RuntimeBroker` 自动识别发往短信/OTP 发送端点的请求，限制同一真实手机号在案例周期内的触发次数，强制引导使用 `10000000000` 等不可路由测试号测速率逻辑；
   - **路径监禁（Path Jail）**：`LocalWorkspaceSandbox` 校验所有相对路径并拒绝符号链接逃逸（Symlink Escape），强制每个 Worker 在 `workspace/intents/<id>/` 内读写临时文件。
4. **操作员硬禁令（`BoundaryPolicy.deny_rules`）**
   - 由操作员经 API / 控制台登记，或从操作员对话里点名的两级以上路径自动派生；路径比对前统一执行百分号解码（含 `%2f`）、点段规约与重复斜杠折叠，并在 `RuntimeBroker::http_request` / `http_batch` 预检 / `browser_render`、`chrome-hook` 导航与 `browser_replay`（`resolve_only=true` 预解析实际请求 URL/Method）、`EgressProxy` 以及 shell 命令文本处强制执行，先于 Scope 与风险分级；
   - 约束所有 actor，包括 `Verifier` 重放与操作员自己的重放；解除后规则保留为 `active = false` 的历史，不会被旧对话重新激活。
5. **强制执行的边界（如实声明）**
   - `EgressProxy` 对明文 HTTP 请求校验完整 URL/路径、短信防轰炸护栏与变更类方法审批；对仅以明文 `http://` 纳入 Scope 的目标直接拒绝 `CONNECT`（`403`），并对所有 `CONNECT` 隧道在向目标转发前执行首字节 TLS `ClientHello (0x16)` 校验（任何明文 HTTP 走私在零出站字节处即被阻断并记 `Denied`）；对合法 `HTTPS CONNECT` 加密隧道强制执行主机级 Scope、DNS 解析防内网逃逸（阻断未授权回环/私网/链路本地/云元数据 IP）以及整站 `/*` 禁令，而加密隧道内的子路径禁令由原生 `http_request`/`http_batch`、命令文本预检与 `holmes_http.py` 禁令过滤共同保障；
   - 直连与 `socks5://` 上游代理在连接层钉扎本地预校验通过的目标 IP；配置 `http://`、`https://` 或 `socks5h://` 上游代理时，本地仍执行前置 DNS 解析拦截私网/元数据地址，但最终连接时的主机名解析按协议规范由上游代理完成（上游代理自身需具备防 DNS 重绑定内网出站策略）；
   - `LocalWorkspace` 沙箱在宿主机用户态运行，脚本若使用原始 TCP socket 或显式 `--noproxy` 则不经过 `EgressProxy`；
   - 内嵌 `chrome-hook` 已剥离高危启动参数、强制 `max_redirects=0` 并校验工具层传入的导航/请求/重放 URL，但页面加载后由目标站点自身前端脚本发起的第三方子资源请求仍由 Chromium 直接发出（或经所配 `upstream_proxy`）。

---

## 5. 第二道门禁：零幻觉独立验证（Truth Gate #2 · `Verifier`）

> 名称沿用，但要说清楚它证明什么：**`Verified` 表示验证规约可以独立重放并命中非空断言与类别语义契约，不等同于通用业务逻辑正确。**

为彻底杜绝 AI 将“猜测”或“伪 200 错误页”报告为漏洞，Holmes v4 在内核层锁死了漏洞生命周期 `Candidate → Verified → Signed`（或 `Rejected`）：

```mermaid
flowchart LR
    P["Worker / Lead 调用 propose_finding"] --> Check1{"绑定已注册 BLAKE3 产物\n且非 Negative 伪漏洞?"}
    Check1 -- "否" --> Reject1["工具层直接拒单报错"]
    Check1 -- "是" --> Cand["写入账本: Finding (Candidate)"]
    Cand --> Ver["自动派生干净上下文 Verifier"]
    Ver --> Replay["按 VerificationSpec 独立重放\n(HttpReplay / CommandPoC / BrowserCheck / StaticCode / Crash)"]
    Replay --> Check2{"命中预期特征 + 排除 SPA 伪 200\n+ 对照组通过?"}
    Check2 -- "是" --> Verified["晋升为 Verified (附独立回执哈希)"]
    Check2 -- "401/登录墙过期" --> Rotate["自动轮换 auth_profiles.json 最新会话重试\n仍过期则记 Inconclusive (不误判 Falsified)"]
    Check2 -- "否" --> Falsified["记回执 Falsified (保持 Candidate 待 Curator 修补或归档)"]
    Verified --> Sign["操作员审阅点击 Sign"]
    Sign --> Palace["晋升 Signed + 自动蒸馏入 Mind Palace"]
```

- **宽容输入归一化 + 严格事实核验**：工具层 `normalize_verification_spec_json` 会自动补全模型常漏写的协议字段并校验重放 URL 与漏洞 `target` 同源且位于授权 Scope 内；`Verifier` 重放时完全独立发起请求（最高支持 `2MB` 大报文匹配），不采信 Worker 的任何主观文字描述。
- **没有兜底规约与通用首行推导**：早先的“`GET <target>` + 200”兜底与从抓包响应首行自动提取文本断言的路径均已移除。`propose_finding` 必须显式携带带具体漏洞断言的 `VerificationSpec`（例如非空的 `expect_body_contains` 或 `expect_stdout_contains`），否则直接拒单。
- **验证者只对幂等读免审批**：`Verifier` 对 `GET` / `HEAD` / `OPTIONS` 免审批；会改变状态的重放（`POST` / `DELETE` 等）照常走审批，没人批准就记 `Inconclusive`，既不 `Verified` 也不 `Falsified`。
- **类别语义与对照组契约**：无正文断言且无负面对照差分的纯状态码 `HttpReplay`、非 HTML 渲染类型或仅匹配转义字符的 `CrossSiteScripting` 重放、与匿名基线返回完全一致的公开资源 `BrokenAccessControl` 重放、以及自打印期待字符串的 `CommandPoC` 均直接判 `Falsified`（复杂业务逻辑语义仍需人类最终签字）。
- **鉴权过期智能容错**：当目标会话中途失效导致重放撞上 `401/403` 登录墙时，`Verifier` 会自动遍历 `workspace/auth_profiles.json` 中最新同步的会话头重放；若全部会话均已过期，判定为 `Inconclusive` 并提醒刷新凭证，避免把真实高危越权误杀为 `Falsified`。

---

## 6. 安全控制面与报告引擎（`holmes-server`）

1. **控制台自身安全基线（`auth.rs`）**
   - 默认仅监听回环地址 `127.0.0.1:<PORT>`（支持 IPv6 `[::1]:<PORT>`）；中间件强制校验 `Host` 头匹配绑定主机与端口，阻断恶意网页通过浏览器发起 DNS Rebinding 攻击；
   - 所有 `/api/*` 路由（含基于 `fetch` 流式读取的 `/api/cases/{id}/stream` SSE 端点）统一强制执行常量时间（Constant-Time）`Authorization: Bearer <token>` 请求头比对，绝不通过 URL Query 参数传递 Token，防止凭据落入代理或历史日志。
2. **多格式可交付报告生成与脱敏隔离（`report.rs` & `mind_palace.rs`）**
   - 默认自动过滤已归并或驳回（`FindingStatus::Rejected`）的条目（可通过 `?include_rejected=1` 显式包含），并在 Markdown 与 JSON 导出的原始 HTTP 报文、命令 PoC 输出及 `VerificationSpec` 中默认脱敏 `Cookie`、`Authorization`、Bearer/JWT、API Key 等敏感凭据（仅在显式指定 `?include_secrets=1` 时保留原始值）；
   - **SRC 级 Markdown 报告**：按严重度排序，输出漏洞摘要、业务危害、修复建议、复现契约，并直接从 `artifacts/` 读取并内联展开脱敏截断后的原始 **HTTP Request / Response 报文代码块** 或命令输出；
   - 同时支持结构化 **JSON** 与标准 **SARIF 2.1.0**（携带精确引擎版本号）导出，以及跨子案件汇总的 **`AssetProgram` 资产全景评估报告**；签字沉淀入 `Mind Palace` 的卡片自动擦除客户主机名、邮箱、手机号与内联凭据，并默认将 `allowed_case_ids` 限定于同一 `AssetProgram` 内的关联案件。

---

## 7. Phase 4 增量：端点覆盖账本、批量探测、谱系胶囊与 StallGuard

四个增量都遵循同一条约束：**只经 `CaseStore` / `RuntimeBroker` 写状态，新字段一律 `serde(default)`，历史账本原样重放。**

### 7.1 端点覆盖账本（`holmes-kernel`）

- **模型**：`EndpointObservation`（方法、origin、路径、路径模板、角色、向量、状态、信号、证据产物、是否在线缆上看到）；折叠为 `CaseState.endpoints`，键是 `origin + 路径模板`，下挂方法 → 向量 → 角色矩阵。
- **路径模板**：纯数字、长十六进制、UUID 与长不透明段归并为 `{id}`，`/orders/1002` 与 `/orders/1003` 是同一个端点；词与版本号保持原样。
- **向量**：GraphQL 按操作（`op:<operationName 或首个根字段>`），REST 按携带对象 id 的查询参数（`param:userId`）。其余为空串。
- **来源**：原生 `http_request`、`http_batch`、`Verifier` 重放与经 `EgressProxy` 的流量，观测附在已有的 `ExecutionRecord.endpoint` 上——不多一次账本追加；脚本回执与路由发现走 `Event::EndpointsObserved`（单事件最多 500 条）。
- **语义**：被拒绝的请求不算“已探测”，也不进“从未请求”清单；静态资源不入账；自述回执 `on_wire = false`，直到运行时在线缆上看到同一端点。上限：每 Case 4096 个端点，每方法 32 个向量，每向量 32 个角色。
- **读侧**：`CaseState::endpoint_coverage_brief`（给提示词，列出从未请求与单身份端点）、`endpoint_coverage_view`（分页，供 `GET /api/cases/{id}/endpoints`）、`read_endpoint_coverage` 工具。账本不随 Case 载荷序列化，避免拖慢控制台轮询。

### 7.2 批量探测与脚本回执（`holmes-runtime`）

- `RuntimeBroker::http_batch`：最多 64 条，并发不超过 8。发出前整批预检——命中禁令、`Deny` 或需要审批的请求会让整批被拒并点名，所以批量里永远不会挂起一个交互审批。逐条经由 `http_request`，因此门禁、证据捕获与账本观测与单发完全一致。遇到 WAF / 429 响应即停止投递（可用 `stop_on_block = false` 关闭）。
- 并发上限靠“在飞数量”控制而不是信号量：这些 future 是惰性的，只有被轮询才会前进。
- `tools/holmes_http.py`：纯标准库的请求助手，沙箱把 `tools/` 放进 `PYTHONPATH`，并按意图设置 `HOLMES_HTTP_RECEIPTS`。`exec_shell` 结束后只收割本次执行新增的行，越界主机的行丢弃，收下的行以 `application/vnd.holmes.script-receipt+jsonl` 落盘。传输错误不产生回执。

### 7.3 谱系胶囊（`holmes-agent::lineage`）

- `Intent` 新增 `parent_intent_id`（续接哪个意图）与 `lineage_capsule_hash`（本意图上一次尝试留下的胶囊）。折叠时 upsert 省略这两个字段就保留原值，所以谱系不会被后续的状态更新抹掉。
- Worker 每次尝试边做边记（`AttemptTrace`，不受上下文压缩影响），结束时存为内容寻址工件。两种挂接路径：意图被引擎收尾时随状态更新写入；意图被 `complete_intent` 从内部关闭时单独做一次 compare-and-set——存胶囊本身会让账本版本号前进，所以写回必须重读版本号。
- 下一次尝试在系统提示里拿到有界渲染（最多 40 次调用、3600 字符）：谁做的、怎么结束的、一句话结论、每条调用的参数与结果摘要、已提出的发现。

### 7.4 StallGuard（`holmes-agent::stall_guard`）

- **意图内**：`note_tool_result` 只看工具结果。连续 3 次“干活前失败”（工具不存在、参数 JSON 残缺、脚本以崩溃特征退出）或连续 6 次“无新信息”的 HTTP 探测（同一端点、同一身份、同一状态已在账本里；或 WAF / 伪 200 / 被拒 / 传输错误），就结束探测进入结算。策略拒绝不算崩溃。一次正常调用会清零计数。
- **案例级**：从账本推导。一次“尝试”指一次 `IntentClaimed` 到下一次状态变更之间；“产出”指这段窗口里首次出现的端点、原语或发现。探测少于 3 次的尝试不计入。最近 3 次尝试连续零产出，就把所有就绪的 `Open` 意图置为 `Parked`，`outcome_summary` 以 `[STALLGUARD]` 开头，并发一条系统消息。
- **迟滞**：暂挂期间新排入的意图同样会被暂挂。释放只认证据——暂挂之后记录的操作员对话、策略 / 范围变更、操作员笔记或恢复 Case；时间流逝不释放。释放后，释放之前结算的尝试不再计入下一次判断。
- 标尺目前没有覆盖 `StallGuard` 在真实模型下的误触发率（`P4-REALMODEL-BASELINE`）。

### 7.5 消融开关

`MissionConfig.ablation`（`AblationSwitches`）有四个开关：`endpoint_ledger`、`http_batch`、`lineage_capsule`、`stall_guard`，常规任务全开。关掉的子系统对 agent 不可见：工具不在工具集里、执行期也会被拒、提示词里没有对应段落（其中关闭 `lineage_capsule` 时也会同步关闭 Worker 进程内的 `StickyBranchState` 热上下文延续，杜绝跨尝试记忆侧信道）。全关时 Worker 系统提示词与改造前逐字节一致。
