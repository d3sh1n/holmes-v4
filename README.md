# Holmes v4 — AI-Native 安全研究与资产评估平台

Holmes v4（架构版本 `v4.6`）是一个面向授权 SRC 评估、企业应用安全测试、灰盒/白盒代码审计与靶场消融验证的单二进制安全研究平台。系统由 **Rust 四层确定性内核**、**一等 `Attempt` / `EvidenceLink` 证据图**、**声明式 `WirePlanSpec` 线缆工作流与原生 RFC 9113 `H2SinglePacket` / `AsyncStatePoll` 引擎**、**事件驱动 `GraphReactor` 多智能体编排器**、**实证双重稳健 LCB Bandit 自演进闭环**、**按需白盒代码图谱切片与异步覆盖率引导 Fuzzing 引擎**、**内置 Zero-Keyring 原生 Rust CDP 隔离浏览器逆向引擎** 以及 **内嵌 React 19 / TypeScript 三维指挥舱控制台** 组成。

## 工程架构文档导航

| 文档 | 设计主题与内容范围 |
| :--- | :--- |
| **[项目设想与产品蓝图](docs/PROJECT_VISION.md)** | 核心设计理念、人机协同研究闭环、五大架构公理、三层受控自演进体系与 `enterprise-v3` 可证伪评测靶场 |
| **[系统架构与核心内核设计](docs/ARCHITECTURE_DESIGN.md)** | 四层 Crate 单向依赖边界、追加写 BLAKE3 哈希链账本、`GraphReactor`（`E0`–`E8`，含 `E2.5` 与 `E7.5`）反应式拓扑、Risk Gate #1、Truth Gate #2 与 Truth Gate #3 |
| **[多智能体、浏览器与指挥舱设计](docs/AGENT_AND_BROWSER_DESIGN.md)** | 六类执行主体分权矩阵、两阶段 `TurnRunner`、内容寻址双段前缀 `ContextCompiler`、三层有界 `ReconMemory`、三维指挥舱与原生 Rust CDP 浏览器逆向引擎 |
| **[认知模型与证据数据面架构设计](docs/COGNITIVE_ARCHITECTURE_OPTIMIZATION.md)** | `Hypothesis / DifferentialExperiment / Intent / Attempt / Coverage` 正交领域模型、`AttemptSettlementCommitted` 原子栅栏事务、七级证据覆盖阶梯、异构协议提取器、因果异步 OOB 与客户端协调并发竞态 |
| **[声明式工作流、会话总线与价值调度设计](docs/WORKFLOW_ARCHITECTURE_NEXT_GEN.md)** | 图灵不完备 `WirePlanSpec` 与 `crystallize_wire_plan`、对称对照实验与热态 Tier-1 预检、零明文秘密 `ParameterDataflowGraph`、双向 `OriginSessionBus`、二层按需 `WorkflowStateGraph`、可观测 VoI 调度与双重稳健 `Champion/Challenger` 门禁 |
| **[工程规范与自动化验收矩阵](docs/COLLABORATION_PLAN.md)** | 完成定义（DoD）、靶标脱敏与单一事实源准则、五道全仓质量门禁、全工作区 `344` 项裸并发测试与 `14/14` 标尺自检矩阵 |

---

## 一、快速启动与认证

### 1. 编译单文件可执行程序

```bash
# 1. 构建前端静态资源（编译期由 rust-embed 静态内嵌至单一二进制）
cd web && npm install && npm run build && cd ..

# 2. 编译 Release 单二进制
cargo build --release -p holmes-server --bin holmes
```

### 2. 启动本地控制台服务

```bash
HOLMES_OPERATOR_TOKEN="your-custom-operator-token-2026" \
  ./target/release/holmes serve --root ~/holmes-data --port 18090
```

- **默认监听边界**：默认仅绑定回环地址 `127.0.0.1:<PORT>`，内置端口绑定 `Host` 防 DNS-Rebinding 校验与全路由常量时间 Bearer Token 鉴权；支持 `--host "[::1]"` IPv6 回环或显式 `--host 0.0.0.0` 受控局域网监听。
- **操作员凭证（Operator Token）**：
  - 支持通过 `--token <TOKEN>` 或环境变量 `HOLMES_OPERATOR_TOKEN` 注入（强制长度 $\ge 16$ 字符，外部注入时终端零明文回显）；
  - 未显式指定时，启动阶段自动生成一次性高熵随机 Token 并输出于终端 `Operator Token:` 行。
- 浏览器访问 `http://127.0.0.1:18090/`，输入 **Operator Token** 即可进入研究工作台。

---

## 二、核心评估工作流

### 第一步：配置模型路由（Settings）
1. 在左侧导航栏进入 **「系统设置 (Settings)」**，配置至少一个大模型服务商（原生支持 `OpenAI Compatible` / `OpenCode` 多路由网关、`Anthropic Messages`、`Google Gemini`）：
   - **主模型 (`default_model`)**：驱动 `Lead`（主控协调脑）、`Strategist`（全局参谋）、`FalsificationCritic`（反证审计）、`BlindJudge`（去叙事盲审）与 `T2` 纵深专家会话；
   - **快模型 (`fast_model`，可选)**：驱动 `T1` 广度侦察工蜂与编审繁忙降级通道，留空时自动复用主模型。
2. `ContextCompiler` 通过内容寻址 `PrefixCacheAddress` 维护同源不可变静态前缀与多协议缓存断点（Anthropic `ephemeral`、OpenAI/GLM `prompt_cache_key`、OpenCode 会话亲和头），保持长程评估高前缀缓存复用率。
3. 如需挂载外部自定义工具服务，可在 **MCP Servers** 面板按需接入。

### 第二步：建立资产项目（AssetProgram）与专项案件（Case）
平台采用 **「顶层资产项目 (`AssetProgram`) → 专项评估案件 (`Case`)」** 两级组织模型：
1. 支持八类强类型授权范围（Scope）：
   - **企业 / 品牌 (`organization`)**：限定被动白名单 OSINT 情报源测绘归属域名；
   - **通配域名 (`domain_wildcard`)**：如 `*.example.com`（支持 `exclude_hosts` 排除子域）；
   - **Web 源站 (`web_origin`)**：如 `https://portal.example.com`；
   - **主机端口 / 网段 (`host_port` / `cidr`)**：支持 IP 区间最小 CIDR 集合精确展开；
   - **本地源码 / 二进制 / 容器靶场 (`repo_path` / `binary_file` / `container_lab`)**。
2. 同资产项目下的子案件共享授权 Scope、多角色受控凭证库（`auth_profiles.json`，支持同案跨端口互信 `origin_session_peers`）、三层有界结构化侦察记忆（`RECON_STATE.md <= 11.5 KB` 热视图 + `recon_archive/journal.jsonl` 全量归档）以及冷热双层资产关系图谱 **`EstateGraphStore`**（`SQLite WAL + petgraph`）。
3. 针对单点独立测试场景，支持一键执行 **单点范围硬隔离**（`POST /api/cases/{id}/scope/isolate`），将案件剥离至专属 `solo-<case_id>` 作用域，物理阻断跨案资产、凭证与记忆串染。

### 第三步：三维指挥舱（3D Mission Control Pod）编排与在线热扩缩
案件顶部三维指挥舱将编排拓扑、并发算力与运行期能力解耦为正交控制维度：
1. **三态编排模式（`MissionMode`）**：
   - **全自动深潜 (`Autonomous`)**：自动播下快速侦察种子，由 `Strategist`、VoI 价值调度器与 `E7.5 EstateChainSynthesizer` 驱动并发 Worker 池，按“侦察与能力解锁 → 核心业务越权与状态机突破 → 配置卫生收敛”推进，并在排空时执行 `E8` 覆盖与反证结案审计；
   - **定向攻坚 (`Directed`)**：关闭整站自动盲扫种子与自主扩面（空闲 `0` Token），仅围绕操作员指令或 `MissionGoal` 指定目标派发并发 Worker 攻坚，同时完整保留正向复现与负向反证门禁；
   - **单兵交互 (`Solo`)**：关闭后台并发池（空闲 `0` Token），由挂载全套探测与隔离浏览器工具的 `Lead` 配合操作员逐轮深度联调。
2. **零中断并发热扩缩**：运行中调整 `1x / 2x / 4x / 8x` Worker 倍率通过 `/mission/scale` 在线生效，保持在途会话、租约与浏览器槽位零中断；切换编排模式或模型路由时通过 **`[ ↻ 热切应用 ]`** 平滑生效。
3. **运行期热插拔能力**：支持在线切换 **漏洞情报 (`Web Intel`)**（实时搜索通道或免 Key `OSV / GHSA / NVD` 结构化通道，仅在开关翻转当轮刷新工具表）、**免审批 (`Auto-Approve`)** 与上游抓包代理 **(`Proxy`)**。

### 第四步：双向会话总线、声明式工作流与跨角色越权对照
1. `OriginSessionBus` 统一纳管原生 HTTP、`auth_profiles.json` 凭证保险箱与隔离 CDP 浏览器槽位（支持写时复制单槽位隔离、`via_browser_slot` 活体前端加签与 CDP Network 真实落线核验），登录态或开放注册会话入库后 **0ms 桥接鉴权缺口并唤醒挂起意图**。
2. Worker 通过图灵不完备声明式 `http_workflow`（`WirePlanSpec`）在单轮内完成多步动态令牌提取、业务句柄流转与尾步并发竞态，并通过 `run_differential_experiment` 构造请求头与 JSON 骨架严格对称的正负对照实验。

### 第五步：三重确定性门禁与诚实结案交付
1. **Risk Gate #1（范围、风险与防泄密门禁）**：全部网络出口、浏览器导航/重放、透明代理 `EgressProxy` 与命令预检统一强制执行 Scope、DNS 防重绑、真实手机号防轰炸、操作员硬禁令（`BoundaryPolicy.deny_rules`）与摄入外部情报后的宿主机代码执行机械门禁。
2. **Truth Gate #2（双层正向验证与机制解耦主张哈希绑定）**：`propose_finding` 支持跨端口/跨源前置步骤的全步 Scope 包含校验与效应步目标锚定，先在热上下文执行无副作用同步 Tier-1 预检（诊断落盘于 `finding_preflight_receipts`），入账后由干净上下文 **Tier 1 确定性重放器**（`HttpReplay` / `HttpSequence` / 原生 RFC 9113 单包并发 `HttpRace` / `AsyncOob` / 单次触发长延迟轮询 `AsyncStatePoll` / `CommandPoC` / `BrowserCheck` / `StaticCodeProof` / `CrashTrace`）与 **Tier 2 `BlindJudge` 去叙事盲审** 双重核验；验证回执绑定解耦同机制分类润色的 `canonical_claim_hash`，跨机制跳变强制重验。
3. **Truth Gate #3（原子栅栏结算、流式微反证与诚实完测门禁）**：Worker 结案通过 `AttemptSettlementCommitted` 单事件 CAS 原子栅栏写入，明确机械结果由内核以 `0` Token 自动预结算；宣称防线有效的 `Narrowed` 裁决受正向对照对称性、二层 `WorkflowStateGraph`“写 A 读 B”状态不变量及流式 `E2.5` 微反证与 `E8 FalsificationCritic` 审计约束。存在未过期异步回连时驻留 **`WaitingAsyncOob`**；存在外部鉴权墙或超时未决项时诚实收敛为 **`NeedsOperatorReview`**。
4. **VIP 编审与多格式脱敏报告**：独立 VIP 信号量通道保障前台对话与 `Curator` 编审 0ms 响应，按“一处修复准则”归并同根因发现并一键导出默认脱敏的 **Markdown / JSON / SARIF 2.1.0** 报告。

---

## 三、命令行子命令速查

```bash
# 查看完整命令行帮助
holmes --help

# 启动安全研究控制台（自动加载内置 Zero-Keyring 原生 Rust CDP 隔离浏览器运行时）
holmes serve --root <DATA_DIR> --port 18090 --token <TOKEN>

# 预打包独立隔离的 Holmes Chromium 浏览器运行时（可选）
holmes browser-pack --root <DATA_DIR>

# 命令行直接初始化单个案件
holmes open <CASE_DIR> <CASE_ID> "<OBJECTIVE>" --origin https://app.example.com

# 查看案件状态概览 / 执行轨迹 / 导出报告
holmes status <CASE_DIR>
holmes trace <CASE_DIR>
holmes report <CASE_DIR> md

# 运行 enterprise-v3 多源异构靶场确定性自检（零 Token，14/14 断言）与四臂脚本化消融验证
holmes eval-ablation --self-check
holmes eval-ablation --scripted --runs 2 --out /tmp/holmes-eval-scripted
```

---

## 四、核心内置探测、逆向与认知建模工具

| 工具名 | 核心架构职责 |
| :--- | :--- |
| `web_surface_probe` | 建立随机 Canary 伪 200 基线，两跳解析前端动态 Chunk 与 `.js.map` `sourcesContent`，提取 API 路由与动词契约入账 |
| `calibrate_origin_baseline` | 绑定真实线上 `http+json` 物理锚点报文，为异构网关/非标 RPC 标定动作提取规则与业务状态码指针（`OriginProtocolExtractors`） |
| `read_endpoint_coverage` | 查询按 `(origin, path_template) → method → vector (op:* 256 独立槽位) → role` 折叠的覆盖账本，动态现算业务 `2xx` 信封 |
| `record_risk_coverage` | 更新 `{surface_key}#{risk_area}` 二维实证风险覆盖矩阵，绑定正负对照证据驱动完测收敛审计 |
| `search_traffic` | 对本案捕获线缆报文与导入 HAR 流量按路径模板、方法、状态码、请求头、参数名或响应体片段执行结构化检索 |
| `http_workflow` / `crystallize_wire_plan` | 执行图灵不完备声明式线缆工作流（$\le 12$ 步 DAG，`on_wire: true`，支持跨步提取、`{{graph:...}}` 安全解析、`via_browser_slot` 与幂等断点恢复），或将已探索请求序列结晶为可复用 `WirePlanSpec` |
| `run_differential_experiment` | 执行构造期对称的对照实验：从 `baseline_arm` 自动克隆非认证头与 JSON 骨架生成单变量扰动臂，并向主假设与竞争假设自动双挂接正反 `EvidenceLink` |
| `upsert_workflow_state_graph` / `bind_capability_contract` | 按需注册二层业务实体状态迁移图（支撑跨端点“写 A 读 B”状态不变量）及强类型 `CapabilityContract`、`PrerequisiteSet` 与 `CrossOriginTrustEdge` |
| `http_request` / `http_batch` | 受 Scope 与速率策略保护的单发与受控并发批量探测（支持 WAF/429 自动熔断及原生 RFC 9113 `H2SinglePacket` 单系统调用尾帧齐射 / 多连接 `H1LastByte` 末字节栅栏并发竞态） |
| `oob_probe` | 通过独立端口持久化 `PersistentOobDaemon` 签发因果绑定金丝雀令牌，并与单次触发异步状态轮询 `AsyncStatePoll` 协同覆盖跨小时二阶异步漏洞 |
| `code_graph_query` / `manage_fuzz_campaign` | 仅在含 `repo_path` / `binary_file` 授权资产时按需挂载（纯黑盒 Web 案件零 Schema 开销）：提供跨文件调用链、源到汇污点路径与兄弟路由缺失守卫异常切片（$\le 4\text{ KiB}$），以及非阻塞后台覆盖率引导 Fuzzing 与崩溃自动提报 `CrashTrace` |
| `auth_diff_probe` | 横向比对匿名与多认证角色的响应差异并自动生成 `Anonymous / OwnerBaseline / Attacker` `EvidenceLink` |
| `browser_*` | 原生 Rust Zero-Keyring CDP 隔离浏览器套件，自动注入主世界 `crypto_log.js` / `xhr_log.js` / `fetch_log.js` 并与 `OriginSessionBus` 双向同步会话 |
| `web_search` / `web_fetch` | 受出站防泄密守卫、公网 IP 钉扎与摄入后宿主机执行机械门禁保护的漏洞技术情报检索 |
| `query_estate_graph` | 检索同 `AssetProgram` 跨案资产关系图谱（`EstateGraphStore v2`，含技术栈指纹 `TechnologyFingerprint` 与认证机制 `AuthMechanism` 拓扑边），支持全文检索、$k$-hop 邻域展开与最短攻击路径分析 |
| `crystallize_tool` / `run_global_operator` | 在案件沙箱合成专用辅助脚本，或执行经静态 AST 安全审计与人工审批晋升的平台只读算子 |
| `complete_intent` | 通过 `AttemptSettlementCommitted` 单次原子栅栏提交五态结构化结案裁决并执行 Truth Gate #3 负向反证核验 |
| `propose_finding` | 执行热态无副作用 Tier-1 预检并提交绑定 `attempt_id`、`canonical_claim_hash` 与可重放验证规约的候选发现 |
| `dispatch_curator` / `curate_findings` | 在独立 VIP 通道唤醒 `Curator` 执行全案同根因合并、复现规约修补与中文 SRC 报告精修 |

---

## 五、许可证（License）

本项目采用 [MIT License](LICENSE) 授权。仅限对已获明确书面授权的目标资产、自有系统或隔离靶场开展安全评估与研究。
