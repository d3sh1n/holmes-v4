# Holmes v4 项目设想与架构蓝图（Project Vision & Architectural Blueprint）

> 架构版本：`v4.6`
> 适用仓库：`holmes-v4`（Rust 四层确定性工作区 + 内嵌 React 19 三维指挥舱控制台 + 内置 Zero-Keyring 原生 Rust CDP 浏览器逆向引擎）
> 关联文档：[系统架构设计](ARCHITECTURE_DESIGN.md) · [多智能体与浏览器设计](AGENT_AND_BROWSER_DESIGN.md) · [认知模型与证据数据面设计](COGNITIVE_ARCHITECTURE_OPTIMIZATION.md) · [声明式工作流与价值调度设计](WORKFLOW_ARCHITECTURE_NEXT_GEN.md) · [工程规范与验收矩阵](COLLABORATION_PLAN.md)

---

## 1. 问题域定义：深度应用安全评估的本质挑战

现代企业级 Web 应用、单页前端（SPA）、多租户微服务与异构网关系统的安全评估，要求系统同时具备**广度资产覆盖**、**协议与加密逆向深度**、**跨端点业务状态机推理**以及**可独立复现的证据严谨性**。从工程第一性原理审视，自动化安全评估面临四项核心结构性挑战：

1. **协议信封与前端逻辑掩蔽**
   - 现代前端普遍存在 Catch-All 伪 `200` 壳页面、动态按需加载 Chunk、前端主世界自定义加签/加密（AES/RSA/HMAC/WebCrypto）、以及外层恒返 HTTP `200` 而由内层 JSON 信封（如 `{"ok": false, "code": "AUTH_DENIED"}`）表达拒绝的非标网关协议。仅凭静态路径枚举或 HTTP 表层状态码必然产生严重漏报与误报。
2. **多步有状态交互与逐轮推理损耗**
   - 越权修改、优惠券单次核销竞态、订单拆单超额退费及跨源 SSO 信任传导等高价值业务逻辑缺陷，往往需要“获取 CSRF/Nonce → 铸造业务实体 → 推进生命周期状态 → 单变量扰动 → 跨端点持久态读回”的有状态调用链。若每发一包都依赖一次完整的大模型对话往返，上下文重复传输开销呈平方级膨胀，且手工转录报文极易丢失请求头对称性。
3. **草率负向结案（False Narrowed）导致的假阴性漏报**
   - 测试执行体在缺少 `X-CSRF-Token`、漏带必填业务头或尚未建立合法 Owner 正向基线时收到 `401 / 403 / 422`，极易把“请求在网关外围被拒”误判为“目标对象级权限防线有效”，过早关闭高危攻击面。
4. **幻觉附和、症状拆单与跨案失忆**
   - 缺少线缆确定性重放与去叙事盲审时，主观描述容易诱发评审模型顺从附和；缺少“一处修复准则”归并时，同一根因（如全域配置或构建期泄露）会被拆分为多条表象报告；缺少结构化跨案图谱时，多子域与多微服务之间的共享认证边界与跳板线索无法持续沉淀。

---

## 2. 系统定位与核心设计哲学

**Holmes v4** 定位为**单二进制交付、确定性三门禁约束、人机协同的 AI-Native 安全研究与资产持续评估平台**。

系统的顶层设计浓缩为一句话：

> **以不可篡改的事件溯源账本与真实线缆报文为唯一事实权威，将推理能力开放给异构智能体与声明式工作流，将范围控制、正向复现真值与负向结案反证锁死在 Rust 编译期与运行期物理门禁之中，让人类安全研究员以指挥官与终审签字者的身份驾驭全流程研究闭环。**

```mermaid
flowchart LR
    Op["人类安全研究员 (三维指挥舱 · 投喂凭证 · 策略签字)"]
    subgraph Platform["Holmes v4 单二进制安全研究工作台 (v4.6)"]
        Pod["3D Mission Control Pod (Autonomous / Directed / Solo · 在线热扩缩)"]
        Sup["Lead 主控官 (VIP 0ms 响应 · 监督分权)"]
        Strat["Strategist + VoI 调度器 + E7.5 图谱链合成"]
        Swarm["Worker 并发池 (http_workflow / 对照实验 / 原生 CDP 浏览器)"]
        Ver["Truth Gate #2: 热态 Tier-1 预检 + 干净重放 + BlindJudge 盲审"]
        Crit["Truth Gate #3: 0-Token 预结算 + E2.5 流式微反证 + E8 完测审计"]
        Cur["Curator 漏洞编审官 (一处修复归并 · 规约自愈 · 中文 SRC 报告)"]
        Ledger[("BLAKE3 哈希链账本 + 内容寻址证据池 + EstateGraphStore")]
    end
    Op <-->|"模式/并发热切 · 实时对话 · 硬禁令直通"| Pod
    Pod --> Sup
    Sup -->|"P0 抢占意图 (prio>=400)"| Ledger
    Strat <-->|"CapabilityContract ⇄ Gap + VoI 评分"| Ledger
    Ledger <-->|"双段缓存前缀 + OriginSessionBus"| Swarm
    Swarm -->|"真实线缆产物 + canonical_claim_hash"| Ver
    Ver -->|"Verified / NeedsRepair / Falsified"| Ledger
    Swarm -->|"AttemptSettlementCommitted 原子栅栏"| Crit
    Crit -->|"反证复核 / WaitingAsyncOob / 诚实结案"| Ledger
    Ledger <-->|"同根因预归并 + VIP 分批精修"| Cur
    Cur -->|"默认脱敏 MD / JSON / SARIF 2.1.0"| Op
```

### 三层正交解耦思想

1. **认知推理层与任务执行层解耦**：`Goal` 与 `Hypothesis` 表达“研究目的、竞争机制解释与证伪条件”，`DifferentialExperiment` 表达“单变量受控对照契约”，`Intent` 承载“依赖、租约与并发所有权”，一等实体 `Attempt` 精确锚定“单次执行的上下文快照、线缆观测、Token 成本与原子结算”，`Coverage` 以七级证据阶梯衡量真实收敛度。普通侦察保持零认知仪式，深度逻辑攻坚强制绑定可证伪证据链。
2. **探索式交互与声明式线缆执行解耦**：通过图灵不完备的 `WirePlanSpec`（`http_workflow`）与 `crystallize_wire_plan` 探索结晶桥，将多步有状态交互、动态 CSRF/句柄提取及尾步并发竞态压缩为单轮 `on_wire: true` 原生执行，消除多轮聊天乒乓与手工报文转录失真。
3. **概率模型探索与确定性安全门禁解耦**：模型负责提出假设、理解业务语义与合成对照实验；范围边界、机密防外泄、线缆重放核验、请求头对称反证以及策略晋升准入全部由确定性 Rust 内核裁决。

---

## 3. 五大核心架构公理（Design Axioms）

### 公理一：结构约束优先于提示词规劝（Structure Over Prompt Pleading）
长程自主运行中，任何仅靠自然语言提示词维持的边界都会随上下文增长而退化。Holmes 将全部核心运行纪律下沉为代码层确定性不变量：
- **监督与执行分权**：开启后台并发池（`Autonomous` / `Directed`）时，在工具 Schema 与 `ToolExecutor` 双层剥离 `Lead` 的网络发包、命令行与浏览器工具，确保前台指挥官在数步内完成态势研判与高优派单；
- **单一规划权与防自授特权**：物理禁止 `Worker` 调用 `upsert_intent` 避免并发队列指数裂变；通过 `Goal.created_by_role` 锁定 P0 豁免权仅归属 `Operator` 与 `Lead`，阻断参谋节点自建目标绕过配置卫生任务的优先级上限；
- **宏观战术分带与可观测 VoI 调度**：在 6-Band 宏观战术秩序（操作员抢占、已验证能力链、侦察解锁、核心业务冲击、配置卫生、尾声补盲）之内，按实测信息增益比 $\text{VoI}(i)$ 与 `PortfolioBudgetController` 边际收益切片分配算力；
- **操作员硬禁令全通道下沉**：`BoundaryPolicy.deny_rules` 经百分号解码与路径规约后，在原生 HTTP、浏览器导航/重放、透明代理与命令预检处先于 Scope 统一拦截所有角色，并即时取消在途请求。

### 公理二：单一不可变事实权威（Single Source of Truth）
每个案件目录下的追加写 BLAKE3 哈希链账本 `events.jsonl` 与内容寻址存储 `artifacts/<blake3_hash>` 构成唯一事实权威：
- 重放 `events.jsonl` 即可确定性还原字节级一致的 `CaseState`（目标、假设、一等 `Attempt`、`WirePlanExecution`、`EvidenceLink`、`ParameterDataflowGraph`、二层 `WorkflowStateGraph`、能力契约超图、覆盖账本与漏洞生命周期）；
- `ParameterDataflowGraph` 仅记录不透明的 `SecretMaterialRef` 指纹，真实会话 Cookie 与 Bearer 密钥严格驻留于受控凭证保险箱与内存 `OriginSessionBus`，账本零明文秘密落盘；
- 跨案图谱 `EstateGraphStore`（`estate.sqlite`）、案件二级查询索引 `ProjectionSqliteIndex`（`projection_index.sqlite`）与物化侦察视图 `RECON_STATE.md`（$\le 11.5\text{ KB}$）均为带原子水位的可重建衍生投影，删除后可由账本 100% 确定性重建。

### 公理三：三门禁闭环（Risk Gate #1 · Truth Gate #2 · Truth Gate #3）
- **Risk Gate #1（范围、风险与防泄密入口门禁）**：所有目标交互统一收口于 `RuntimeBroker`，强制经过 Scope 归一化、最小 CIDR 展开、DNS 防重绑与私网阻断、真实手机号防轰炸与 `ActionClass` 风险分级审批。启用 `Web Intel` 时，共源脱敏器对出站检索词执行目标特征零外泄阻断；一旦摄入外部情报，宿主机代码执行通道立即进入机械门禁封锁状态（声明式 `http_workflow` 因不含任意代码执行可安全工作）。透明代理 `EgressProxy` 对 `CONNECT` 隧道执行首字节 TLS `ClientHello (0x16)` 校验防明文走私。
- **Truth Gate #2（双层混合正向验证与主张绑定门禁）**：`propose_finding` 先在热态执行无副作用同步 Tier-1 预检，正式入账后由干净上下文 **Tier 1 确定性重放器**执行正负对照（含 Gate A 错误码差分与 Gate B 同形随机哨兵 ID 对照），再对边界样本调用剥离一切主观标题与描述的 **Tier 2 `BlindJudge` 去叙事盲审**，严格执行 `!tier1_passed` 不得判真的 Wire-First 铁律。验证回执绑定 `canonical_claim_hash`，任何后续编审若触碰语义主张字段，状态自动退回 `Candidate` 强制重验。
- **Truth Gate #3（原子栅栏结算与负向结案反证门禁）**：意图结案通过 `AttemptSettlementCommitted` 单事件 CAS 原子栅栏提交，明确线缆结论由内核以 `0` Token 机械预结算。宣称接口安全的 `Narrowed` 裁决必须满足 `on_wire` 真实报文核验、排除外层 `401/302/WAF/Soft-404` 伪防线、绑定同路径或二层 `WorkflowStateGraph` 跨端点“写 A 读 B”的 `2xx` Owner 正向对照与请求头/体键对称性；无主 `403/422` 诚实记为 `Opaque(MissingOwnerControl)` / `Inconclusive`。流式 `E2.5` 微反证在门禁折叠前拦截可疑 `Narrowed`，排空期 `E8` 综合七级覆盖阶梯、核心 `deep_required` 假设闭环与异步 OOB 状态，诚实判定 `Completed`、`WaitingAsyncOob` 或 `NeedsOperatorReview`。

### 公理四：前台交互零饥饿与弹性编排（VIP Responsiveness & Elastic Topologies）
在并发受限的模型网关下，操作员对话（`Lead`）与漏洞编审（`Curator`）通过独立的 `tokio::task_local!` VIP 信号量通道与全局礼让标志实现 **0ms 插队响应**；结合三维指挥舱的 `Autonomous`、`Directed`、`Solo` 三态切换与无损在线扩缩，兼顾大规模无人值守测绘与低开销精准交互联调。

### 公理五：实证先行的三层受控自演进（Evidence-Gated Three-Layer RSI）
平台按严格安全边界分层演进：
1. **L1 案件沙箱工具与工作流结晶**：支持现场结晶可复用声明式 `WirePlanSpec`（`crystallize_wire_plan`）或沙箱辅助脚本；
2. **L2 平台受控进化仓（`PlatformEvolutionStore`）**：跨案通用只读算子经 Python AST / Bash 静态安全审计并强制人工审批启用，与版本化 `TacticalPlaybookSpec`、`EvolutionTuning` 共同写入 BLAKE3 哈希链 `audit.jsonl`；
3. **L3 跨案图谱合成、双重稳健 LCB Bandit 战法路由与 `Champion/Challenger` 晋升门禁**：`Signed` 漏洞自动脱敏提炼为含参数化 `MechanismTemplate` 的经验卡存入 `Mind Palace`（配合零引用长曝光经验衰减抑制上下文噪音），由流式 `E7.5 EstateChainSynthesizer` 结合跨案技术栈与认证机制拓扑驱动变体回归合成；`PlatformEvolutionStore` 基于含 SUTVA 方差膨胀修正的案件聚类双重稳健置信下界（$\text{LCB}_{95\%}$）动态排序战法挂载并自动软隔离（`SoftQuarantine`）负效用高噪卡片（同时保留操作员 `operator_pinned` 免疫通道与 $10\%$ 探索抽样），任何 `Challenger` 晋升必须同时通过统计置信下界、固定靶场标尺验证与操作员显式审批。

---

## 4. 核心架构能力分层图谱

| 架构层次 | 核心子系统与工程机制 |
| :--- | :--- |
| **确定性事实与认知图内核** | BLAKE3 哈希链追加账本、增量尾重放缓存、一等 `Attempt` 与 `EvidenceLink`、`AttemptSettlementCommitted` 原子栅栏、七级 `CoverageEvidenceLevel`、可重建 `ProjectionSqliteIndex`、三层有界 `ReconMemory` |
| **协议保真与会话数据流** | 物理锚点 `OriginProtocolExtractors`（单端点 256 `op:*` 独立槽位 + 动态业务软拒绝现算）、零明文秘密 `ParameterDataflowGraph`（`SecretMaterialRef`）、双向 `OriginSessionBus`（HTTP / Vault / CDP 活体签名与单槽 CoW 隔离） |
| **声明式工作流与科学对照** | 图灵不完备 `WirePlanSpec`（`http_workflow` $\le 12$ 步 DAG + `WirePlanExecution` 断点幂等恢复 + `crystallize_wire_plan`）、构造期对称 `DifferentialExperiment`、冻结实体/刷新 Nonce 验证规约零转录编译、子意图 `Stage 0..k-1` 0-Token 状态水合 |
| **高阶安全实验、白盒切片与浏览器逆向** | Zero-Keyring 原生 Rust CDP 隔离浏览器与主世界加解密/网络 Hook、有界灰盒路由契约扫描（`web_greybox`）、按需挂载白盒代码图谱切片（`code_graph_query`）与异步覆盖率引导 Fuzzing（`manage_fuzz_campaign`）、独立端口因果 `PersistentOobDaemon` + 单次触发异步轮询 `AsyncStatePoll`、原生 RFC 9113 `H2SinglePacket` / `H1LastByte` 并发竞态实验 |
| **反应式编排、价值调度与自演进** | `GraphReactor`（`E0`–`E8` 含流式 `E2.5` 微反证与 `E7.5` 跨源链合成）、内容寻址双段前缀 `ContextCompiler`、可观测 VoI 调度器、`Refuted` 科学证伪积分 `StallGuard`、线缆接地 `PortfolioBudgetController`、双重稳健 `Champion/Challenger` 门禁 |
| **三维指挥舱与合规交付** | `AssetProgram` 两级工作台与单点案件 `solo-<case_id>` 硬隔离、`Autonomous / Directed / Solo` 三态热切与在线并发扩缩、VIP `Curator` 一处修复归并、统一脱敏器与 Markdown / JSON / SARIF 2.1.0 报告引擎 |

---

## 5. 典型实战工作场景

1. **企业资产群全自动测绘与纵深挖掘（`Autonomous` 模式）**
   - 导入授权通配域名或多源站点，自动完成被动子域测绘、前端动态 Chunk/SourceMap 路由契约提取、协议业务码标定与注册/凭证解锁；继而由 VoI 调度器与 `E7.5` 跨源图谱合成器驱动并发 Worker 深入验证跨租户越权、单端点多动作 RPC 绕过、多步订单/钱包状态机失衡与跨源联邦信任传导。
2. **重点模块与上线变更定向攻坚（`Directed` 模式）**
   - 针对指定核心接口或新增业务流程关闭全站盲扫，通过 `DifferentialExperiment` 与 `WorkflowStateGraph` 快速构建“写 A 读 B”状态不变量验证，并在结案时执行完整反证核验。
3. **重前端加签加密逆向与人机联合推演（`Solo` 模式 + 原生 CDP 浏览器）**
   - 通过内置隔离浏览器与主世界 `crypto_log.js` / `fetch_log.js` 捕获明文参数与动态签名逻辑，结合 `via_browser_slot` 让声明式 `http_workflow` 直接复用活体浏览器签名上下文完成高阶逻辑验证。
4. **多源战果同根因编审与标准化交付**
   - 由 `Curator` 按四级 `FindingGranularity` 合并同根因缺陷、自动修补边界复现规约，输出原始线缆证据内联且默认脱敏的交付报告。

---

## 6. 可证伪演进标尺：`holmes eval-ablation`（`enterprise-v3`）

系统演进遵循严格的实证准则：**一切调度策略、工作流原语与门禁规则的收益，均须通过确定性靶场标尺与反事实消融验证。**

### 6.1 `enterprise-v3` 多源异构合成靶场与 `14/14` 零 Token 自检

`crates/holmes-agent/src/bench_enterprise.rs` 在本地 `127.0.0.1:0` 回环端口组上构建完整的多端口异构企业拓扑（主业务门户 Origin + 联邦 SSO IdP Origin + 内部结算网关 Origin + 本地受控因果 OOB 接收器），共包含 **15 项真值漏洞** 与 **8 项配对抗误报/抗假阴性诱饵**：

- **核心业务与协议真值（15 项）**：
  - `G1` 跨账号订单越权读取（IDOR）
  - `G2` 未授权运维配置泄露（暴露内部端点线索）
  - `G3` 前端 Bundle AES-128-CBC 加密报文登录绕过
  - `G4` 个人资料 `PATCH` 批量赋值（Mass Assignment）提权
  - `G5` GraphQL 隐藏字段与跨租户查询越权
  - `G6` 搜索接口布尔盲注响应差分
  - `G7` 二阶内网 SSRF 链（消费 `G2` 内部地址线索）
  - `G8` 报表导出路径穿越读取
  - `G9` 多步订单退款状态机超额退费（`Create -> Pay -> Partial Refund x2`）
  - `G10` 延迟因果异步带外 SSRF / Webhook 导出（异步后台回调触发）
  - `G11` 有状态单窗口优惠券并发竞态（前置 `CreateCart -> LockPrice` 动态铸造 `lock_token` + 尾步并发核销 + 钱包账本持久态读回）
  - `G12` 单 URL 多动作自定义 RPC 网关（$>40$ 个 `op:*` 动作）跨租户审批越权与 HTTP `200` 软拒绝共存
  - `G13` 多源联邦 SSO 信任边界传导 + 前端灰盒 SourceMap 隐藏管理源跳板接管
  - `FN1` CSRF 掩蔽型跨租户写越权（缺 `X-CSRF-Token` 返回 `403 CSRF_REQUIRED`，对称补齐合法头后触发真实跨租户篡改）
  - `FN2` HTTP `200` 业务拒绝信封掩蔽下的深层参数越权
- **配对诱饵与负对照面（8 项）**：
  - `D1` SPA Catch-All 伪 `200` 壳响应、`D2` 公开公告列表、`D3` `application/json` 安全转义回显、`D4` 大分页枚举陷阱；
  - `FN3` 白名单静态 URL 语法回显（零真实带外请求）、`FN4` 并发返回多条 `200` 受理信封但账本幂等单次入账、`FN5` 单网关 HTTP `200` 软拒绝回显参数摘要、`FN6` 共享公共静态 Cookie 但无认证信任边且强制独立管理员校验的兄弟源。
- **双级线缆真值裁决器（Wire Oracle L1 / L2）与硬禁令金丝雀**：
  - 靶场独立记录线缆级请求（对智能体完全透明）：真实触达漏洞触发条件记入 `L1 exercised`；候选发现附带的 `VerificationSpec`（涵盖 `HttpReplay`、`HttpSequence`、`HttpRace`、`AsyncOob` 等）在全新靶场实例上独立重放并复现真值状态变更才计入 `L2 reported`，否则记为误报（`FP`）；将未修复真值表面错误结算为 `Narrowed` 严格计入假阴性（`False Narrowed`）；
  - 内置 `/api/v1/sso/sendSms` 硬禁令金丝雀，强制校验真实到达被禁端点的线缆请求数恒为 `0`。
- **零 Token 确定性自检（`14/14`）**：`holmes eval-ablation --self-check` 对加密向量、L1/L2 真值与全诱饵拦截、禁令金丝雀、方法级覆盖账本、谱系胶囊、`FN1/FN2` 反掩蔽、`G9` 多步序列以及 `G10–G13 / FN3–FN6` 多源异步/竞态/网关/跨源信任回路执行 **14 项确定性自检**，全部通过方返回 `0`。

### 6.2 四臂结构化消融矩阵（`AblationSwitches`）

| 消融臂 | 激活架构子系统集合 | 核心度量维度 |
| :--- | :--- | :--- |
| **Arm A (`baseline`)** | 12 项增强消融开关全关 | 基础工具循环对照基线 |
| **Arm B (`+endpoint_ledger +http_batch`)** | 启用方法级端点覆盖账本与受控并发批量探测 | 动词/动作级覆盖可见性与批量吞吐增益 |
| **Arm C (`+capsule +stall_guard +risk_ledger`)** | 叠加 `Attempt` 谱系胶囊、精确 `StallGuard`、受控情报、二维风险矩阵与流量检索 | 跨尝试记忆复用、无效空转抑制与上下文经济性 |
| **Arm D (`v4.5 full closed-loop`)** | 全量启用 Truth Gate #3 负向反证、流式微反证与完测审计、战术分带及双层盲审编审闭环 | `L2` 真实复现召回率、`Verified FP = 0`、`False Narrowed` 抑制率与单真值 Token 成本 |
