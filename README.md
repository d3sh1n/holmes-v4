# Holmes v4 — AI-Native 安全研究与资产评估平台

Holmes v4（当前内核演进基线 `v4.5`）是一个面向授权 SRC 评估、企业安全测试、白盒代码审计与靶场评测的单二进制安全研究工作台（Rust 四层确定性内核 + 事件驱动 `GraphReactor` 多智能体引擎 + 内嵌 React 19 / TypeScript Web 控制台 + 内置 Zero-Keyring 原生 Rust CDP 隔离浏览器逆向引擎）。

## 工程文档体系导航

| 文档 | 内容定位 |
| :--- | :--- |
| **[项目设想与产品蓝图](docs/PROJECT_VISION.md)** | 行业痛点、对标吸收（ARTEX × CyberStrikeAI × Holmes 三门禁内核）、五大架构公理、三层受控自演进（RSI）与 `enterprise-v2` 可证伪消融标尺 |
| **[系统架构与核心内核设计](docs/ARCHITECTURE_DESIGN.md)** | 四层 Crate 边界、追加写哈希链账本与尾重放缓存、`GraphReactor`（`E0`–`E8`）反应式拓扑、`EstateGraphStore` 跨案资产图谱、Risk Gate #1、双层混合 Truth Gate #2 与负向证伪 Truth Gate #3 |
| **[多智能体、浏览器与控制台详细设计](docs/AGENT_AND_BROWSER_DESIGN.md)** | 六类执行主体权限矩阵、`TurnRunner` 两阶段结算与零变异 KV 缓存前缀、ADK 上下文折叠与数据面聚光灯隔离、三维指挥舱（`MissionMode` + 热插拔情报）、原生 Rust CDP 浏览器逆向引擎 |
| **[工程协作规范与演进工作台账](docs/COLLABORATION_PLAN.md)** | 完成定义（DoD）、研发脱敏与单测铁律、全工作区 `198` 项回归测试与 `13/13` 标尺自检矩阵、`#1`–`#107` 演进里程碑日志 |

---

## 一、快速启动与认证

### 1. 编译项目

```bash
# 1. 构建前端静态资源（编译期由 rust-embed 内嵌至单一二进制）
cd web && npm install && npm run build && cd ..

# 2. 编译单文件可执行程序
cargo build --release -p holmes-server --bin holmes
```

### 2. 启动本地控制台服务

```bash
HOLMES_OPERATOR_TOKEN="your-custom-operator-token-2026" \
  ./target/release/holmes serve --root ~/holmes-data --port 18090
```

- **默认绑定地址**：仅回环地址 `127.0.0.1:<PORT>`（内置端口绑定 `Host` 防 DNS-Rebinding 守卫与全路由常量时间 Bearer Token 鉴权，支持 `--host "[::1]"` IPv6 回环或显式 `--host 0.0.0.0` 局域网受控监听）。
- **操作员 Token（Operator Token）规则**：
  - 可通过 `--token <TOKEN>` 或环境变量 `HOLMES_OPERATOR_TOKEN` 指定（强制要求长度至少 `16` 个字符，外部传入时不在终端回显明文）；
  - 若未指定，启动时会自动生成一次性高熵随机 Token 并打印在终端日志 `Operator Token: ...` 行。
- 首次在浏览器打开 `http://127.0.0.1:18090/` 时，在认证弹窗粘贴 **Operator Token** 即可进入控制台。

---

## 二、标准评估工作流（Web 控制台）

### 第一步：配置模型 Provider（系统设置）
1. 点击左侧导航栏 **「系统设置 (Settings)」**。
2. 添加至少一个大模型服务商（原生支持 `OpenAI Compatible` / `OpenCode` 多路由网关、`Anthropic Messages`、`Google Gemini`）：
   - **主模型 (`default_model`)**：用于 `Lead`（主协调研究脑）、`Strategist`（全局参谋）、`FalsificationCritic`（结案反证审计）、`BlindJudge`（去叙事盲审）以及 `T2` 升阶深水区任务；
   - **快模型 (`fast_model`，可选)**：用于 `T1` 广度工蜂（`Explore`）与 `Curator` 繁忙降级兜底，留空则自动复用主模型；
   - 内置多协议零变异静态前缀与缓存断点（Anthropic `ephemeral` / OpenAI & GLM `prompt_cache_key` / OpenCode 会话亲和头），长程任务稳态 KV 缓存命中率可达 `85%+`；
   - 点击 **「测试连接」** 确认返回成功后保存。
3. 如需接入外部扩展 MCP 工具，可在下方 **MCP Servers** 面板按需挂载。

### 第二步：创建资产项目（AssetProgram）与专项 Case
Holmes v4 采用 **「顶层资产项目 (`AssetProgram`) → 下挂多个专项任务 (`Case`)」** 两级架构：
1. 在首页仪表盘点击 **「+ 新建资产 / Case」**（或进入已有资产项目派生新 Case）。
2. 支持八类授权范围（Scope）：
   - **企业 / 品牌名 (`organization`)**：仅限白名单被动 OSINT 情报源测绘根域名与归属资产；
   - **通配域名 (`domain_wildcard`)**：如 `*.example.com`（支持 `exclude_hosts` 黑名单过滤）；
   - **Web 站点 (`web_origin`)**：如 `https://portal.example.com`；
   - **主机端口 / 网段 (`host_port` / `cidr`)**：支持 IP 段与多 CIDR 最小集合自动展开；
   - **本地源码仓库 / 二进制文件 / 容器靶场 (`repo_path` / `binary_file` / `container_lab`)**。
3. 同一资产项目下的所有子 Case **自动跨案共享**：
   - 已发现并经操作员晋升的授权 Scope；
   - 多角色受控凭证保险箱（`auth_profiles.json`）与结构化侦察板（`RECON_STATE.md`）；
   - 冷热双层跨案资产图谱 **`EstateGraphStore`**（`SQLite` 持久化 + 内存 `petgraph` $k$-hop 邻域与最短路径检索）。

### 第三步：三维指挥舱（3D Mission Control Pod）编排与热切换
进入目标 `Case` 工作台顶部三维指挥舱控制栏，按实战阶段选择编排拓扑、并发度与运行期能力（所有偏好自动持久化至 `BoundaryPolicy`）：

1. **三态编排模式分段器（`MissionMode`）**：
   - **全自动深潜 (`Autonomous`)**：自动播下 `Phase 1` 快速侦察种子（`int-seed-recon-*`），在 `500ms` 合并窗口后唤醒异步 `Strategist` 按五级战术相位（`Phase 1 侦察与凭证解锁 → Phase 2 核心业务与高危面 → Phase 3 低噪配置卫生`）并发调度 Worker 池，并在队列排空时执行 `E8` 完测门禁与 `FalsificationCritic` 反证终审；
   - **定向攻坚 (`Directed`)**：物理关闭整站自动盲扫种子与 `Strategist` 自主扩面（空闲启动消耗 `0` Token），仅针对操作员对话指令或 `MissionGoal` 点名的接口/模块派出并发 Worker 集火攻坚，同时保留 `E8` 与 `FalsificationCritic` 负向结案反证门禁；
   - **单兵交互 (`Solo`)**：物理关闭后台 Worker 池与 `Strategist`（空闲启动消耗 `0` Token），由挂载完整探测与浏览器工具集的 `Lead` 按对话指令逐轮联调验证。
2. **并发倍率与一键热切重拉**：
   - 在 `全自动深潜` 与 `定向攻坚` 下可选 **`1x / 2x / 4x / 8x`** Worker 并发度；
   - 运行中修改模式、并发倍率或模型 Provider 时，控制栏自动浮现 **`[ ↻ 热切应用 ]`** 按钮，一键平滑重拉引擎切换至新档位。
3. **运行期实时热插拔开关（无需重启任务）**：
   - **漏洞情报 (`Web Intel`)**：运行中随时开关公开 CVE / GHSA / 框架特性检索（配置联网搜索 Provider 时显示 `Live`，否则自动启用内置免 Key 的 `OSV` / GitHub Advisories / NVD 结构化通道）；底层通过 `TurnHooks::refresh_tools` 仅在状态翻转轮次按需刷新工具列表，稳态轮次保持零缓存退化；
   - **免审批 (`Auto-Approve`)**：实时切换授权范围内高风险动作的自动放行策略；
   - **代理状态胶囊 (`Proxy`)**：展示当前上游抓包代理（如 Burp `http://127.0.0.1:8080`），点击直达策略页修改并即时热生效。

### 第四步：多角色凭证协同与越权对比（IDOR / BOLA）
1. 当目标核心 API 受限于统一登录 / SSO / MFA 时，Worker 以结构化 `GateBlocked` 裁决将意图转入 `Parked` 并登记 `auth_session` 缺口（`Gap`），`Lead` 自动唤醒汇报已发现的接口契约并提示补充测试账号。
2. 在 **「轨迹与凭证 (Trace & Vault)」**（或由内置隔离浏览器登录自动同步、或由站点开放注册自主落盘）写入 `user_a`、`user_b` 等角色会话。
3. 会话落盘同一毫秒内，内核自动登记 `auth_session` 原语，**0ms 桥接鉴权缺口并唤醒挂起任务**，结合 `auth_diff_probe` 与 `HttpSequence` 执行多角色读写越权交叉验证。

### 第五步：风险门控与操作员硬禁令（Risk Gate #1）
- 全出站通道（原生 HTTP、批量探测、`Verifier` 重放、内置 CDP 浏览器导航/重放、沙箱 `EgressProxy` 与命令行预检）统一执行 Scope 校验、DNS 防重绑/防私网逃逸、真实手机号防轰炸护栏与 `ActionClass` 分级审批。
- 操作员在对话中下达的明确路径禁令（如“不要测 `/sso/sendSms`”）或在「禁令」面板添加的规则会下沉为内核 `BoundaryPolicy.deny_rules`，经百分号解码与路径规约后约束包括 `Verifier` 在内的全部执行主体，并即时中止在途违禁任务。

### 第六步：三重真实性门禁、AI 编审与诚实结案交付
1. **正向验证门禁（Truth Gate #2 · Tier 1 确定性重放 + Tier 2 去叙事盲审）**：候选漏洞必须绑定真实线缆 BLAKE3 产物与可重放 `VerificationSpec`（含 `HttpReplay`、`HttpSequence` 多步状态差分、`CommandPoC`、`BrowserCheck`、`StaticCodeProof`、`CrashTrace`），经干净上下文 `Verifier` 独立重放与 `BlindJudge`（物理剥离主观标题与文字描述，仅看脱敏身份锚点与线缆报文）双重核验后方可晋升 `Verified`。
2. **负向结案证伪门禁（Truth Gate #3 · 五态 `SettlementVerdict` + `E8 FalsificationCritic`）**：禁止口头空手结案；标记接口安全的 `Narrowed` 裁决必须提交同路径 `2xx` 正向基线/Owner 对照哈希与真实业务层拦截证据（拒绝把外层 `401/302`/WAF/伪 200 包装成业务已鉴权），并在 `E8` 完测阶段接受独立 `FalsificationCritic` 抽检与反证重测（`int-critic-*`）；若仍存在外部阻塞或未消解风险格，诚实收敛为 `NeedsOperatorReview`（阶段性收敛），绝不虚报“全站完测”。
3. **VIP 编审与报告导出**：点击 **「✨ AI 编审归纳与润色」** 通过独立 VIP 通道完成毫秒级同根因预归并（遵循“一处修复准则”合并全域 `origin_config` 问题）、复现规约自动修补与中文 SRC 报告精修；支持一键导出默认脱敏的 **MD / JSON / SARIF 2.1.0** 单案及资产级汇总报告，签字（`Sign`）漏洞自动脱敏沉淀入 **`Mind Palace`**。

---

## 三、命令行常用子命令参考

```bash
# 查看 CLI 帮助
holmes --help

# 启动 Web 控制台（自动加载内置 Zero-Keyring 原生 Rust CDP 隔离浏览器运行时）
holmes serve --root <DATA_DIR> --port 18090 --token <TOKEN>

# 预打包独立隔离的 Holmes Chromium 浏览器运行时（可选）
holmes browser-pack --root <DATA_DIR>

# 命令行直接初始化一个 Case
holmes open <CASE_DIR> <CASE_ID> "<OBJECTIVE>" --origin https://app.example.com

# 查看单个 Case 状态概览 / 执行诊断轨迹 / 导出报告
holmes status <CASE_DIR>
holmes trace <CASE_DIR>
holmes report <CASE_DIR> md

# 运行 enterprise-v2 可证伪企业靶场标尺自检（零 Token，13/13 断言）与四臂脚本化消融核验
holmes eval-ablation --self-check
holmes eval-ablation --scripted --runs 2 --out /tmp/holmes-eval-scripted
```

---

## 四、核心内置探测、逆向与认知工具速览

| 工具名 | 作用说明 |
| :--- | :--- |
| `web_surface_probe` | 探测首页与随机 Canary 建立 SPA 伪 200 基线，两跳解析 Next.js / Webpack / Vite 动态 Chunk 与内联 SourceMap，自动拼接 API 前缀与具名动词调用契约并写入方法级覆盖账本 |
| `read_endpoint_coverage` | 读取按 `origin + 路径模板 → 方法 → 向量 → 角色` 折叠的方法级端点覆盖账本，直接筛出未探测写动词（`unprobed_methods`）与仅单身份测过的越权待办面 |
| `record_risk_coverage` | 维护 `{surface_key}#{risk_area}` 二维实证风险覆盖矩阵（`reported / no_issue_observed / ruled_out / not_applicable / needs_follow_up`），驱动 `E8` 完测审计 |
| `search_traffic` | 对本案已捕获线缆报文与操作员导入的 HAR/Burp 流量按路径模板、方法、状态码、请求头、参数名或响应体关键词执行毫秒级结构化检索 |
| `http_batch` | 原生受控并发批量探测（单批 $\le 64$ 条、并发 $\le 8$），逐条经过禁令/Scope/风险门禁并写入线缆端点账本，命中 WAF / 429 自动熔断停发 |
| `http_request` | 受 Scope 与速率策略保护的 HTTP 客户端，记录请求头键名与 JSON 体顶层键名（`req_header_names` / `req_body_keys`）及业务信封拒绝信号，支持 `auth_profile` 与 `session_slot` |
| `auth_diff_probe` | 一键横评 `none`（匿名）与多个 `auth_profiles.json` 角色的响应状态、长度与结构差异，定位水平/垂直越权（IDOR / BOLA） |
| `browser_*` | 原生 Rust Zero-Keyring CDP 隔离浏览器套件（`browser_launch`、`browser_snapshot_actions`、`browser_action`、`browser_eval`、`browser_network_dump`、`browser_replay`、`browser_request_dual` 等，向下兼容 `mcp__chrome-hook__*`），自动预载主世界 `crypto_log.js` / `xhr_log.js` / `fetch_log.js` 并将有效登录态同步入凭证保险箱 |
| `web_search` / `web_fetch` | 受数据驱动出站防泄密守卫与宿主机执行门禁保护的公开漏洞/技术情报检索与公网 IP 钉扎网页抓取（支持服务端实时搜索与免 Key OSV/GHSA/NVD 结构化查询） |
| `query_estate_graph` | 检索同 `AssetProgram` 跨案资产关系图谱（`EstateGraphStore`），支持全文检索、$k$-hop 邻域展开与两节点最短攻击路径查询 |
| `crystallize_tool` / `run_global_operator` | 在案件工作区现场合成专用探测/加签脚本（配合 `holmes_http` 回执入账），或调用经 AST/正则安全审计与人工晋升的平台级只读全局算子 |
| `complete_intent` | 强制以五态结构化裁决（`recon_mapped / broken / narrowed / opaque / gate_blocked`）结案意图，执行 Truth Gate #3 线缆证据与正负对照校验 |
| `propose_finding` | 提交绑定实测证据哈希与可重放规约（含 `HttpSequence` 多步序列）的候选漏洞，自动触发 `E3` 独立验证器与 `BlindJudge` 复核 |
| `dispatch_curator` / `curate_findings` | 唤醒首席漏洞编审官（`ActorRole::Curator`）在独立 VIP 通道执行全盘同根因合并、复现规约修补与中文 SRC 报告精修 |

---

## 五、许可证（License）

本项目采用 [MIT License](LICENSE) 授权。仅限对已获明确书面授权的目标资产、自有系统或隔离靶场开展安全评估与研究。
