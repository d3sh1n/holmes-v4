# Holmes v4 — AI-Native 安全研究与资产评估平台

Holmes v4 是一个面向授权 SRC 评估、企业安全测试、白盒代码审计与靶场评测的单二进制安全研究工作台（Rust 四层内核 + 内嵌 React 19 / TypeScript Web 控制台 + 内置隔离 Chromium / `chrome-hook` 动态逆向引擎）。

## 工程文档体系导航

| 文档 | 内容定位 |
| :--- | :--- |
| **[项目设想与产品蓝图](docs/PROJECT_VISION.md)** | 行业痛点、对标吸收（ARTEX × CyberStrikeAI × Holmes 双门禁内核）、五大架构公理、核心场景与 Phase 4 可证伪演进标尺 |
| **[系统架构与核心内核设计](docs/ARCHITECTURE_DESIGN.md)** | 四层 Crate 边界、追加写哈希链账本与增量重放缓存、反应式 `Primitive ⇄ Gap` 攻击图、端点覆盖账本、Risk Gate #1 与 Truth Gate #2 设计 |
| **[多智能体、浏览器与控制台详细设计](docs/AGENT_AND_BROWSER_DESIGN.md)** | 五角色权限矩阵、八道防跑偏治理门禁、驻留型分支 Worker、VIP 并发信号量与 `Curator` 分批编审、内置 `chrome-hook` JS 加解密逆向、协议战法手册与前端深链路由 |
| **[工程协作规范与演进工作台账](docs/COLLABORATION_PLAN.md)** | 完成定义（DoD）、研发脱敏与单测铁律、`cargo test --workspace` 全量回归验收矩阵、历史里程碑日志与 Phase 4 待办演进池 |

---

## 一、快速启动与认证

### 1. 编译项目

```bash
# 1. 构建前端静态资源（内嵌至 Rust 二进制）
cd web && npm install && npm run build && cd ..

# 2. 编译单文件可执行程序
cargo build --release --bin holmes
```

（开发调试也可直接使用 `./target/debug/holmes`。）

### 2. 启动本地控制台服务

```bash
HOLMES_OPERATOR_TOKEN="your-custom-operator-token-2026" \
  ./target/debug/holmes serve --root ~/holmes-data --port 18090
```

- **默认绑定地址**：仅回环地址 `127.0.0.1:<PORT>`（内置 Host DNS-Rebinding 防护与全路由 Bearer Token 鉴权，支持 `--host "[::1]:18090"` IPv6 回环绑定）。
- **操作员 Token（Operator Token）规则**：
  - 可通过 `--token <TOKEN>` 或环境变量 `HOLMES_OPERATOR_TOKEN` 指定（两者均强制要求长度至少 `16` 个字符，外部传入时不在终端回显明文）；
  - 若未指定，启动时会自动生成一次性高强度随机 Token 并打印在终端日志 `Operator Token: ...` 行。
- 首次在浏览器打开 `http://127.0.0.1:18090/` 时，在登录弹窗粘贴 **Operator Token** 即可进入控制台。

---

## 二、标准评估工作流（Web 控制台）

### 第一步：配置模型 Provider（系统设置）
1. 点击左侧导航栏 **「系统设置 (Settings)」**。
2. 添加至少一个大模型服务商（支持 `OpenAI Compatible`、`Anthropic`、`Google Gemini`）：
   - **主模型 (`default_model`)**：用于 `Lead`（主协调研究脑）、`Strategist`（全局参谋）以及 `T2` 升阶深水区任务（兼容 `gpt-5` / `o3` / `claude` / `gemini-2.5-pro` / `deepseek` / `glm` 等）；
   - **快模型 (`fast_model`，可选)**：用于 `T1` 广度工蜂（`Explore`），留空则自动复用主模型；
   - 点击 **「测试连接」** 确认返回成功后保存。
3. 如需接入外部 MCP 工具（如资产情报、反编译或专用扫描器），可在下方 **MCP Servers** 面板配置命令与参数。

### 第二步：创建资产项目（AssetProgram）与专项 Case
Holmes v4 采用 **「顶层资产项目 (`AssetProgram`) → 下挂多个专项任务 (`Case`)」** 两级架构：
1. 在首页仪表盘点击 **「+ 新建资产 / Case」**（或进入已有资产如 `🏢 acme-corp` 点击派生新 Case）。
2. 支持多种授权范围（Scope）类型：
   - **企业 / 品牌名 (`organization`)**：用于被动 OSINT 收集根域名与子资产；
   - **通配域名 (`domain_wildcard`)**：如 `*.example.com`（支持填写排除子域）；
   - **Web 站点 (`web_origin`)**：如 `https://portal.example.com`；
   - **主机端口 / 网段 (`host_port` / `cidr`)**；
   - **本地源码仓库 / 二进制文件 (`repo_path` / `binary_file`)**：挂载只读白盒审计目标。
3. 同一资产项目下的所有子 Case **自动实时共享**：
   - 已发现并晋升的授权 Scope；
   - 共享多角色凭证库（`auth_profiles.json`）与侦察情报（`RECON_STATE.md`）；
   - 已验证业务模型（`ProductModel`）、原子能力原语（`Primitive`）与死胡同指纹（`DeadEnd`）。

### 第三步：启动自动化协同测试
进入目标 `Case` 工作台顶部控制栏：
- 勾选运行开关（默认全开）：
  - **Swarm（并发工蜂池）**：自动按反应式攻击图优先级（Best-First Search）并发领取任务；
  - **Strategist（异步参谋脑）**：在取得新原语或前沿队列阻塞时自动唤醒，归并冗余任务并编排组合链路；
  - **Proxy（沙箱透明代理）**：自动记录沙箱内工具 HTTP 报文并校验 Scope 边界。
- 点击 **「启动任务 (Start Mission)」** 即可开始运行，也可随时在左侧对话栏发送指令或开启 **Steering（中途纠偏）** 实时调整方向。

### 第四步：多角色凭证协同与越权对比（IDOR / BOLA）
1. 当目标核心 API 位于统一登录 / SSO / 验证码之后时，任务会自动转为 `Parked`（搁置态），`Lead` 会自动唤醒并在左侧对话框汇总已提取的前端接口清单，提示补充测试凭证。
2. 切换到 **「轨迹与凭证 (Trace & Vault)」**（或在顶层资产页 **「共享凭证与笔记」**），添加角色（如 `user_a`、`user_b` 的 `Cookie` 或 `Authorization` Header）并保存。
3. 保存瞬间，内核会自动写入 `auth_session` 原语，**0ms 自动桥接鉴权缺口并唤醒所有挂起的任务**，调用 `auth_diff_probe` 执行跨角色访问控制差分验证（若运行中 Cookie 过期返回 `401`/登录跳转，系统会自动发出过期提醒）。

### 第五步：风险门控审批（Policy & Approvals）
- 平台新建 Case 默认放行授权范围内的常规读取、`POST/PUT/PATCH` 接口探测与凭证重放，严格拦截越界流量（`OutOfScopeEgress`）与破坏性操作（`DestructiveOp`），并对 `DELETE` 请求及高风险动作要求人工确认。
- 当触发待审批动作时，工作台顶部会直接弹出黄色快捷审批条，支持 **「批准本次」**、**「整站放行同类（如 `POST https://host/*`）」** 或 **「拒绝」**。
- 对历史旧 Case，可在 **「策略与审批」** 页点击 **「⚡ 实战顺畅预设 (放行 POST/凭证)」** 填充策略草稿，再点击 **「保存策略」** 提交生效；已放行的模式规则也支持随时在列表点击 `✕` 撤销。

### 第六步：独立验证、签字沉淀与报告导出
1. 所有候选发现必须附带不可篡改 BLAKE3 证据哈希与确定性复现契约（`http_replay`、`command_poc`、`browser_check`、`static_code_proof`、`crash_trace`），由独立验证器（`Verifier`）自动复现并拦截前端 SPA 伪 200 误报。
2. 点击 **「✨ AI 编审归纳与润色」**（或由对话流指示 `Lead` 调度 `Curator`），系统将通过独立 VIP 优先通道自动完成毫秒级同源重复归并、候选复现规约修补与 SRC 交付标准中文润色，并在面板顶部实时展示批次进度。
3. 在 **「漏洞与 PoC (Findings)」** 页（或跨案 **「漏洞库」** 深链详情页）对已验证问题点击人工签字确认（`Sign`）后，系统会自动对目标域名与内联敏感凭据脱敏，沉淀为同 `AssetProgram` 作用域的 `EpisodicCard` 存入 **「记忆宫殿 (Mind Palace)」** 供后续关联评估检索复用。
4. 支持一键导出 **单 Case 报告（MD / JSON / SARIF）** 及顶层资产页 **「📄 导出资产汇总报告」**；默认自动过滤已驳回（`Rejected`）条目并对 `Cookie` / `Authorization` / Bearer / JWT 等敏感凭据脱敏（如需在授权交付件中保留原始凭据，可显式开启 **「含原始凭证 (Include Secrets)」**）。

---

## 三、命令行常用子命令参考

```bash
# 查看 CLI 帮助
holmes --help

# 启动 Web 控制台（自动加载内置隔离 Chromium 与 chrome-hook 引擎）
holmes serve --root <DATA_DIR> --port 18090 --token <TOKEN>

# 预打包独立隔离的 Holmes Chromium 浏览器运行时（可选）
holmes browser-pack --root <DATA_DIR>

# 命令行直接初始化一个 Case
holmes open <CASE_DIR> <CASE_ID> "<OBJECTIVE>" --origin https://app.example.com

# 查看单个 Case 状态概览 / 执行诊断轨迹 / 导出报告
holmes status <CASE_DIR>
holmes trace <CASE_DIR>
holmes report <CASE_DIR> md

# 运行可证伪企业靶场标尺自检（零 Token）与脚本化消融核验
holmes eval-ablation --self-check
holmes eval-ablation --scripted --runs 2 --out /tmp/holmes-eval-scripted
```

---

## 四、核心内置探测、逆向与编审工具速览

| 工具名 | 作用说明 |
| :--- | :--- |
| `web_surface_probe` | 一键探测首页与随机 Canary 路径建立 SPA 伪 200 基准，识别 WAF/组件栈，检测 `.js.map` 泄露并从前端 JS 包批量提取隐藏 API 路由与签名头 |
| `read_endpoint_coverage` | 读取按 `origin + 路径模板 → 方法 → 向量 → 角色` 折叠的结构化端点覆盖账本，直接筛出“已知但从未请求”和“仅单身份测过”的越权待办端点 |
| `http_batch` | 原生受控并发批量探测（单批 ≤ 64 条、并发 ≤ 8），逐条经过禁令/Scope/风险门禁并写入端点账本，命中 WAF / 429 自动停发 |
| `http_request` | 受 Scope 与速率策略保护的 HTTP 客户端，支持 `auth_profile` 自动注入凭证库角色、`session_slot` 自动维持多步 Cookie Jar、WAF 与伪 200 提示 |
| `auth_diff_probe` | 一键横评 `none`（未登录）与多个 `auth_profiles.json` 角色的响应差异，辅助定位水平/垂直越权（IDOR/BOLA） |
| `web_search` | 检索公开漏洞与技术情报（CVE / GHSA / 厂商通告 / 文档）：配置了搜索 Provider 时走 xAI / OpenAI Responses 服务端搜索（无真实搜索回执即报错），否则直查 OSV / GitHub Advisories / NVD；入参严禁携带目标域名 / IP / 组织名 / 凭据（命中即拒绝并记账），需操作员在策略面板显式开启 |
| `web_fetch` | 把公开技术页面（通告、厂商公告、文档）读取为 Markdown：强制直连并钉死已校验的公网 IP（不经上游代理），默认主机白名单，仅跟随同主机重定向，跨主机重定向返回并按预检授予一跳许可 |
| `save_auth_profile` | 受控凭证保险箱写入接口，强制以标准 JSON 数组无损合并多角色会话并自动登记 `auth_session` 原语唤醒挂起任务 |
| `mcp__chrome-hook__*` | 内置隔离 Chromium 动态分析套件（13 项工具），自动预载 `crypto_log.js` / `xhr_log.js` / `fetch_log.js` 捕获前端加解密密钥与明文参数，登录态自动同步入库 |
| `crystallize_tool` | 将针对特定目标定制的并发枚举器、加签器或协议测试脚本注册沉淀至 `workspace/tools/` 并支持同轮立即执行 |
| `oob_probe` | 支持拉起本地/局域网/容器带外回调监听（`start_local` / `poll_local`）或轮询外部 OOB 平台（`poll_external`），自动落盘回调证据 |
| `shell_exec` / `fs_*` | 在隔离工作区沙箱内运行自定义脚本、读取挂载源码仓库或按行查看 `artifact:<hash>` 原始产物 |
| `propose_finding` | 提交绑定原始证据哈希与复现规范的候选漏洞（拦截负向非漏洞项），自动触发独立验证器复现 |
| `dispatch_curator` / `curate_findings` | 唤醒首席漏洞编审官（`ActorRole::Curator`）执行全盘同源合并、复现规约修补与中文 SRC 报告精修 |

---

## 五、许可证（License）

本项目采用 [MIT License](LICENSE) 授权。仅限对已获明确书面授权的目标资产、自有系统或隔离靶场开展安全评估与研究。
