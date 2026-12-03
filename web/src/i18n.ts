export type Lang = "zh" | "en";

const LANG_KEY = "holmes_v4_lang";

export function getStoredLang(): Lang {
  try {
    const v = localStorage.getItem(LANG_KEY);
    if (v === "zh" || v === "en") return v;
  } catch {
    // ignore storage errors
  }
  return "zh";
}

export function setStoredLang(lang: Lang): void {
  try {
    localStorage.setItem(LANG_KEY, lang);
  } catch {
    // ignore storage errors
  }
}

const DICT = {
  // Brand & Auth
  brandSub: { zh: "AI 原生安全研究指挥台", en: "AI-Native Security Command OS" },
  loginTitle: { zh: "Holmes v4 战术指挥台", en: "Holmes v4 Tactical Console" },
  loginTokenLabel: {
    zh: "操作员 Bearer Token（启动 holmes serve 时输出）",
    en: "Operator Bearer Token (printed at server startup)",
  },
  loginPlaceholder: { zh: "粘贴启动令牌…", en: "Paste startup token…" },
  loginConnect: { zh: "接入本地安全指挥台", en: "Connect to Loopback Console" },
  loginAuthErr: {
    zh: "需要有效的操作员 Token（请查看 holmes-server 启动输出）",
    en: "Operator token required (check holmes-server startup output).",
  },
  signOut: { zh: "退出登录", en: "Sign Out" },

  // Navigation
  navCommand: { zh: "作战导航", en: "Command" },
  navActiveCases: { zh: "资产与下属案件", en: "Assets & Cases" },
  navDashboard: { zh: "态势总览", en: "Dashboard" },
  navCases: { zh: "资产与目标库", en: "Assets & Programs" },
  navFindings: { zh: "跨案件漏洞库", en: "Findings Library" },
  navMindPalace: { zh: "思维宫殿", en: "Mind Palace" },
  navSettings: { zh: "模型 · MCP · 系统", en: "LLM · MCP · System" },

  // Page Titles
  titleDashboard: { zh: "全局作战态势总览（按资产与目标聚合）", en: "Operations Dashboard (Grouped by Asset)" },
  titleCases: { zh: "资产与目标库（Asset / SRC Programs）", en: "Asset & Target Programs" },
  titleFindings: { zh: "跨案件证据链漏洞库", en: "Cross-Case Findings Library" },
  titleMindPalace: { zh: "思维宫殿 — 跨案件机理先验库", en: "Mind Palace — Cross-Case Priors" },
  titleSettings: { zh: "系统配置 · 多模型与 MCP 桥接", en: "System · LLM Providers & MCP" },

  // Topbar badges & common actions
  dockerReady: { zh: "Docker 就绪", en: "Docker: Ready" },
  dockerUnavailable: { zh: "Docker 不可用", en: "Docker: Offline" },
  providersCount: { zh: "模型配置", en: "Providers" },
  mcpCount: { zh: "MCP 桥接", en: "MCP" },
  refresh: { zh: "刷新", en: "Refresh" },
  close: { zh: "关闭", en: "Close" },
  save: { zh: "保存", en: "Save" },
  cancel: { zh: "取消", en: "Cancel" },
  delete: { zh: "删除", en: "Delete" },
  edit: { zh: "编辑", en: "Edit" },
  copy: { zh: "复制", en: "Copy" },
  copied: { zh: "已复制", en: "Copied" },
  download: { zh: "下载", en: "Download" },
  add: { zh: "添加", en: "Add" },
  remove: { zh: "移除", en: "Remove" },
  search: { zh: "搜索", en: "Search" },
  all: { zh: "全部", en: "All" },
  loadingCase: { zh: "正在加载案件状态…", en: "Loading Case…" },
  backToCases: { zh: "返回案件", en: "Cases" },

  // Dashboard
  statCases: { zh: "案件总数", en: "Cases" },
  statActiveMissions: { zh: "运行中任务", en: "Active Missions" },
  statVerifiedFindings: { zh: "已验证漏洞", en: "Verified Findings" },
  statPrimitives: { zh: "发现原语", en: "Discovered Primitives" },
  statPendingApprovals: { zh: "待审批门禁", en: "Pending Approvals" },
  recentCases: { zh: "案件列表", en: "Recent Cases" },
  openNewCase: { zh: "+ 新建案件", en: "+ Open New Case" },
  noCasesYet: {
    zh: "暂无案件 — 点击右上角创建你的第一个 Web / 源码 / 二进制 / 内网 / 容器研究案件。",
    en: "No Cases yet — open your first Web, Repo, Binary, CIDR, or Container Case!",
  },
  colCase: { zh: "案件 ID", en: "Case" },
  colObjective: { zh: "研究目标", en: "Objective" },
  colSandbox: { zh: "沙箱", en: "Sandbox" },
  colTargets: { zh: "授权目标", en: "Targets" },
  colPrimsGaps: { zh: "原语 / 缺口", en: "Prims / Gaps" },
  colFindings: { zh: "漏洞", en: "Findings" },
  colApprovals: { zh: "审批", en: "Approvals" },
  colState: { zh: "状态", en: "State" },

  // Create Case Wizard
  createCaseTitle: { zh: "创建多域安全研究案件", en: "Open Multi-Domain Security Research Case" },
  caseIdOptional: { zh: "案件 ID（可选，留空自动生成）", en: "Case ID (optional, auto-generated)" },
  caseObjectiveLabel: { zh: "任务目标（不可变核心锚点）", en: "Mission Objective (immutable anchor)" },
  caseObjectivePlaceholder: {
    zh: "例如：开展全量渗透测试，完整覆盖敏感配置/信息泄露、前端密钥与加密缺陷、认证会话、注入/SSRF/XSS、越权及业务逻辑等高/中/低危全等级漏洞",
    en: "e.g. Full-spectrum penetration test covering info/config leaks, hardcoded secrets, auth/session flaws, injection/SSRF/XSS, IDOR, and business logic across all severities",
  },
  targetDomain: { zh: "目标类型", en: "Target Domain" },
  targetId: { zh: "目标标识", en: "Target ID" },
  targetValue: { zh: "目标地址 / 路径", en: "Target Value" },
  addTargetToList: { zh: "+ 加入目标列表", en: "+ Add Target" },
  stagedTargets: { zh: "已添加授权目标", en: "Authorized Targets Queue" },
  noTargetsStaged: {
    zh: "可添加多个目标；若只填上方输入框也会自动纳入授权范围。",
    en: "Add multiple targets, or fill the fields above directly for a single target.",
  },
  sandboxBackend: { zh: "沙箱后端", en: "Sandbox Backend" },
  sandboxLocal: { zh: "本地隔离工作区（默认）", en: "Local Isolated Workspace (Default)" },
  sandboxDocker: { zh: "Docker 隔离容器", en: "Docker Isolated Container" },
  dockerImage: { zh: "Docker 镜像", en: "Docker Image" },
  workersLabel: { zh: "并发 Swarm Worker 数", en: "Concurrent Swarm Workers" },
  rateLimitLabel: { zh: "同主机限速 (ms，留空不限)", en: "Per-Host Rate Limit (ms, optional)" },
  createAndEnter: { zh: "创建案件并进入作战台 →", en: "Open Case & Enter Workbench →" },

  // Target kinds
  kindOrganization: { zh: "SRC 公司 / 资产名 (OSINT 驱动)", en: "SRC Organization / Asset Name (OSINT)" },
  kindDomainWildcard: { zh: "泛域名通配范围 (*.corp.com)", en: "Wildcard Domain (*.corp.com)" },
  kindWebOrigin: { zh: "Web / API 源站", en: "Web / API Origin" },
  kindHostPort: { zh: "网络主机:端口", en: "Network Host:Port" },
  kindCidr: { zh: "CIDR 网段", en: "CIDR Subnet" },
  kindRepoPath: { zh: "源代码仓库", en: "Source Code Repo" },
  kindBinaryFile: { zh: "二进制 / APK / 固件", en: "Binary / APK / Firmware" },
  kindContainerLab: { zh: "容器靶场", en: "Container Lab" },
  orgAliasesLabel: { zh: "品牌 / 关联别名（逗号分隔，可选）", en: "Brand / Aliases (comma-separated, optional)" },
  orgIcpLabel: { zh: "ICP 备案 / ASN 线索（可选）", en: "ICP Filing / ASN Hint (optional)" },
  wildcardExcludeLabel: { zh: "排除不收录主机（Out-of-Scope，逗号分隔）", en: "Exclude Out-of-Scope Hosts (comma-separated)" },
  initialGoalsTitle: { zh: "作战目标拆解（Initial Goals，可选）", en: "Initial Investigation Goals (optional)" },
  goalPresetsLabel: { zh: "快速套用模板：", en: "Goal Templates:" },
  goalPresetSrc: { zh: "资产测绘 + 全量安全评估", en: "OSINT + Full-Spectrum Audit" },
  goalPresetWeb: { zh: "单站全量渗透与全等级漏洞挖掘", en: "Comprehensive Web Pentest" },
  goalPresetHybrid: { zh: "白盒源码 + 黑盒全量联合审计", en: "White-Box + Black-Box Full Audit" },
  goalInputPlaceholder: { zh: "新增阶段性 Goal（如：通过 crt.sh / DNS 收集主站及子域资产并识别登录入口）…", en: "Add mission Goal (e.g. Enumerate org root domains & exposed portals via OSINT)…" },
  addGoalBtn: { zh: "+ 添加 Goal", en: "+ Add Goal" },
  noGoalsYet: { zh: "暂无结构化 Goal；你或 Agent 可随时动态创建并拆解父子目标。", en: "No structured Goals yet; operator or agents can add hierarchical Goals anytime." },
  autoPromoteAssetsLabel: { zh: "允许高置信度 OSINT 发现资产自动纳入授权 Scope", en: "Auto-promote High-confidence OSINT assets into Scope" },
  osintHostsLabel: { zh: "被动 OSINT 情报源白名单（逗号分隔，用于 crt.sh / DNS / FOFA 等）", en: "Passive OSINT Sources Allowlist (comma-separated, e.g. crt.sh, dns.google, fofa.info)" },
  goalsPanelTitle: { zh: "作战目标树（Goals）", en: "Mission Goal Tree" },
  goalParentNone: { zh: "顶层目标（无父级）", en: "Top-level Goal" },
  goalStatusOpen: { zh: "待启动", en: "open" },
  goalStatusInProgress: { zh: "进行中", en: "in_progress" },
  goalStatusCompleted: { zh: "已完成", en: "completed" },
  goalStatusAbandoned: { zh: "已放弃", en: "abandoned" },
  goalSaved: { zh: "作战目标已保存", en: "Goal saved" },
  discoveredAssetsTitle: { zh: "OSINT 发现资产与 Scope 晋升", en: "OSINT Discovered Assets & Scope Promotion" },
  noDiscoveredAssets: { zh: "暂无 OSINT 发现的候选资产。当目标包含公司/资产名或泛域名时，Agent 调用 discover_asset 的发现将实时呈现在此。", en: "No OSINT-discovered assets yet. Assets discovered via discover_asset appear here live." },
  assetPromote: { zh: "✓ 纳入 Scope", en: "✓ Promote to Scope" },
  assetReject: { zh: "✕ 拒绝 / 移除", en: "✕ Reject" },
  assetStatusPending: { zh: "待确认", en: "pending" },
  assetStatusPromoted: { zh: "已纳入 Scope", en: "promoted" },
  assetStatusRejected: { zh: "已拒绝", en: "rejected" },
  assetDecisionSaved: { zh: "资产 Scope 审批已更新", en: "Asset decision recorded" },
  pendingAssetsAlert: { zh: "待确认资产", en: "Pending Assets" },

  // Workbench Header & Controls
  sseLive: { zh: "● SSE 实时", en: "● SSE LIVE" },
  sseOffline: { zh: "○ 离线重连中", en: "○ RECONNECTING" },
  startMission: { zh: "▶ 启动 AI 任务", en: "▶ Start Mission" },
  stopMission: { zh: "■ 停止任务", en: "■ Stop Mission" },
  pauseCase: { zh: "暂停", en: "Pause" },
  resumeCase: { zh: "恢复", en: "Resume" },
  stopCase: { zh: "终止案件", en: "Stop Case" },
  approvalAlert: { zh: "待审批", en: "Pending Approval" },
  optSwarm: { zh: "蜂群 Swarm", en: "Swarm" },
  optStrategist: { zh: "战略家", en: "Strategist" },
  optProxy: { zh: "流量代理", en: "Proxy" },

  // Chat & Steering
  chatHeader: { zh: "首席研究员与实时引导", en: "Lead Investigator & Steering" },
  chatEmpty: {
    zh: "启动 AI 任务或在下方发送指令。支持运行中实时插入引导（Steer）或向所有 Worker 广播全局线索（Hint），无需重启任务。",
    en: "Start the AI Mission or send a directive below. Mid-run steering and blackboard hints inject live without restarting workers.",
  },
  chatPlaceholder: {
    zh: "下达研究指令（如：审计退款状态机、逆向签名器 TLV 解析、编写多角色 IDOR 差分脚本）…",
    en: "Direct Lead Investigator (e.g. 'Audit refund state machine', 'Test multi-role IDOR')…",
  },
  midRunSteer: { zh: "运行中插话引导 (Steer)", en: "Mid-run Steer" },
  broadcastHint: { zh: "+ 广播线索", en: "+ Hint" },
  sendShortcut: { zh: "发送 (⌘↵)", en: "Send (⌘↵)" },
  scrollToBottom: { zh: "↓ 跳至最新", en: "↓ Latest" },
  leadStreaming: { zh: "首席研究员 · 实时生成中…", en: "LEAD · STREAMING…" },

  // Workbench Tabs
  tabExec: { zh: "执行与终端", en: "Exec & Shell" },
  tabTraffic: { zh: "HTTP 流量", en: "Traffic" },
  tabTrace: { zh: "诊断与共享态", en: "Trace & Recon" },
  tabWorkspace: { zh: "工作区与源码", en: "Workspace & Code" },
  tabCognition: { zh: "认知与蜂群", en: "Cognition & Swarm" },
  tabGraph: { zh: "攻击图谱", en: "Attack Graph" },
  tabFindings: { zh: "漏洞与 PoC", en: "Findings & PoC" },
  tabApprovals: { zh: "审批与策略", en: "Approvals & Policy" },
  tabEndpoints: { zh: "端点覆盖", en: "Endpoints" },

  // Endpoint coverage ledger
  endpointsTitle: { zh: "端点覆盖账本", en: "Endpoint coverage ledger" },
  endpointsHelp: {
    zh: "端点按 origin + 路径模板归并（数字 / UUID 段折叠为 {id}），方法为子节点；角色矩阵区分 none / verifier / 各凭证身份。线缆观测由运行时记录；标记 ? 的状态来自脚本自述回执，只是线索，不是证据。",
    en: "Endpoints are keyed by origin + path template (numeric / UUID segments collapse to {id}) with methods as children; the role matrix separates none / verifier / each credential identity. On-wire observations come from the runtime; statuses marked ? are script self-reports — a lead, not evidence.",
  },
  endpointsFilterUnprobed: { zh: "仅未请求", en: "Never requested" },
  endpointsFilterSingle: { zh: "仅单身份", en: "Single identity" },
  endpointsFilterSelf: { zh: "仅脚本自述", en: "Script self-reports" },
  endpointsOriginPlaceholder: { zh: "按目标过滤（host[:port] / origin）", en: "Filter by target (host[:port] / origin)" },
  endpointsEmpty: {
    zh: "账本里还没有端点。运行时会随每次请求自动记录。",
    en: "No endpoints tracked yet. The runtime records them as requests are made.",
  },
  endpointsNeverRequested: { zh: "未请求", en: "never requested" },
  endpointsScriptOnly: { zh: "脚本自述", en: "script-reported" },
  endpointsDiscovered: { zh: "路由发现", en: "from route list" },
  endpointsEndpoint: { zh: "端点", en: "Endpoint" },
  endpointsMethods: { zh: "方法 / 最近状态", en: "Methods / last status" },
  endpointsOrigin: { zh: "来源", en: "Origin" },
  endpointsRoles: { zh: "角色矩阵", en: "Role matrix" },
  endpointsOpenArtifact: { zh: "打开证据", en: "Open evidence" },

  // Lineage capsule / StallGuard markers on intent rows
  lineageParentHint: {
    zh: "续自该意图：下一个 Worker 会继承它的胶囊",
    en: "Continues this intent: the next worker inherits its capsule",
  },
  lineageCapsule: { zh: "胶囊", en: "Capsule" },
  lineageCapsuleHint: {
    zh: "上一次尝试的工具调用索引（内容寻址工件）",
    en: "Index of what the previous attempt tried (content-addressed artifact)",
  },
  stallGuardHint: {
    zh: "StallGuard：零收益停摆，已暂挂等待操作员输入",
    en: "StallGuard: parked after zero-yield attempts, waiting for operator input",
  },
  endpointsLoadError: { zh: "读取端点账本失败", en: "Failed to load the endpoint ledger" },
  endpointsNoMatch: {
    zh: "没有符合当前过滤条件的端点。",
    en: "No endpoint matches the current filters.",
  },

  // Exec & Shell Tab
  directShell: { zh: "沙箱直连终端", en: "Direct Sandbox Shell" },
  shellPlaceholder: {
    zh: "输入 shell 命令（自动通过 sh -c 执行，如 ls -la && id）…",
    en: "Shell command (runs via sh -c automatically, e.g. ls -la && id)…",
  },
  execute: { zh: "执行", en: "Execute" },
  running: { zh: "执行中…", en: "Running…" },
  execStream: { zh: "执行流水", en: "Execution Stream" },
  filterExecPlaceholder: { zh: "按命令、工具、Actor 过滤…", en: "Filter by command, tool, actor…" },
  noExecYet: { zh: "暂无执行记录。", en: "No executions recorded yet." },
  colActor: { zh: "执行者", en: "Actor" },
  colTool: { zh: "工具", en: "Tool" },
  colActorTool: { zh: "执行者 / 工具", en: "Actor / Tool" },
  colSourceActor: { zh: "来源 / 执行者", en: "Source / Actor" },
  colCmdReq: { zh: "命令 / 请求", en: "Command / Request" },
  colStatus: { zh: "状态", en: "Status" },
  colEvidence: { zh: "证据", en: "Evidence" },
  statusSucceeded: { zh: "成功", en: "succeeded" },
  statusFailed: { zh: "失败", en: "failed" },
  statusDenied: { zh: "已拦截", en: "denied" },
  colSeverity: { zh: "严重度", en: "Severity" },
  colClass: { zh: "漏洞类别", en: "Class" },
  colTitle: { zh: "标题", en: "Title" },
  colTarget: { zh: "目标", en: "Target" },
  colAction: { zh: "操作", en: "Action" },
  colCalls: { zh: "调用次数", en: "Calls" },
  colErrors: { zh: "错误数", en: "Errors" },
  colInputTokens: { zh: "输入 Token", en: "Input Tokens" },
  colOutputTokens: { zh: "输出 Token", en: "Output Tokens" },
  labelTarget: { zh: "目标", en: "Target" },
  labelImpact: { zh: "影响", en: "Impact" },

  // Traffic Tab
  trafficTitle: { zh: "捕获的 HTTP 流量", en: "Captured HTTP Traffic" },
  filterTrafficPlaceholder: { zh: "按 URL、方法或路径搜索…", en: "Search URL, method, or path…" },
  noTrafficYet: {
    zh: "暂无 HTTP 流量记录。`http_request` 工具与透明 Egress Proxy 的全部流量都会自动归档于此。",
    en: "No HTTP traffic captured yet. Direct `http_request` calls and Egress Proxy traffic appear automatically.",
  },
  colSource: { zh: "来源", en: "Source" },
  colRequest: { zh: "请求", en: "Request" },
  colInspect: { zh: "检视", en: "Inspect" },
  inspectHttp: { zh: "检视报文", en: "Inspect" },

  // Trace & Recon Tab
  traceTitle: { zh: "Agent 运行诊断（logs/trace.jsonl）", en: "Agent Diagnostics (logs/trace.jsonl)" },
  traceEmpty: {
    zh: "尚未产生 trace.jsonl 记录（AI 任务开始执行 LLM 或工具调用后将实时显示统计与时间线）。",
    en: "No trace.jsonl entries yet (metrics and timeline populate once LLM / tool calls run).",
  },
  llmCalls: { zh: "LLM 调用", en: "LLM Calls" },
  llmErrors: { zh: "LLM 报错", en: "LLM Errors" },
  compactions: { zh: "上下文压缩", en: "Compactions" },
  toolCalls: { zh: "工具调用", en: "Tool Calls" },
  toolErrors: { zh: "工具报错", en: "Tool Errors" },
  foldedOutputs: { zh: "输出折叠", en: "Folded Outputs" },
  actorBreakdown: { zh: "按角色消耗统计", en: "Usage by Actor" },
  recentTraceTimeline: { zh: "最近执行时间线", en: "Recent Trace Timeline" },
  reconStateTitle: {
    zh: "共享情报板（workspace/RECON_STATE.md）",
    en: "Shared Intelligence Board (RECON_STATE.md)",
  },
  reconStateHint: {
    zh: "Lead 与所有 Swarm Worker 共享此文件（账号、Cookie、JWT、已探明路由）；你也可以在此直接编辑并保存，立即注入给所有 Agent。",
    en: "Shared across Lead and all Swarm Workers (credentials, cookies, JWTs, API routes). Edits saved here are immediately visible to agents.",
  },
  reconSaved: { zh: "已保存至 RECON_STATE.md", en: "Saved to RECON_STATE.md" },

  // Workspace Tab
  workspaceTitle: { zh: "工作区与挂载代码库", en: "Workspace & Mounted Repositories" },
  caseWorkspaceOpt: { zh: "案件工作区（scratch / tools）", en: "Case Workspace (scratch/tools)" },
  filterFilesPlaceholder: { zh: "过滤文件名…", en: "Filter files…" },
  selectFileHint: { zh: "点击左侧文件查看源码或 PoC 脚本。", en: "Select a file on the left to inspect source or PoC." },
  noFilesYet: { zh: "暂无文件。", en: "No files yet." },

  // Cognition Tab
  staleDepsTitle: { zh: "过期认知依赖", en: "Stale Cognitive Dependencies" },
  staleDepsHint: {
    zh: "上游 ProductModel / Invariant 已更新，以下下游假设需重新核验。",
    en: "Upstream ProductModel/Invariant revised; downstream assumptions/hypotheses need re-evaluation.",
  },
  biSearchTitle: { zh: "双向能力搜索（原语 Primitives ⇄ 目标缺口 Gaps）", en: "Bidirectional Capabilities (Primitives ⇄ Gaps)" },
  forwardPrims: { zh: "正向原子原语", en: "Forward Primitives" },
  backwardGaps: { zh: "反向目标缺口", en: "Backward Target Gaps" },
  noPrimsYet: { zh: "尚未记录原子能力原语。", en: "No atomic primitives recorded yet." },
  noGapsYet: { zh: "尚未声明目标缺口。", en: "No target gaps declared yet." },
  intentsTitle: { zh: "蜂群共享意图队列（Intents）", en: "Shared Blackboard Intents" },
  noIntentsYet: { zh: "黑板暂无意图。", en: "No intents on blackboard." },
  modelsTitle: { zh: "业务建模、安全不变量、假设与结晶工具", en: "Business Models, Invariants, Hypotheses & Tools" },
  deadEndsTitle: { zh: "已证伪死胡同（DeadEnds）", en: "Recorded Dead Ends" },

  // Attack Graph
  graphTitle: { zh: "因果攻击与认知图谱", en: "Causal Attack & Cognition Graph" },
  graphEmpty: {
    zh: "图谱暂无节点 — 目标、业务模型、原语、缺口与漏洞出现后会自动绘制关联链路。",
    en: "No graph nodes yet — targets, business models, primitives, gaps, and findings appear here live.",
  },
  graphFit: { zh: "重置视图", en: "Reset" },
  graphClickHint: {
    zh: "滚轮缩放 · 拖拽平移 · 点击节点高亮上下游因果链路",
    en: "Scroll to zoom · Drag to pan · Click a node to highlight causal chain",
  },
  graphInspector: { zh: "节点遥测详情", en: "Node Telemetry" },
  graphUpstream: { zh: "上游因果（入边）", en: "Upstream Causes" },
  graphDownstream: { zh: "下游影响（出边）", en: "Downstream Effects" },

  // Findings Tab
  findingsTitle: { zh: "漏洞发现与可复现 PoC 实验室（真值门禁 #2）", en: "Findings & Reproducible PoC Lab (Truth Gate #2)" },
  exportReportPreview: { zh: "导出报告预览", en: "Exported Report Preview" },
  noFindingsYet: {
    zh: "暂无候选或已验证漏洞。Agent 提交含 VerificationSpec 的漏洞后会自动触发独立验证器复现。",
    en: "No candidate or verified findings yet. Proposals with VerificationSpec trigger Independent Verification automatically.",
  },
  independentVerify: { zh: "↻ 独立复现验证", en: "↻ Verify" },
  signFinding: { zh: "✓ 签发确认", en: "✓ Sign" },
  rejectFinding: { zh: "✕ 驳回", en: "✕ Reject" },
  publishToPalace: { zh: "✦ 沉淀至思维宫殿", en: "✦ Publish to Palace" },
  publishedToPalace: { zh: "已发布至思维宫殿", en: "Published to Mind Palace" },
  verReceipts: { zh: "独立验证回执：", en: "Independent Verification Receipts:" },

  // Approvals & Policy Tab
  approvalsTitle: { zh: "待审批风险门禁（Risk Gate #1）", en: "Pending Risk Gate #1 Approvals" },
  noPendingApprovals: { zh: "当前无待审批操作，所有风险门禁畅通。", en: "No pending risk approvals — all clear." },
  approveOnce: { zh: "单次放行", en: "Approve Once" },
  approvePattern: { zh: "同类模式放行", en: "Approve Pattern" },
  denyAction: { zh: "拒绝", en: "Deny" },
  riskGateBanner: { zh: "风险门禁 #1：待审批操作", en: "Risk Gate #1: paused action(s)" },
  reviewApprove: { zh: "立即审核 →", en: "Review & Approve →" },
  targetsManagerTitle: { zh: "动态管理授权目标范围", en: "Dynamic Authorized Target Scope" },
  policyEditorTitle: { zh: "边界风险策略编辑器", en: "Boundary Risk Policy Editor" },
  savePolicy: { zh: "保存策略更新", en: "Save Policy" },
  policySaved: { zh: "边界策略已更新", en: "Boundary policy updated" },
  targetAdded: { zh: "目标范围已更新", en: "Target scope updated" },
  approvedPatterns: { zh: "已放行白名单模式", en: "Approved Patterns" },
  activeBans: { zh: "硬禁令（运行时拒绝这些路径的所有出站请求）", en: "Hard bans (the runtime refuses every request)" },
  noActiveBans: { zh: "暂无硬禁令", en: "No active bans" },
  liftBan: { zh: "解除", en: "Lift" },
  addBan: { zh: "添加禁令", en: "Add ban" },
  banHelp: {
    zh: "路径以 / 开头：/a/b 同时覆盖 /a/b/…，/admin* 禁止整个前缀。在对话里写“不要碰 /a/b”也会自动登记（只认两级及以上的路径，/api 这种单级范围请在这里手动添加）。禁令对 Verifier 验证重放和手工重放同样生效。",
    en: "Paths start with /: /a/b also covers /a/b/…, /admin* bans a whole prefix. Writing “do not touch /a/b” in chat registers one automatically (chat bans need at least two path segments; add a single-segment scope such as /api here yourself). Bans also apply to Verifier replays and manual replays.",
  },
  banAdded: { zh: "硬禁令已登记", en: "Hard ban registered" },
  banLifted: { zh: "硬禁令已解除", en: "Hard ban lifted" },

  // Artifact Drawer
  drawerTitle: { zh: "不可变证据检视器", en: "Immutable Artifact Inspector" },
  drawerWide: { zh: "宽屏", en: "Wide" },
  drawerNarrow: { zh: "标准", en: "Normal" },
  copyCurl: { zh: "复制 cURL", en: "Copy cURL" },
  tabResponse: { zh: "响应 Response", en: "Response" },
  tabRequest: { zh: "请求 Request", en: "Request" },
  tabRepeater: { zh: "改包重放 Repeater", en: "Repeater" },
  tabRawJson: { zh: "原始 JSON", en: "Raw JSON" },
  setCookiesLabel: { zh: "完整 Set-Cookie 列表", en: "Preserved Set-Cookie Headers" },
  headersLabel: { zh: "请求 / 响应头", en: "Headers" },
  respHeadersLabel: { zh: "响应头 Response Headers", en: "Response Headers" },
  reqHeadersLabel: { zh: "请求头 Request Headers", en: "Request Headers" },
  bodyLabel: { zh: "报文体 Body", en: "Body" },
  sendReplay: { zh: "▶ 发送重放请求", en: "▶ Send Replay" },
  replaying: { zh: "发送中…", en: "Sending…" },
  followRedirects: { zh: "跟随重定向", en: "Follow Redirects" },
  openNewArtifact: { zh: "打开新证据 →", en: "Open New Artifact →" },
  loadingPlatform: { zh: "正在同步本地安全指挥台状态…", en: "Syncing tactical console state…" },
  filterCasesPlaceholder: { zh: "搜索案件 ID、目标或描述…", en: "Search case ID, target, or objective…" },
  deleteCaseConfirm: { zh: "确认永久删除该案件及其全部证据账本？", en: "Permanently delete this Case and all its ledger artifacts?" },
  caseDeleted: { zh: "案件已删除", en: "Case deleted" },
  testConnBtn: { zh: "⚡ 测试连通性", en: "⚡ Test Connection" },
  testingConn: { zh: "测试中…", en: "Testing…" },
  connSuccess: { zh: "连接正常", en: "Connected" },
  connFailed: { zh: "连接失败", en: "Failed" },
  priorityLabel: { zh: "优先级", en: "Priority" },
  colTime: { zh: "时间", en: "Time" },
  credVaultTitle: { zh: "多角色认证凭证库（workspace/auth_profiles.json）", en: "Multi-Role Auth Credential Vault (auth_profiles.json)" },
  credVaultHint: {
    zh: "维护 SRC 测试用的多角色会话（如 user_a / user_b / admin 的 Cookie 或 Authorization 头），保存后自动同步注入给 Lead 与全部 Swarm Worker 用于越权/IDOR 差分测试。",
    en: "Store multi-role cookies or Authorization headers (e.g. user_a / user_b / admin). Saved profiles are automatically injected into Lead & Swarm Workers for IDOR/authz differential testing.",
  },
  credRolePlaceholder: { zh: "角色名（如 user_a / admin）", en: "Role (e.g. user_a / admin)" },
  credHeaderPlaceholder: { zh: "Header 值（如 session=abc... 或 Bearer eyJ...）", en: "Header value (e.g. session=abc... or Bearer eyJ...)" },
  credSaved: { zh: "凭证库已保存并同步至工作区", en: "Auth profiles saved to workspace" },
  goConfigureProvider: { zh: "前往系统配置添加 LLM 模型 →", en: "Configure LLM Provider →" },

  // Asset Programs (Two-Tier Asset -> Cases + Shared Cognition)
  statPrograms: { zh: "资产项目数", en: "Asset Programs" },
  openNewProgram: { zh: "+ 新建资产项目", en: "+ New Asset Program" },
  createProgramTitle: {
    zh: "新建资产 / 厂商目标项目（统一维护 Scope、OSINT 台账与跨 Case 共享认知）",
    en: "Create Asset / Vendor Program (Unified Scope, OSINT & Cross-Case Cognition)",
  },
  programIdOptional: { zh: "资产标识 ID（可选，如 lixiang）", en: "Program ID (optional, e.g. lixiang)" },
  programNameLabel: { zh: "资产 / 厂商名称（如：理想汽车 SRC）", en: "Asset / Vendor Name (e.g. Li Auto SRC)" },
  programDescLabel: { zh: "项目说明 / 测绘备注（可选）", en: "Program Notes / Bounty Rules (optional)" },
  createAndOpenProgram: { zh: "创建资产项目并进入 →", en: "Create Asset Program & Enter →" },
  spawnCaseBtn: { zh: "+ 新建专项 Case", en: "+ New Case" },
  spawnCaseUnderProgram: { zh: "在此资产下新建专项 Case", en: "Open Focused Case Under This Asset" },
  spawnCaseFromAsset: { zh: "⚡ 建专项 Case", en: "⚡ Open Case" },
  focusTargetsLabel: {
    zh: "本 Case 聚焦目标（勾选本次重点测试的子域名/入口；父资产其余 Scope 仍自动授权用于 SSO/API 联调）",
    en: "Case Focus Targets (tick targets to prioritize; broader Asset Scope remains authorized for SSO/API)",
  },
  extraSubTargetLabel: {
    zh: "或直接输入新子域 / URL 纳入本资产并作为聚焦目标（可选）",
    en: "Or add a new subdomain / URL to Asset Scope & focus on it (optional)",
  },
  progTabCases: { zh: "下属专项案件", en: "Mounted Cases" },
  progTabScope: { zh: "资产范围与 OSINT 台账", en: "Scope & OSINT Assets" },
  progTabCognition: { zh: "同资产共享认知与漏洞", en: "Shared Cognition & Findings" },
  progTabVault: { zh: "共享凭证与情报板", en: "Shared Auth & Recon" },
  sharedCognitionTitle: {
    zh: "同资产跨 Case 共享认知库（自动同步业务模型 · 安全不变量 · 攻击原语 · 死胡同）",
    en: "Shared Asset Cognition (Cross-Case Models · Invariants · Primitives · DeadEnds)",
  },
  backToDashboard: { zh: "返回总览", en: "Dashboard" },
  backToProgram: { zh: "所属资产", en: "Asset" },
  colFocus: { zh: "聚焦目标", en: "Focus Target(s)" },
  deleteProgramConfirm: {
    zh: "确认删除该资产项目及其下属全部 Case 账本？此操作不可恢复。",
    en: "Permanently delete this Asset Program and all its mounted Cases?",
  },
  moveProgramLabel: { zh: "归属资产：", en: "Asset:" },

  // Mind Palace Page
  palaceTitle: { zh: "思维宫殿 — 可复用漏洞机理卡片", en: "Mind Palace — Reusable Mechanism Cards" },
  palaceSearchPlaceholder: { zh: "搜索机理、不变量、标签…", en: "Search mechanisms, invariants, tags…" },
  palaceNewCard: { zh: "+ 发布新机理卡片", en: "+ Publish Card" },
  palaceRevoke: { zh: "撤销", en: "Revoke" },
  palaceEmpty: {
    zh: "暂无已发布机理卡片。沉淀到思维宫殿的知识严格作为跨案件先验，永不污染当前案件证据。",
    en: "No published EpisodicCards yet. Mind Palace entries remain strictly isolated as cross-Case priors.",
  },
  mpTitle: { zh: "卡片标题", en: "Title" },
  mpClass: { zh: "漏洞类别", en: "Finding Class" },
  mpMechanism: { zh: "漏洞机理", en: "Mechanism" },
  mpInvariant: { zh: "安全不变量模式", en: "Invariant Pattern" },
  mpHint: { zh: "验证提示", en: "Verification Hint" },
  mpTags: { zh: "标签（逗号分隔）", en: "Tags (comma-separated)" },
  colCard: { zh: "机理卡片", en: "Card" },
  colTags: { zh: "标签", en: "Tags" },

  // Settings Page
  providersTitle: { zh: "原生多模型 LLM 配置", en: "Native Multi-Model LLM Providers" },
  quickPresets: { zh: "快捷预设填充：", en: "Quick Presets:" },
  mcpTitle: { zh: "外部 MCP 工具桥接", en: "External MCP Tool Bridges" },
  saveProvider: { zh: "保存模型配置", en: "Save Provider Profile" },
  updateProvider: { zh: "更新配置", en: "Update Provider" },
  connectMcp: { zh: "连接 MCP 服务", en: "Connect MCP Server" },
  colName: { zh: "名称", en: "Name" },
  colProviderEndpoint: { zh: "模型提供商 / 接口", en: "Provider & Endpoint" },
  colModelsTier: { zh: "强 / 快模型", en: "Models (T2 / T1)" },
  colKind: { zh: "协议", en: "Kind" },
  colEndpoint: { zh: "接口地址", en: "Endpoint" },
  colApiKey: { zh: "密钥（脱敏）", en: "API Key" },
  colStrongModel: { zh: "强模型 (Tier 2)", en: "Strong Model (Tier 2)" },
  colFastModel: { zh: "快模型 (Tier 1)", en: "Fast Model (Tier 1)" },
  provNameLabel: { zh: "模型提供商名称", en: "Provider Label" },
  provKindLabel: { zh: "接口协议", en: "API Protocol" },
  provBaseUrlLabel: { zh: "Base URL 接口地址", en: "Base URL" },
  provApiKeyLabel: { zh: "API Key（本地 0o600 加密存储）", en: "API Key (0o600)" },
  provKeepKeyPlaceholder: { zh: "留空则保留现有密钥", en: "Leave blank to keep existing key" },
  provStrongModelLabel: { zh: "Tier 2 强模型（首席 / 战略家）", en: "Tier 2 Strong Model (Lead / Strategist)" },
  provFastModelLabel: { zh: "Tier 1 快模型（蜂群并发探索）", en: "Tier 1 Fast Model (Swarm Breadth)" },
  provWebIntelLabel: { zh: "Web 漏洞情报搜索后端（可选）", en: "Web Intel Search Backend (Optional)" },
  provWebIntelNone: { zh: "不启用（使用免 Key OSV / GHSA / NVD）", en: "Off (use key-free OSV / GHSA / NVD)" },
  provWebIntelXai: { zh: "xAI Responses (web_search / x_search)", en: "xAI Responses (web_search / x_search)" },
  provWebIntelOpenai: { zh: "OpenAI Responses (web_search)", en: "OpenAI Responses (web_search)" },
  colServer: { zh: "服务名", en: "Server" },
  colCommand: { zh: "启动命令", en: "Command" },
  colArgs: { zh: "参数", en: "Args" },
  mcpServerNameLabel: { zh: "服务名称", en: "Server Name" },
  mcpCommandLabel: { zh: "启动命令", en: "Command" },
  mcpArgsLabel: { zh: "启动参数（空格分隔）", en: "Arguments (space-separated)" },
  mcpServersUnit: { zh: "个服务", en: "servers" },
  mcpToolsUnit: { zh: "个工具", en: "tools" },
  webIntelEnabledLabel: { zh: "启用 Web 漏洞情报检索（web_search / web_fetch）", en: "Enable web vulnerability intel (`web_search` / `web_fetch`)" },
  webIntelShowDetails: { zh: "情报策略详情", en: "Intel policy details" },
  webIntelHideDetails: { zh: "收起详情", en: "Hide details" },
  webIntelHint: { zh: "默认关闭。检索与抓取参数严禁携带目标域名 / IP / 组织名 / 凭据（携带即拒绝并记账）；外部情报仅为参考资料，漏洞结论必须来自靶标实测证据。", en: "Off by default. Search and fetch arguments must never carry target domains / IPs / organization names / credentials (such calls are refused and recorded); external intel is reference material only, a finding needs target-measured evidence." },
  webIntelAllowedDomainsLabel: { zh: "搜索结果域名白名单（空=不限；域名含子域）", en: "Search result allowlist (empty = any; a domain covers subdomains)" },
  webIntelExcludedDomainsLabel: { zh: "搜索结果域名黑名单", en: "Search result blocklist" },
  webIntelFetchHostsLabel: { zh: "web_fetch 可读主机白名单（精确主机或 *.domain）", en: "web_fetch allowed hosts (exact host or *.domain)" },
  webIntelSearchModelLabel: { zh: "搜索侧模型覆盖（留空用 Provider 默认）", en: "Search model override (blank = provider default)" },
  webIntelMaxSearchesLabel: { zh: "每 Case 搜索上限", en: "Max searches per Case" },
  webIntelMaxFetchesLabel: { zh: "每 Case 抓取上限", en: "Max fetches per Case" },
  webIntelXSearchLabel: { zh: "同时挂载 x_search（按抓取计费，无域名过滤）", en: "Also mount x_search (billed per fetched post, no domain filtering)" },
  webIntelExecAfterLabel: { zh: "风险接受：摄入情报后仍允许宿主机脚本执行", en: "Risk acceptance: keep host-side script execution after intel ingestion" },
  webIntelAutoWriteLabel: { zh: "风险接受：摄入情报后写操作保持自动", en: "Risk acceptance: keep writes on auto after intel ingestion" },
  webIntelSaveAsProgramDefault: { zh: "同时保存为该项目默认策略（之后新建的 Case 继承）", en: "Also save as this program's default (new Cases inherit it)" },
} as const;

export type I18nKey = keyof typeof DICT;

export function t(lang: Lang, key: I18nKey): string {
  return DICT[key][lang];
}
