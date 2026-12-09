"""Panels ⓪–④: overview, case, mission, scope, cognition."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from flowlib import Flow  # noqa: E402,F401

X0, PW = 20, 1360
ONLY = set()


def want(no):
    return not ONLY or no in ONLY


# ===========================================================================
# ⓪ overview
# ===========================================================================


def p_overview(fl, y):
    if not want("0"):
        return y
    h = 338
    fl.panel(X0, y, PW, h, "⓪", "总览：一次任务从头到尾", "编号 = 下面各分区的编号", "case")
    by = y + 104
    oy = by + 126
    xs = [56, 254, 452, 650, 848, 1046]
    cw, ch = 172, 62
    row1 = [
        ("① 建案", "CaseOpened → Active", "case"),
        ("② 任务运行", "MissionStarted", "case"),
        ("③④ 范围与认知", "资产·假设·缺口·原语", "cog"),
        ("⑤ 意图队列", "8 态 · 含 HoldDeferred", "intent"),
        ("⑥ 尝试循环", "领取 → 调用工具 → 结算", "intent"),
        ("⑦ Risk Gate #1", "Auto / Approve / Deny", "gate"),
    ]
    row2 = [
        ("⑧ 证据账本", "端点信号 · 5-D 深度", "exec"),
        ("⑨ 结算裁定", "5 种裁定 → 意图落点", "intent"),
        ("⑩ 发现 Candidate", "Finding / 实例", "truth"),
        ("⑪ 验证 → 签署", "验证 · 策展 · 签署", "truth"),
        ("报告", "支持 verified_only 过滤", "ext"),
        ("⑫ ⑬ 护栏与记忆", "StallGuard · Mind Palace", "scope"),
    ]
    n1 = [fl.node(f"ov{i + 1}", xs[i], by, cw, ch, name, [sub], layer=layer) for i, (name, sub, layer) in enumerate(row1)]
    n2 = [fl.node(f"ov{7 + i}", xs[5 - i], oy, cw, ch, name, [sub], layer=layer) for i, (name, sub, layer) in enumerate(row2)]
    for a, b in zip(n1, n1[1:]):
        fl.edge(a.id, b.id, cls="agent")
    fl.edge(n1[5].id, n2[0].id, cls="agent")
    for a, b in zip(n2, n2[1:]):
        fl.edge(a.id, b.id, cls="agent")
    g0 = by + ch
    fl.edge("ov9", "ov5", frm="t", to="b", ft=0.5, tt=0.5, cls="agent", via=[(xs[3] + cw / 2, g0 + 18)],
            lpos=((xs[3] + cw / 2 + xs[4] + cw / 2) / 2, g0 + 13), label="重试 / 升级 T2 重排")
    fl.edge("ov8", "ov4", frm="t", to="b", ft=0.15, tt=0.85, cls="kernel", via=[(xs[4] + 0.15 * cw, g0 + 40), (xs[3] + 0.85 * cw, g0 + 40)],
            lpos=((xs[3] + 0.85 * cw + xs[4] + 0.15 * cw) / 2, g0 + 56), label="原语 / 线索 → 合成意图")
    op = fl.node("ovop", 1258, by, 112, oy + ch - by, "操作员", ["审批 · 禁令", "签署 · 驳回", "暂停 / 重开"], layer="ext")
    fl.edge(op.id, "ov6", frm="l", to="r", ft=0.165, tt=0.5, cls="op")
    fl.edge(op.id, "ov7", frm="l", to="r", ft=0.835, tt=0.5, cls="op")
    fl.edge(op.id, "ov1", frm="t", to="t", ft=0.5, tt=0.5, cls="op", via=[(1258 + 56, y + 68), (xs[0] + cw / 2, y + 68)],
            lpos=((1258 + 56 + xs[0] + cw / 2) / 2, y + 62), label="暂停 / 停止 / 重开（仅操作员）")
    ly = oy + ch + 30
    fl.text(56, ly, "实线绿 = 由某个角色写入账本", color="#34d399", fs=10)
    fl.text(330, ly, "虚线紫 = 内核折叠时自动派生（0 token）", color="#a78bfa", fs=10)
    fl.text(662, ly, "黄 = 仅操作员可触发", color="#fbbf24", fs=10)
    fl.text(858, ly, "虚线红 = 拒绝 / 失败 / 剪枝", color="#fb7185", fs=10)
    fl.text(1062, ly, "橙 = 运行时 / 看门狗 / 租约时钟", color="#fb923c", fs=10)
    return y + h + 20


# ===========================================================================
# ① case lifecycle
# ===========================================================================


def p_case(fl, y):
    if not want("1"):
        return y
    T = y + 96
    h = 500
    fl.panel(X0, y, PW, h, "①", "案例生命周期 CaseOperationalState", "事件：CaseOpened / CasePaused / CaseResumed / CaseStopped / CaseReopened", "case")
    st = fl.node("c_init", 56, T + 20, 28, 28, "", kind="start", layer="case")
    act = fl.node("c_active", 176, T, 170, 68, "Active", ["运行中"])
    pau = fl.node("c_paused", 430, T, 170, 68, "Paused", ["已暂停"])
    sto = fl.node("c_stopped", 430, T + 120, 170, 68, "Stopped", ["终态，可重开"], kind="terminal")
    fl.edge(st.id, act.id, label="CaseOpened\n(Operator)", cls="op", lpos=(130, T + 4))
    fl.edge(act.id, pau.id, label="CasePaused\n(Operator)", cls="op", lpos=(388, T + 20))
    fl.edge(pau.id, act.id, frm="t", to="t", ft=0.7, tt=0.7, cls="op", via=[(549, T - 22), (295, T - 22)],
            label="CaseResumed（要求当前为 Paused；仅 Operator）", lpos=(422, T - 28))
    fl.edge(pau.id, sto.id, label="CaseStopped", cls="op", lpos=(508, T + 100), lanchor="start")
    fl.edge(act.id, sto.id, frm="b", to="l", ft=0.75, tt=0.5, cls="op", via=[(304, T + 154)],
            label="CaseStopped（实时仅 Operator）", lpos=(424, T + 172), lanchor="end")
    fl.edge(sto.id, act.id, frm="b", to="b", ft=0.5, tt=0.2, cls="op", via=[(515, T + 224), (210, T + 224)],
            label="CaseReopened（要求当前为 Stopped；仅 Operator）", lpos=(362, T + 240))
    fl.cluster(680, T - 8, 660, 284, "派生执行阶段 CaseExecutionPhase（只读：每次投影时自上而下取第一条命中）", "#a78bfa", "6,4")
    row_a = [("Active", "有活可干"), ("Stalled", "熔断挂起"), ("BlockedOn…", "等前置条件"), ("NeedsOp…", "待人工复核")]
    row_b = [("Completed", "覆盖闸门满足"), ("Paused", "同名映射"), ("Stopped", "同名映射")]
    for i, (n, s) in enumerate(row_a):
        fl.node(f"ph{i}", 700 + i * 158, T + 26, 146, 50, n, [s], layer="scope", fs=11.5, sub_fs=9.5)
    for i, (n, s) in enumerate(row_b):
        fl.node(f"ph{4 + i}", 700 + i * 212, T + 92, 200, 50, n, [s], layer="scope", fs=11.5, sub_fs=9.5)
    fl.note(706, T + 156, [
        "1. 有 parked_by_guard 的意图 → Stalled",
        "2. 有 Claimed / 可领取 Open 意图 → Active",
        "3. 有普通挂起 / DAG 阻塞的 Open / 待审批 → BlockedOnPrerequisites",
        "4. 有已结算意图，且覆盖闸门全部满足 → Completed",
        "5. 有已结算或无裁定耗尽的意图，且有完成闸门批注 → NeedsOperatorReview",
        "6. 无已结算意图，且有 Open 的 Gap → BlockedOnPrerequisites",
        "7. 其余 → Active；Paused / Stopped 直接映射为同名阶段",
    ], color="#aebdd0", fs=9.8)
    fl.edge(sto.id, (676, T + 154), frm="r", to="l", cls="kernel", label="投影", lpos=(638, T + 148))
    fl.note(56, T + 284, [
        "• CaseOpened 只能是第一条事件；Stopped 之后只放行 Operator 管理类事件与 ProgramLinked",
        "• CasePaused 实时要求当前为 Active（#14）；control pause 对已 Paused 案例直接幂等返回",
        "• Paused 可直接 CaseStopped；CaseResumed 要求 Paused；CaseReopened 要求 Stopped",
        "• CaseStopped 实时写入仅允许 Operator（#13；冷重放兼容历史记录）",
    ], color="#94a3b8", fs=10, title="内核折叠里的守卫", bar="#22d3ee")
    fl.note(690, T + 284, [
        "• pause：中断代理连接并追加 CasePaused（已 Paused 幂等返回）；Worker 睡眠保租约，Lead 让出",
        "• Stopped 阻断全部运行时出网与发现级 / 实例级 Verifier 回放（#2，记 CaseNotRunnable）",
        "• control stop（#9）：① 先停 MissionHandle → ② 落盘 CaseStopped → ③ 再拆审批/浏览器/代理/容器",
        "• mission/stop：只停任务句柄并拆资源，案例仍为 Active",
        "• start mission（#10）：对 Paused / Stopped 自动追加 CaseResumed / CaseReopened（失败返回 409）",
    ], color="#94a3b8", fs=10, title="服务端控制面（control_case / start_mission）", bar="#fbbf24")
    return y + h + 20


# ===========================================================================
# ② mission run
# ===========================================================================


def p_mission(fl, y):
    if not want("2"):
        return y
    T = y + 96
    h = 512
    fl.panel(X0, y, PW, h, "②", "任务运行 MissionHandle（进程内存，没有状态枚举）", "账本里只留一条 MissionStarted", "case")
    fl.cluster(40, T - 12, 620, 286, "任务句柄：一个案例同一时刻只有一个", "#22d3ee", "4,4")
    idle = fl.node("m_idle", 130, T + 22, 170, 56, "未运行", ["服务重启后停在这里"])
    starting = fl.node("m_starting", 420, T + 22, 170, 56, "启动中", ["starting_cases 互斥"])
    running = fl.node("m_running", 420, T + 142, 170, 56, "运行中", ["GraphReactor"])
    stopping = fl.node("m_stopping", 130, T + 142, 170, 56, "停止中", ["优雅窗口 ≤ 3 s"])
    fl.edge(idle.id, starting.id, label="POST mission/start", cls="op", lpos=(360, T + 14))
    fl.edge(starting.id, running.id, label="MissionStarted 写入账本\n（Stopped 案例跳过）", cls="runtime", lpos=(514, T + 104), lanchor="start")
    fl.edge(running.id, stopping.id, label="stop · 重启\n被新任务顶替", cls="runtime", lpos=(360, T + 136))
    fl.edge(stopping.id, idle.id, label="清理完成", cls="runtime", lpos=(206, T + 114), lanchor="end")
    fl.edge(running.id, idle.id, frm="b", to="l", ft=0.3, tt=0.5, cls="kernel", via=[(471, T + 240), (70, T + 240), (70, T + 50)],
            lpos=(270, T + 256), label="进程重启：句柄丢失，不自动续跑")
    fl.cluster(690, T - 12, 650, 418, "反应器触发边（每个节点：空闲 → 忙 → 空闲）", "#22d3ee", "4,4")
    fl.note(706, T + 14, [
        "E0  种子 / 卫生：黑板为空或源未覆盖 → 播种 Explore 意图、队列卫生剪枝",
        "E2  Worker 认领：有空闲 Worker 且护栏放行 → CAS 认领 → ⑥",
        "E3  Verifier：有当前规约待验证的发现（≤ 4 并发）→ ⑪",
        "E4  紧急微策展：NeedsRepair 待修 / 候选洪泛 / 同源冲突 → ⑪",
        "E1  Lead 唤醒：阻塞或突破签名变化、恢复令牌（冷却 1.6 s）",
        "E5  Strategist：里程碑 ReconFanout · CapabilityOrInternalAssetUnlock · ModuleBatchDrained，或信息匮乏 → ④⑤",
        "E6  自动策展：全部角色空闲（每次任务 ≤ 6 轮）→ ⑪",
        "E7  跨案例投影：语义增量，3 s 去抖 → ⑬",
        "E8  完成闸门：队列 / 验证 / 审批排空 → 补扫 · 证伪评审 · 标记完成 · 提示人工复核 → ①",
    ], color="#aebdd0", fs=9.8)
    fl.note(706, T + 164, [
        "节流：Worker 认领失败退避 2 s；LLM 退避 2 / 5 / 12 / 30 s；Strategist 冷却与出错退避",
        "一次性闩锁（每轮任务）：元认知转向、完成公告、证伪评审轮数；游标写在 logs/graph_cursors.json",
        "MissionMode：Autonomous（默认，全开）· Directed（无 E0 种子、无自主扩张）· Solo（无 Worker / Strategist）",
    ], color="#94a3b8", fs=9.8)
    fl.note(706, T + 214, [
        "E8 完成闸门按序判（CompletionGateDecision）：",
        "  ① MaterializeAnomalyLeads 落地未决线索 → ② SeedCoverageSweep 覆盖补扫（int-completion-sweep-*）",
        "  → ③ RunFalsificationCritic 证伪评审（抽查 Narrowed / Opaque / GateBlocked）",
        "  → MarkCompleted（写批注 sys-completion-gate-settled）",
        "  或 MarkPartialConvergence（写 sys-completion-gate-partial）；评审拿不准写 sys-critic-inconclusive",
        "  这几条批注直接决定 ① 的派生阶段落在 Completed 还是 NeedsOperatorReview",
        "操作员发给反应器的命令 GraphCommand：",
        "  SendChat · DispatchUnrecorded · Steer · NotifyResumed · VerifyFinding · DispatchCurator · Stop",
        "触发判定：LeadWakeupDecision = WaitCooldown / Fire",
        "  StrategistDecision = IdleAdvanceRev（无新可规划，只推进游标）/ WaitCooldown / FireNow",
        "节点回空闲 = 任务带 GraphTaskOutcome 结束：",
        "  Lead / Worker / Strategist / Verifier / Curator / Critic / EstateProjected",
        "策展任务进度 CuratorJobStatus 是进程内进度（running + 自由文本 phase），不进账本",
    ], color="#94a3b8", fs=9.8)
    return y + h + 20


# ===========================================================================
# ③ scope / asset / deny rule / intel taint
# ===========================================================================


def p_scope(fl, y):
    if not want("3"):
        return y
    T = y + 96
    h = 608
    fl.panel(X0, y, PW, h, "③", "范围、资产、禁令、聊天暂挂与 System-1", "事件：AssetDiscovered / AssetDecisionRecorded / TargetsUpdated / PolicyUpdated / PendingChatHold* / IntelTaintPropagated", "scope")
    fl.cluster(40, T - 12, 540, 350, "资产 DiscoveredAsset（Pending / Promoted / Rejected）", "#a78bfa", "4,4")
    st = fl.node("a_init", 56, T + 126, 28, 28, "", kind="start", layer="scope")
    dec = fl.node("a_dec", 112, T + 102, 120, 76, "自动判定", kind="decision", layer="scope", fs=11.5)
    pro = fl.node("a_pro", 330, T + 16, 162, 56, "Promoted", ["已提升 · 加入 targets"])
    pen = fl.node("a_pen", 330, T + 112, 162, 56, "Pending", ["待操作员确认"])
    rej = fl.node("a_rej", 330, T + 208, 162, 56, "Rejected", ["已拒绝 · 记入抑制集"], kind="terminal")
    fl.edge(st.id, dec.id, cls="runtime")
    fl.edge((202, T + 121), pro.id, frm="t", to="l", via=[(202, T + 44)], src="a_dec", label="通配覆盖，或\n高置信自动提升", cls="kernel", lpos=(266, T + 26))
    fl.edge((232, T + 140), pen.id, frm="r", to="l", label="其余", cls="kernel", lpos=(281, T + 134))
    fl.edge((202, T + 159), rej.id, frm="b", to="l", via=[(202, T + 236)], cls="block", src="a_dec", label="命中通配排除列表", lpos=(194, T + 204), lanchor="end")
    fl.edge(pen.id, pro.id, label="approve（Operator）", cls="op", ft=0.25, tt=0.25, lpos=(382, T + 98), lanchor="start")
    fl.edge(pen.id, rej.id, label="reject（Operator）", cls="op", ft=0.25, tt=0.25, lpos=(382, T + 194), lanchor="start")
    fl.edge(pro.id, rej.id, frm="r", to="r", ft=0.5, tt=0.5, cls="op", via=[(516, T + 44), (516, T + 236)], arrow=False, nocheck=True)
    fl.text(522, T + 134, "无状态", color="#fbbf24", fs=9.5)
    fl.text(522, T + 148, "守卫", color="#fbbf24", fs=9.5)
    fl.note(56, T + 276, [
        "无状态守卫：已提升 / 已拒绝的资产可被操作员反复改判",
        "reject 会把目标移出 targets，除非它是最后一个目标；目标键进入抑制集，后台同步不会再悄悄导回",
        "TargetsUpdated 只允许 Operator 增删目标",
        "FocusTargetsUpdated 允许 Operator / Lead，但只能在范围内收窄",
    ], color="#94a3b8", fs=9.6)
    fl.cluster(600, T - 12, 290, 338, "禁令 DenyRule", "#fb7185", "4,4")
    on = fl.node("d_on", 622, T + 60, 104, 52, "生效 active", layer="gate", fs=11.5)
    off = fl.node("d_off", 766, T + 60, 104, 52, "已解除", ["active = false"], layer="ext", fs=11.5, sub_fs=9.5)
    fl.edge(on.id, off.id, label="解除", cls="op", lpos=(746, T + 54))
    fl.loop("d_on", "t", "再次封禁 = 新增一条规则", "op", extent=26, ft=0.3)
    fl.note(616, T + 136, [
        "来源：api（控制台）或 chat（从操作员消息解析）",
        "对每个角色生效，先于范围与风险等级；",
        "Verifier 回放、操作员重放器同样受约束",
        "命中 → Risk Gate #1 直接 Denied（⑦）",
        "被禁端点：不算已探测，也不进待办（⑧）",
    ], color="#94a3b8", fs=9.8)
    fl.cluster(910, T - 12, 430, 338, "情报污染（#90 / #94）", "#a78bfa", "4,4")
    clean = fl.node("t_clean", 934, T + 74, 130, 52, "未污染", layer="scope")
    tainted = fl.node("t_tainted", 1130, T + 74, 186, 52, "已污染", ["案例级，不可逆"], kind="terminal", layer="scope")
    fl.edge(clean.id, tainted.id, frm="t", to="t", ft=0.5, tt=0.5, cls="runtime", via=[(999, T + 38), (1223, T + 38)],
            label="web_search / web_fetch 成功，或 IntelTaintPropagated", lpos=(1111, T + 32))
    fl.note(926, T + 152, [
        "IntelTaintPropagated：fs_read 读到被污染意图的产物",
        "或外部情报工件。后果（仅对被污染的 actor / intent）：",
        "• NetworkWrite / CredentialUse：Auto → Approve",
        "  除非策略放行，或污染后批准过该模式",
        "• shell_exec / 结晶工具：可联网沙箱里被拒",
        "• Worker 只按 intent 计污染，换新意图即干净",
        "• 配额：每次成功的搜索 / 抓取 +1，",
        "  达到策略上限后拒绝（上游已计费的失败搜索也算一次）",
        "• 白名单：搜索引用过的 URL 才允许 web_fetch；",
        "  重定向派生的 URL 不能再授予下一跳",
    ], color="#94a3b8", fs=9.8)
    fl.cluster(40, T + 352, 740, 146, "聊天暂挂 PendingChatHold 与拒绝分类 DenialKind（v4.2）", "#fb7185", "4,4")
    pch_on = fl.node("pch_on", 58, T + 378, 196, 50, "PendingChatHold", ["PendingChatHoldUpserted"], layer="gate", fs=11, sub_fs=8.8)
    pch_ban = fl.node("pch_ban", 326, T + 378, 206, 50, "永久禁令 DenyRule", ["PendingChatHoldConfirmed"], layer="gate", fs=11, sub_fs=8.8)
    pch_rel = fl.node("pch_rel", 558, T + 378, 204, 50, "释放 → 重开 Open", ["PendingChatHoldReleased"], layer="intent", fs=11, sub_fs=8.8)
    fl.edge(pch_on.id, pch_ban.id, label="确认", cls="op", lpos=(290, T + 397))
    fl.edge(pch_on.id, pch_rel.id, frm="b", to="b", ft=0.5, tt=0.5, cls="runtime", via=[(156, T + 444), (660, T + 444)],
            label="REST release / Lead release_hold / C2 单路径只读自动释放", lpos=(408, T + 460))
    fl.note(58, T + 470, [
        "DenialKind（5 值）：HardDenyRule · PendingChatHold · OutOfScope · RiskGateDenied · CaseNotRunnable",
    ], color="#94a3b8", fs=9.5)
    fl.cluster(800, T + 352, 540, 146, "System-1 校准引擎（每案例 16+8=24 次预算）", "#22d3ee", "4,4")
    fl.note(818, T + 376, [
        "CalibrationTier：LogitPosterior（top_logprobs 后验 p≥0.95）",
        "  · PermutationConsensus（正反置换双盲全票一致，高风险门禁）",
        "System1HealthState：Healthy · Degraded（超时或回退超阈值，",
        "  停用低优分诊并保留高风险门禁）· Unsupported",
        "实时暴露于 GET /cases/{id} 与 /trace 的 system1_status；",
        "REST：POST /cases/{id}/holds/{hold_id}/confirm | release",
    ], color="#94a3b8", fs=9.5, lh_mult=1.35)
    return y + h + 20


# ===========================================================================
# ④ cognition objects
# ===========================================================================


def p_cog(fl, y):
    if not want("4"):
        return y
    T = y + 96
    h = 474
    fl.panel(X0, y, PW, h, "④", "认知对象：缺口 / 原语 / 版本链 / 假设 / 目标", "事件：GapUpserted · PrimitiveRecorded · PrimitiveInvalidated · HypothesisUpserted · GoalUpserted · *Upserted（版本链）· DomainFixturesUpdated", "cog")
    fl.cluster(40, T - 12, 420, 204, "缺口 Gap：缺的那项能力", "#a78bfa", "4,4")
    g_open = fl.node("g_open", 60, T + 56, 84, 50, "Open", ["缺能力"], layer="cog", fs=11.5)
    g_bridged = fl.node("g_bridged", 204, T + 56, 84, 50, "Bridged", ["有原语支撑"], layer="cog", fs=11.5, sub_fs=9.3)
    g_closed = fl.node("g_closed", 348, T + 56, 84, 50, "Closed", kind="terminal", layer="cog", fs=11.5)
    fl.edge(g_open.id, g_bridged.id, label="原语桥接", cls="kernel")
    fl.edge(g_bridged.id, g_closed.id, label="意图完成", cls="kernel")
    fl.edge(g_bridged.id, g_open.id, frm="b", to="b", ft=0.5, tt=0.5, cls="kernel", via=[(246, T + 130), (102, T + 130)],
            label="支撑原语全部失效", lpos=(180, T + 150))
    fl.note(60, T + 158, [
        "Closed 条件：填补它的意图 Completed，且裁定不是 Opaque / GateBlocked",
        "GapUpserted 可任意改写状态（内核不限方向）",
    ], color="#94a3b8", fs=9.8)
    fl.cluster(480, T - 12, 470, 204, "原语 Primitive", "#a78bfa", "4,4")
    p_rec = fl.node("p_rec", 500, T + 56, 104, 50, "已记录", ["未验证"], layer="cog", fs=11.5, sub_fs=9.5)
    p_ver = fl.node("p_ver", 676, T + 56, 116, 50, "已验证", ["verified = true"], layer="cog", fs=11.5, sub_fs=9.3)
    p_inv = fl.node("p_inv", 850, T + 56, 88, 50, "已失效", kind="terminal", layer="cog", fs=11.5)
    fl.edge(p_rec.id, p_ver.id, label="以证据重录", cls="agent")
    fl.edge(p_ver.id, p_inv.id, label="失效", cls="block")
    fl.edge(p_rec.id, p_inv.id, frm="t", to="t", ft=0.7, tt=0.5, cls="block", via=[(573, T + 32), (894, T + 32)], label="也可直接登记为失效", lpos=(733, T + 26))
    fl.note(504, T + 124, [
        "验证通过 → 唤醒 Parked（非熔断）意图 → Open（⑤）",
        "           → 解锁能力匹配的 BlockedEdge；桥接 Open 缺口",
        "           → auth_session：credential_epoch + 1（⑧）",
        "失效 → 仅由它桥接的缺口回 Open；仅由它支撑的 Open 链意图 → Pruned",
    ], color="#94a3b8", fs=9.8)
    fl.cluster(970, T - 12, 370, 204, "版本链 ProductModel / Invariant / Assumption", "#a78bfa", "4,4")
    vx = [992, 1082, 1172, 1262]
    vs = [fl.node(f"v{i}", vx[i], T + 56, 62, 50, n, layer="scope", fs=11.5) for i, n in enumerate(["v1", "v2", "…", "vN"])]
    for a, b in zip(vs, vs[1:]):
        fl.edge(a.id, b.id, label="+1", cls="agent", label_fs=9.5)
    fl.note(992, T + 124, [
        "事件 ProductModelUpserted / InvariantUpserted /",
        "AssumptionUpserted：版本严格 +1，target 不可变",
        "Invariant 须引用已有的产品模型版本，",
        "Assumption 须引用已有的不变量版本；",
        "引用旧版本 → StaleReference（只提示，不自动修复）",
    ], color="#94a3b8", fs=9.8, lh_mult=1.3)
    fl.cluster(40, T + 208, 420, 134, "假设 Hypothesis（6 态）", "#a78bfa", "4,4")
    fl.node("hyp", 64, T + 268, 372, 50, "Open · Active · Supported · Refuted · Parked · DeadEnd", ["HypothesisUpserted：任意 ↔ 任意（内核不限方向）"], layer="cog", fs=10.6, sub_fs=9.6)
    fl.loop("hyp", "t", "upsert", "agent", extent=18, ft=0.08)
    fl.cluster(480, T + 208, 340, 134, "目标 Goal（4 态）", "#a78bfa", "4,4")
    fl.node("goal", 504, T + 268, 292, 50, "Open · InProgress · Completed · Abandoned", ["GoalUpserted：任意 ↔ 任意"], layer="cog", fs=10.4, sub_fs=9.6)
    fl.loop("goal", "t", "upsert", "agent", extent=18, ft=0.08)
    fl.cluster(840, T + 208, 500, 150, "其余登记类对象", "#a78bfa", "4,4")
    fl.note(856, T + 230, [
        "AnomalyLeadRecorded：按（响应骨架，根因前缀）去重合并 → resolved",
        "BlockedEdgeUpserted：阻塞 → 能力匹配的原语验证后豁免；",
        "  处理器到达时移除 missing_contract",
        "DeadEndRecorded：按指纹登记，终态；WAF 拦截由运行时自动登记",
        "CrystallizedTool：登记（须引用已注册工件）→ 跨意图复用计数",
        "DomainFixturesUpdated：运行时从 2xx JSON 响应采集实体夹具；",
        "  verified 只升不降，tombstoned 可撤回；每个（实体类型，属主）最多 8 个活跃夹具",
        "  另采集内网目标候选与 JS 包里的匿名公共调用点",
    ], color="#94a3b8", fs=9.8)
    return y + h + 20
