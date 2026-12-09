"""Panels ⑤–⑨: intent, attempt loop, risk gate, evidence, settlement."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from flowlib import Flow  # noqa: E402,F401

X0, PW = 20, 1360
ONLY = set()


def want(no):
    return not ONLY or no in ONLY


# ===========================================================================
# ⑤ intent
# ===========================================================================


def p_intent(fl, y):
    if not want("5"):
        return y
    T = y + 112
    h = 740
    fl.panel(X0, y, PW, h, "⑤", "意图 Intent（8 态）", "事件：IntentUpserted / IntentClaimed（租约续约不写账本）", "intent")
    s = fl.node("i_init", 56, T + 26, 28, 28, "", kind="start", layer="intent")
    op = fl.node("i_open", 150, T + 6, 180, 68, "Open", ["可领取：DAG 就绪 · 在聚焦内"])
    cl = fl.node("i_claimed", 440, T + 6, 190, 68, "Claimed", ["已领取 · 租约 300 s"])
    se = fl.node("i_settle", 770, T - 14, 170, 108, "尝试结束", ["complete_intent"], kind="decision", sub_fs=9.5)
    fl.node("i_done", 1170, T + 6, 170, 68, "Completed", ["已结算"], kind="terminal")
    fl.node("i_exh", 1170, T + 130, 170, 68, "Exhausted", ["耗尽"], kind="terminal")
    fl.node("i_prn", 1170, T + 254, 170, 68, "Pruned", ["剪枝"], kind="terminal")
    fl.node("i_mrg", 1170, T + 378, 170, 68, "Merged", ["合并"], kind="terminal")
    pg = fl.node("i_pg", 150, T + 254, 180, 68, "Parked 熔断挂起", ["parked_by_guard = true"], fs=12)
    pn = fl.node("i_pn", 440, T + 254, 190, 68, "Parked 普通", ["GateBlocked"])
    hub = fl.node("i_hub", 60, T + 400, 250, 84, "upsert_intent", ["规划面"], kind="decision", fs=12)
    hd = fl.node("i_hd", 648, T + 378, 224, 68, "HoldDeferred", ["聊天暂挂 · 失焦暂缓（#7）"], fs=12, sub_fs=9.2)
    fl.node("i_srcp", 920, T + 222, 210, 132, "剪枝来源",
            ["· upsert status=pruned", "  Strategist 只能动未尝试、", "  非种子的 Open 意图",
             "· 尝试中触发硬禁令 / 确认暂挂", "· 同一意图连续 3 次 LLM 错误",
             "· 队列卫生 / 死端", "· 源原语失效的链意图"], layer="ext", fs=11, sub_fs=9.0)
    fl.node("i_srcm", 920, T + 368, 210, 88, "合并来源",
            ["· 仅 upsert status=merged", "  merged_into 须指向", "  Open / Claimed 的意图",
             "· 没有专用合并工具"], layer="ext", fs=11, sub_fs=9.0)
    # main spine
    fl.edge(s.id, op.id, cls="agent")
    fl.edge(op.id, cl.id, label="IntentClaimed\nWorker CAS 认领", cls="agent")
    fl.edge(cl.id, se.id, label="预算用尽\n主动结算 · 熔断", cls="agent")
    fl.edge(se.id, "i_done", frm="r", to="l", src="i_settle", label="ReconMapped · Broken · Narrowed", cls="agent", lpos=(1055, T + 34))
    fl.edge((898, T + 67), "i_exh", frm="b", to="l", ft=0.5, tt=0.5, via=[(898, T + 164)], src="i_settle",
            label="Opaque（非瞬时，或 attempt ≥ 2）", cls="agent", lpos=(1034, T + 158))
    fl.edge((812, T + 67), pn.id, frm="l", to="t", ft=0.5, tt=0.5, via=[(700, T + 67), (700, T + 224), (535, T + 224)], src="i_settle",
            label="GateBlocked（写入 Gap + 所需能力）", cls="agent", lpos=(617, T + 218))
    fl.edge(se.id, op.id, frm="t", to="t", ft=0.5, tt=0.3, cls="agent", via=[(855, T - 40), (204, T - 40)],
            label="Opaque 瞬时 且 attempt < 2 → 重试；T1 收尾无结算 → 升 T2 重排", lpos=(530, T - 46))
    fl.edge(cl.id, op.id, frm="t", to="t", ft=0.3, tt=0.75, cls="runtime", via=[(497, T - 18), (285, T - 18)],
            label="取消/停止重开 · 孤儿过期租约回收（#5）· LLM 错<3", lpos=(391, T - 24))
    # stall guard park / release
    fl.edge(op.id, pg.id, frm="b", to="t", ft=0.2, tt=0.2, cls="runtime", label="StallGuard 触发", lpos=(194, T + 150), lanchor="start")
    fl.edge(pg.id, op.id, frm="t", to="b", ft=0.8, tt=0.8, cls="runtime", label="操作员输入后释放（仅此一条出路）", lpos=(304, T + 206), lanchor="start")
    # primitive wake-up
    fl.edge(pn.id, op.id, frm="l", to="r", ft=0.5, tt=0.8, cls="kernel", via=[(410, T + 288), (410, T + 60.4)],
            label="能力匹配的原语被记录", lpos=(420, T + 176), lanchor="start")
    # planner hub
    fl.edge(hub.id, op.id, frm="l", to="l", ft=0.5, tt=0.85, cls="agent", via=[(44, T + 442), (44, T + 63.8)])
    fl.text(62, T + 136, "status=open：", color="#34d399", fs=9.8)
    fl.text(62, T + 150, "仅 Operator 可重开终态", color="#34d399", fs=9.8)
    fl.text(62, T + 164, "（#6 禁 Agent 复活）", color="#34d399", fs=9.8)
    fl.edge(hub.id, pn.id, frm="r", to="b", ft=0.5, tt=0.5, cls="agent", via=[(535, T + 442)], label="status=parked", lpos=(422, T + 436))
    fl.edge(hd.id, op.id, frm="b", to="l", ft=0.5, tt=0.12, cls="kernel", via=[(760, T + 500), (26, T + 500), (26, T + 14.2)],
            label="PendingChatHold 暂挂 / 失焦暂缓 ↔ 释放或恢复聚焦自动重开 Open（#7）", lpos=(332, T + 496), lanchor="start")
    fl.edge(hd.id, "i_srcp", frm="t", to="l", ft=0.8, tt=0.85, cls="block", via=[(827.2, T + 334.2)],
            label="confirm_ban", lpos=(816, T + 354), lanchor="end")
    fl.edge("i_srcp", "i_prn", cls="block")
    fl.edge("i_srcm", "i_mrg", cls="agent")
    # bottom notes
    fl.note(56, T + 524, [
        "• DAG 就绪：依赖为 Completed / Merged / Pruned 即满足；",
        "  Exhausted 仅当它是 GateBlocked 且能力未满足时继续阻塞",
        "• 所需能力各有已验证原语；在聚焦范围内；粘性归属匹配",
        "• 租约不冲突：他人未到期的租约不可抢占",
        "• Open 但不满足前提 = 阻塞中：不可领取，仍会被卫生 / 失焦剪枝",
    ], color="#94a3b8", fs=9.8, title="认领前提", bar="#34d399")
    fl.note(500, T + 524, [
        "• 300 s，每 60 s 续约（只写 sidecar，不进账本、不改版本号）",
        "• 孤儿到期租约由 Reactor 自动回收重开为 Open，或被新认领接管（#5）",
        "• 任务停止 / 尝试被中止：统一重开为 Open",
        "• 续约失败且已易主：中止本次尝试，不写状态",
    ], color="#94a3b8", fs=9.8, title="租约", bar="#fb923c")
    fl.note(960, T + 524, [
        "• Worker / Strategist 禁止把 Completed / Pruned / Merged 复活（#6）",
        "• 不能经 upsert 直接写 Completed / Exhausted",
        "• merged / pruned 必须带 merged_into / prune_reason",
        "• 失焦或命中暂挂进可逆 HoldDeferred，不再误写成终态 Pruned（#7）",
    ], color="#94a3b8", fs=9.8, title="证伪门与状态守卫（默认开）", bar="#a78bfa")
    return y + h + 20


# ===========================================================================
# ⑥ worker attempt loop + turn runner
# ===========================================================================


def p_attempt(fl, y):
    if not want("6"):
        return y
    T = y + 96
    h = 590
    fl.panel(X0, y, PW, h, "⑥", "一次 Worker 尝试，以及回合循环 TurnRunner 的内部状态", "意图状态的落点都在 ⑤；这一格画的是进程内的顺序", "intent")
    idle = fl.node("w_idle", 40, T + 26, 140, 56, "空闲 Worker")
    gd = fl.node("w_guard", 230, T + 14, 140, 80, "护栏放行？", ["GuardAction"], kind="decision", fs=11.5, sub_fs=9.0)
    cl = fl.node("w_claim", 420, T + 26, 170, 56, "CAS 认领", ["→ Claimed · 租约 300 s"])
    run = fl.node("w_run", 650, T + 20, 190, 68, "TurnRunner", ["两段式，见下"])
    fin = fl.node("w_fin", 900, T + 20, 200, 68, "收尾", ["自动 Broken · 升 T2 · 耗尽", "重开 · 剪枝 → ⑤"], fs=12, sub_fs=9.2)
    cap = fl.node("w_cap", 1170, T + 26, 170, 56, "落盘谱系胶囊 ⑬", fs=11.5)
    fl.edge(idle.id, gd.id, cls="agent")
    fl.edge(gd.id, cl.id, label="Proceed", cls="agent", lpos=(395, T + 48), label_fs=9.5)
    fl.edge(cl.id, run.id, cls="agent")
    fl.edge(run.id, fin.id, cls="agent")
    fl.edge(fin.id, cap.id, cls="agent")
    fl.edge(gd.id, idle.id, frm="b", to="b", ft=0.5, tt=0.5, cls="runtime", via=[(300, T + 116), (110, T + 116)],
            label="Tripped：睡眠 400 ms", lpos=(205, T + 110))
    fl.edge(cap.id, idle.id, frm="b", to="l", ft=0.5, tt=0.5, cls="agent", via=[(1255, T + 146), (26, T + 146), (26, T + 54)],
            label="回到空闲", lpos=(640, T + 162))
    fl.cluster(40, T + 182, 1320, 208, "TurnRunner 内部：两段式（LoopPhase）", "#34d399", "4,4")
    act = fl.node("w_act", 64, T + 240, 190, 60, "Active 探测阶段", ["带全部工具"])
    dec = fl.node("w_dec", 330, T + 226, 170, 88, "进结算阶段？", kind="decision", fs=11.5)
    setl = fl.node("w_setl", 576, T + 238, 260, 64, "Settlement 结算阶段", ["执行与网络工具禁用", "只留写回工具 + complete_intent"], fs=11.5, sub_fs=9.2)
    outs = fl.node("w_outs", 900, T + 226, 420, 88, "退出的原因 PhaseStopReason（两段通用）",
                   ["CompletedNoTools · FinishedByBatchHook · StoppedEarlyByToolHook",
                    "AbortedByBeforeTurnHook · BudgetExhausted · EmptyRetriesExhausted",
                    "LlmError · Cancelled · LeaseLost · OperationalNotActive"], layer="ext", fs=11, sub_fs=8.8)
    fl.edge(act.id, dec.id, label="Active 段\n退出", cls="agent", lpos=(292, T + 244))
    fl.edge(dec.id, setl.id, label="是", cls="agent", lpos=(538, T + 254))
    fl.edge(dec.id, outs.id, frm="t", to="t", ft=0.5, tt=0.62, cls="runtime", via=[(415, T + 206), (1160, T + 206)], src="w_dec",
            label="否：直接收尾", lpos=(760, T + 200))
    fl.edge(setl.id, outs.id, cls="agent")
    fl.note(64, T + 320, [
        "进结算的条件：未取消 · 案例仍 Active · 租约未丢 · 没干净结束 · 没有 LLM 错误 · 没触发禁令 · 意图仍归自己；任一不满足就直接收尾",
        "钩子：BeforeTurnFlow = Continue / AbortPhase（运行中新禁令）· AfterToolAction = Continue / AbortBatchAndPhase（尝试内熔断 ⑫）",
        "AfterBatchAction = Continue / FinishPhase（调过 complete_intent）· 零工具调用时 NoToolCallsDecision = FinishPhase 或 ContinueNextTurn",
        "OperationalGate：Worker = WaitWhilePaused（Paused 睡眠保租约，Stopped 退出）· Lead / Auto-Curator = RequireActive · 手动 Curator / Strategist 提交段 / 盲评 = IgnoreState",
    ], color="#94a3b8", fs=9.8)
    fl.note(56, T + 412, [
        "尝试中途离开 Claimed 的其他出口（都不经过结算）：",
        "• 触发硬禁令 → Pruned        • 任务取消 / 外部停止 → Open        • LLM 错误 < 3 次 → Open（退避 2 / 5 s）；≥ 3 次 → Pruned（退避 12 / 30 s）",
        "• 租约丢失 → 中止尝试，不写状态        • 案例暂停 → 睡眠轮询保租约，不推进",
        "每次工具结果同时进入：证据账本 ⑧ · StallGuard 计数 ⑫ · 谱系轨迹 ⑬；收尾无有效裁定时：本次提过存活发现 → 自动 Broken，否则 T0/T1 升 T2 重排、T2 记 Exhausted",
        "escalation_tier=1（原语唤醒重排 #11）：在常规模型上重置干净上下文并扩增回合预算；tier≥2 切强模型；GuardAction = Proceed · Tripped · Released",
    ], color="#94a3b8", fs=9.8)
    return y + h + 20


# ===========================================================================
# ⑦ risk gate #1 / approval / execution record
# ===========================================================================


def p_gate(fl, y):
    if not want("7"):
        return y
    T = y + 96
    h = 600
    fl.panel(X0, y, PW, h, "⑦", "Risk Gate #1、审批、执行记录", "事件：ApprovalRequested / ApprovalResolved / ExecutionRecorded / PolicyUpdated", "gate")
    req = fl.node("g_req", 56, T + 94, 140, 60, "动作请求", ["http · shell · proxy"], layer="gate", fs=12)
    gd = fl.node("g_gate", 230, T + 62, 160, 124, "Risk Gate #1", ["evaluate_risk"], kind="decision", layer="gate", fs=12, sub_fs=9.5)
    ex = fl.node("g_exec", 640, T + 10, 180, 56, "执行", layer="exec")
    fl.node("g_ok", 1180, T - 12, 160, 48, "Succeeded", kind="terminal", layer="exec", fs=11.5)
    fl.node("g_fail", 1180, T + 40, 160, 48, "Failed", kind="terminal", layer="exec", fs=11.5)
    den = fl.node("g_den", 1180, T + 116, 160, 48, "Denied", kind="terminal", layer="exec", fs=11.5)
    pend = fl.node("g_pend", 640, T + 96, 180, 56, "审批 Pending", ["等 Operator"], layer="gate")
    res = fl.node("g_res", 910, T + 92, 220, 76, "Resolved",
                  ["ApprovedOnce · ApprovedPattern", "ApprovedPattern：同模式待审批自动放行", "或 Denied"], layer="gate", fs=12, sub_fs=9.0)
    ext = fl.node("g_ext", 840, T + 196, 200, 88, "审批收场",
                  ["批准 → 回到执行", "拒绝 → Denied 记录", "超时 / 取消 / 无等待者", "→ 失败即拒"], layer="ext", fs=11, sub_fs=9.2)
    fl.edge(req.id, gd.id, cls="runtime")
    fl.edge((350, T + 93), ex.id, frm="t", to="l", ft=0.5, tt=0.5, via=[(350, T + 38)], src="g_gate", label="Auto", cls="op", lpos=(470, T + 32))
    fl.edge((390, T + 124), pend.id, frm="r", to="l", ft=0.5, tt=0.5, src="g_gate", label="Approve", cls="op", lpos=(515, T + 118))
    fl.edge((350, T + 155), den.id, frm="b", to="b", ft=0.5, tt=0.5, via=[(350, T + 286), (1260, T + 286)], src="g_gate",
            label="Deny：写 Denied 记录 + 工具报错", cls="block", lpos=(750, T + 302))
    fl.edge(ex.id, "g_ok", frm="r", to="l", ft=0.036, tt=0.5, label="成功", cls="agent", lpos=(1000, T + 10))
    fl.edge(ex.id, "g_fail", frm="r", to="l", ft=0.964, tt=0.5, label="失败 / 超时", cls="runtime", lpos=(1000, T + 52))
    fl.edge(pend.id, res.id, label="300 s 内", cls="op", lpos=(865, T + 142))
    fl.edge(res.id, ex.id, frm="t", to="b", ft=0.25, tt=0.75, cls="op", via=[(965, T + 82), (775, T + 82)],
            label="批准 → 重读状态、复查禁令 / 范围后执行（仍可能被拒）", lpos=(832, T + 77), lanchor="start")
    fl.edge(res.id, ext.id, frm="b", to="t", ft=0.3, tt=0.7, cls="op")
    fl.edge(ext.id, den.id, frm="r", to="l", ft=0.5, tt=0.35, cls="block", via=[(1150, T + 240), (1150, T + 132.8)])
    fl.note(56, T + 330, [
        "判定顺序：① 案例须 Active（Verifier 例外）且未超执行预算   ② 操作员禁令先于一切，对每个角色生效",
        "③ ignore_risk_approvals：除越界外全部 Auto   ④ 按动作类别取等级：读 / OSINT / 本地分析 = Auto；写 / 凭证 / 利用 = Approve；越界 / 破坏性 = Deny",
        "⑤ approved_patterns 通配降为 Auto   ⑥ 情报污染回退（③）：写 / 凭证 → Approve   ⑦ 批量里需审批的请求不发，记 NeedsApproval",
        "⑧ Verifier 仅幂等读免交互审批；写回放没人批 → Inconclusive   ⑨ 污染上下文 + 可联网沙箱 → 拒绝 shell_exec   ⑩ 每主机限速、OSINT 熔断",
    ], color="#94a3b8", fs=9.8, title="Risk Gate #1", bar="#fb7185")
    fl.note(960, T + 330, [
        "ExecutionStatus 的 Running / PendingApproval",
        "两个枚举值全仓库没有写入点：每次执行",
        "只追加一条终态记录（Succeeded / Failed / Denied）",
        "等待审批期间没有执行记录；Paused / Stopped",
        "时入口被拒的执行也不写记录",
        "已 Resolved 的审批不能撤销；",
        "已批准的模式只能经 PolicyUpdated 移除",
    ], color="#94a3b8", fs=9.8, title="执行记录", bar="#fb923c")
    fl.note(56, T + 430, [
        "运行时里的小状态机（进程内存，不进账本）：凭证库档案只有 active / expired 两种状态 · 每主机 OSINT 熔断：关 → 连续失败到阈值后打开 → 冷却后半开 → 成功即清除",
        "浏览器槽位：按需创建 → 关闭 / 按角色关闭 / 停任务时全部关闭 · 上游代理令牌每代理随机生成 · web_fetch 单跳 FetchOutcome = Page / Redirect",
    ], color="#94a3b8", fs=9.8, title="运行时小状态机", bar="#fb923c")
    return y + h + 20


# ===========================================================================
# ⑧ evidence: endpoint signal, coverage ledger, 5-D depth
# ===========================================================================


def p_evidence(fl, y):
    if not want("8"):
        return y
    T = y + 96
    h = 804
    fl.panel(X0, y, PW, h, "⑧", "证据层：端点信号 → 业务信封校准 → 5-D 渗透深度", "事件：ExecutionRecorded · EndpointsObserved · OriginEnvelopeCalibrated · OperationAxesEvaluated · TrafficImported · RiskCoverageRecorded", "exec")
    fl.cluster(40, T - 12, 640, 296, "一次请求 → EndpointSignal（12 值）", "#fb923c", "4,4")
    rq = fl.node("e_req", 64, T + 112, 150, 60, "一次请求", layer="exec")
    wire = fl.node("e_wire", 330, T + 14, 330, 84, "上线路（有状态码）",
                   ["WafBlock · Soft404 · Soft500（命中故障基线）", "AuthWall 401/403 · NotFound 404/410 · Allowed 2xx/3xx",
                    "ServerError 5xx · ClientError 其他 4xx · TransportError"], layer="exec", fs=11.5, sub_fs=8.8)
    nosend = fl.node("e_nosend", 330, T + 112, 330, 70, "未发出",
                     ["Denied：范围 / 策略 / 禁令", "NeedsApproval：批量内需交互审批"], layer="exec", fs=11.5, sub_fs=9.3)
    disc = fl.node("e_disc", 330, T + 196, 330, 60, "仅发现未请求", ["Discovered：路由表 / 前端包里看到"], layer="exec", fs=11.5, sub_fs=9.3)
    fl.edge(rq.id, wire.id, frm="t", to="l", ft=0.3, tt=0.5, via=[(109, T + 56)], cls="runtime")
    fl.edge(rq.id, nosend.id, frm="r", to="l", ft=0.5, tt=0.5, cls="block")
    fl.edge(rq.id, disc.id, frm="b", to="l", ft=0.7, tt=0.5, via=[(169, T + 226)], cls="kernel")
    fl.cluster(700, T - 12, 640, 296, "三本账（都在内核折叠时更新，0 token）", "#fb923c", "4,4")
    cov = fl.node("e_cov", 724, T + 22, 250, 80, "端点覆盖节点", ["origin + 路径模板 → 方法 → 向量", "→ 角色 → 结果"], layer="exec", fs=12, sub_fs=9.3)
    five = fl.node("e_five", 1070, T + 22, 250, 80, "5-D 操作键", ["origin · path · method · operation", "· credential_epoch"], layer="exec", fs=12, sub_fs=9.3)
    fl.edge(cov.id, five.id, label="同一份观测", cls="kernel")
    base = fl.node("e_base", 724, T + 142, 250, 76, "故障基线与业务信封", ["OriginBaselineCalibrated", "OriginEnvelopeCalibrated"], layer="exec", fs=11.5, sub_fs=9.0)
    fl.edge(base.id, cov.id, frm="t", to="b", ft=0.75, tt=0.75, cls="kernel", label="命中的 5xx / 2xx 记 Soft500", lpos=(916, T + 122), lanchor="start")
    fl.note(1000, T + 150, [
        "被拒 ≠ 已探测：只被拒过的端点仍算未探测，并进待办",
        "自述回执有独立配额，可被真实流量挤掉",
        "同一（状态码，骨架）≥ 3 条路由 → 外层等价类",
        "基线：每个源最多 32 条（状态码，长度，指纹）；",
        "≥ 3 条路径同一 5xx 骨架也会自动聚出一条",
    ], color="#94a3b8", fs=9.8)
    fl.cluster(40, T + 300, 1320, 272, "5-D 渗透深度 PenetrationDepth：一次观测直接给出它的深度，不要求逐级经过", "#fb923c", "4,4")
    dep = [
        ("e_u", 64, 170, "Unprobed", "未探测"),
        ("e_og", 320, 170, "OuterGated", "外层挡住"),
        ("e_sr", 576, 170, "SchemaRejected", "参数被拒"),
        ("e_hr", 832, 190, "HandlerReached", "到达处理器"),
        ("e_ev", 1108, 190, "Evaluated", "评估完毕"),
    ]
    for nid, x, w, name, sub in dep:
        fl.node(nid, x, T + 336, w, 56, name, [sub], layer="exec", fs=11.5, sub_fs=9.5, kind="terminal" if nid == "e_ev" else "state")
    for a, b in zip(dep, dep[1:]):
        fl.edge(a[0], b[0], cls="kernel")
    fl.note(64, T + 410, [
        "→ OuterGated：Soft404 · WafBlock · WWW-Authenticate · Soft500 · 429 · 3xx · 匿名 401 · ≥ 3 路由的匿名 401 簇（认证后的 403 不算）",
        "→ SchemaRejected：非外层拒绝的 400 / 422        → HandlerReached：2xx + 拒绝信封 · 2xx · 认证后 403 / 401 · 409 · 5xx",
        "业务信封 OriginEnvelopeCalibrated → EnvelopeVerdict = BusinessSuccess · BusinessDenied · Ambiguous；校准源 CalibrationSource = PhysicalAnchor · CanaryBlacklist · System1Advisory",
        "→ Evaluated：深度已到 HandlerReached，且必需轴 RequiredAxis（经 OperationAxesEvaluated 或风险覆盖落账）全部有结论",
        "  AuthzCrossRole · ParamErrorOracle · InputInjectionOrTraversal · OutboundUrlFetch · MassAssignmentEcho · NumericSignBoundary · TokenOrCryptoIntegrity",
        "  深度只升不降（取最大值）；新增必需轴未评估时 Evaluated 退回 HandlerReached；凭证纪元 +1 时 Unprobed / OuterGated 清空重探",
        "阀 1：SchemaRejected ≥ 3 种请求形状 → BlockedEdge(missing_contract)；到达处理器时移除，并给外层等价类记一次突破",
        "外层等价类：成员操作到达处理器 → breakthrough_observed；意图以 Narrowed 或外层型 Opaque 结算且无突破 → evaluated_defended_count +1",
    ], color="#94a3b8", fs=9.6)
    fl.note(56, T + 592, [
        "风险覆盖 RiskCoverageOutcome（surface × risk_area）：Reported（提案 / 验证通过时自动写）· NoIssueObserved · RuledOut · NotApplicable · NeedsFollowUp",
        "NoIssueObserved / RuledOut 须有理由 + 至少一个目标实测工件（Operator 除外）；NeedsFollowUp 会挡住完成闸门",
        "风险覆盖里的 NoIssueObserved / RuledOut / Reported 与 OperationAxesEvaluated 会把对应 5-D 操作的必需轴标为已评估",
        "谁写：提案 / 验证通过时内核自动记 Reported · 模型经 record_risk_coverage 工具 · 结算回填 · 运行时 0 token 纯物理线路足迹",
        "纯物理线路足迹从上线路 HTTP 工件识别 ExercisedWireAxis（5 种，v4.2 去启发式）：",
        "  CrossRoleReplay · ObjectIdSubstitution · HeaderOverride · ContentTypeSwitch · CorsOriginProbe",
    ], color="#94a3b8", fs=9.8, title="风险覆盖账本", bar="#fb923c")
    return y + h + 20


# ===========================================================================
# ⑨ settlement verdicts
# ===========================================================================


def p_settle(fl, y):
    if not want("9"):
        return y
    T = y + 96
    h = 640
    fl.panel(X0, y, PW, h, "⑨", "结算裁定 SettlementVerdict（Truth Gate #3A）", "complete_intent 的 5 种裁定 → 意图落点（⑤）", "intent")
    rows = [
        ("s_rm", "ReconMapped", None, "仅 Explore / ModuleMap；引用面工件 + 摘要", "Completed", "agent"),
        ("s_br", "Broken", None, "引用 1–64 个存活发现 + 证据；收尾自动 Broken 也走这里", "Completed", "agent"),
        ("s_nw", "Narrowed", "守卫证据须上线路、且不是外层拒绝", "403 / 404 / 400 / 409 / 422 / 2xx 拒绝信封各有对照要求；idor_bac 须有属主对照", "Completed", "agent"),
        ("s_op", "Opaque", None, "blocker + pivot_plan；瞬时阻塞 = WAF / 限流 / 传输超时", None, "runtime"),
        ("s_gb", "GateBlocked", None, "blocker_capability 不得已被满足；写入 Gap + BlockedEdge", "Parked", "agent"),
    ]
    ys = [T + 10, T + 88, T + 166, T + 244, T + 346]
    for (vid, vname, sub, req, lname, cls), yy in zip(rows, ys):
        v = fl.node(vid, 56, yy, 190, 56, vname, layer="intent", fs=12)
        rn = fl.node(vid + "_req", 300, yy, 640, 56, req, sub and [sub], layer="ext", fs=10.2, sub_fs=9.4)
        fl.edge(v.id, rn.id, cls=cls, arrow=False)
        if vid == "s_op":
            fl.node("s_o1", 1130, T + 232, 210, 44, "Open（attempt < 2 且瞬时）", layer="intent", fs=10.4)
            fl.node("s_e1", 1130, T + 282, 210, 44, "否则 Exhausted", kind="terminal", layer="intent", fs=11)
            fl.edge(rn.id, "s_o1", frm="r", to="l", ft=0.5, tt=0.5, cls=cls, via=[(1090, T + 272), (1090, T + 254)])
            fl.edge(rn.id, "s_e1", frm="r", to="l", ft=0.5, tt=0.5, cls=cls, via=[(1090, T + 272), (1090, T + 304)])
        else:
            fl.node(vid + "_land", 1130, yy, 210, 56, lname, kind="terminal" if lname != "Parked" else "state", layer="intent", fs=11.5)
            fl.edge(rn.id, vid + "_land", frm="r", to="l", ft=0.5, tt=0.5, cls=cls)
    fl.note(56, T + 428, [
        "Opaque 落到 Exhausted 之后，同一面的 Opaque 次数达到上限会记一条 DeferredDirection，阻止再开第 3 次盲试",
        "Completed 同时会：把相关延期方向标为已解决；填补的 Bridged 缺口转 Closed（裁定不是 Opaque / GateBlocked 时）",
        "证伪门（默认开）下，Completed / Exhausted 只能经结算写入；裁定在内核折叠时再验一遍（结构 + 8 条规则），不合规则整条写入被拒",
        "证伪门关闭时另有两条无裁定路径：legacy outcome=completed 直接 Completed；Worker 干净收尾直接 Completed",
        "OpaqueBlockerKind 共 10 种：Auth401Expired · Redirect3xxLogin · CsrfOrSignature · WafOrRateLimit · Soft404OrFault",
        "  TransportTimeout · EncryptedPayload · BlindAsync · MissingOwnerControl · UnknownDialect；其中只有 WafOrRateLimit / TransportTimeout 算瞬时",
        "以 Narrowed，或以 Auth401Expired / Redirect3xxLogin / WafOrRateLimit 型 Opaque 结算，且证据上没有发现或原语突破 → 外层等价类 evaluated_defended_count +1（⑧）",
    ], color="#94a3b8", fs=9.8)
    return y + h + 20
