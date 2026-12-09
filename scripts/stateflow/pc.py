"""Panels ⑩–⑬: finding, verification / curation / signoff, guard rails, cross-case memory."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from flowlib import Flow  # noqa: E402,F401

X0, PW = 20, 1360
ONLY = set()


def want(no):
    return not ONLY or no in ONLY


# ===========================================================================
# ⑩ finding
# ===========================================================================


def p_finding(fl, y):
    if not want("10"):
        return y
    T = y + 96
    h = 540
    fl.panel(X0, y, PW, h, "⑩", "发现 Finding（4 态）与实例子状态机", "事件：FindingProposed · FindingVerified · FindingCurated · FindingSigned · FindingInstance* · FindingSeverityEscalated", "truth")
    s = fl.node("f_init", 56, T + 40, 28, 28, "", kind="start", layer="truth")
    cand = fl.node("f_cand", 160, T + 20, 190, 68, "Candidate", ["未验证"])
    ver = fl.node("f_ver", 500, T + 20, 190, 68, "Verified", ["规约可重放"])
    fl.node("f_signed", 1170, T + 20, 170, 68, "Signed", ["操作员已签署"], kind="terminal")
    fl.node("f_rej", 1170, T + 300, 170, 68, "Rejected", ["终态，不可复活"], kind="terminal")
    fl.cluster(140, T + 150, 510, 192, "实例 FindingInstance", "#fbbf24", "4,4")
    i_un = fl.node("i_un", 225, T + 228, 110, 56, "Unverified", kind="state", fs=10.8, layer="truth")
    i_ok = fl.node("i_ok", 372, T + 190, 118, 44, "Verified", fs=10.8, layer="truth")
    i_no = fl.node("i_no", 372, T + 266, 118, 44, "Falsified", fs=10.8, layer="truth")
    i_rep = fl.node("i_rep", 506, T + 233, 124, 46, "NeedsRepair", fs=10.4, layer="truth")
    fl.edge(s.id, cand.id, cls="agent", lpos=(122, T - 4), label="propose_finding\n强制 Candidate")
    fl.edge(cand.id, ver.id, label="Verified 回执\n规约哈希一致", cls="agent", lpos=(425, T + 34))
    fl.edge(ver.id, cand.id, frm="t", to="t", ft=0.3, tt=0.7, cls="block", via=[(557, T - 14), (293, T - 14)],
            label="Falsified / NeedsRepair，或策展改了规约", lpos=(425, T - 20))
    fl.edge(ver.id, "f_signed", label="FindingSigned approved（仅 Operator）", cls="op", lpos=(930, T + 48))
    fl.edge(cand.id, "f_rej", frm="l", to="l", ft=0.8, tt=0.76, cls="block", via=[(128, T + 74.4), (128, T + 351.7)],
            label="驳回 · 归档 · 被合并进主发现（Operator / Curator / Lead）", lpos=(650, T + 368))
    fl.edge(ver.id, "f_rej", frm="b", to="l", ft=0.85, tt=0.32, cls="block", via=[(661.5, T + 321.8)],
            label="仅 Operator（驳回，或由 Operator 合并）", lpos=(900, T + 316))
    fl.edge("f_signed", "f_rej", frm="r", to="r", ft=0.5, tt=0.5, cls="block", via=[(1364, T + 54), (1364, T + 334)])
    fl.text(1356, T + 176, "仅 Operator", color="#fb7185", fs=9.8, anchor="end")
    fl.text(1356, T + 190, "驳回，或", color="#fb7185", fs=9.8, anchor="end")
    fl.text(1356, T + 204, "合并到别处", color="#fb7185", fs=9.8, anchor="end")
    fl.edge(cand.id, i_un.id, frm="b", to="t", ft=0.54, tt=0.5, cls="agent", label="追加实例（非 Operator 一律 Unverified）", lpos=(290, T + 134), lanchor="start")
    fl.edge(i_un.id, i_ok.id, frm="t", to="t", ft=0.5, tt=0.5, cls="agent", via=[(280, T + 176), (431, T + 176)])
    fl.edge(i_un.id, i_no.id, frm="b", to="b", ft=0.5, tt=0.5, cls="block", via=[(280, T + 322), (431, T + 322)])
    fl.edge(i_un.id, i_rep.id, label="", cls="op")
    fl.note(690, T + 104, [
        "提案去重（或显式 append_to_finding_id）：追加为主发现的 Unverified 实例 · 合并缺失工件 · 对已签署主发现生成 appends_to 候选",
        "另有一遍 0 token 预合并：同根因 / 同端点的重复并入 Candidate 或 Verified 主发现，重复项 → Rejected",
        "Negative-Result Gate：负面结论只能走 record_dead_end，不能提 finding",
    ], color="#94a3b8", fs=9.8)
    fl.note(690, T + 162, [
        "FindingInstanceAppended 追加 · FindingInstanceVerified 改实例状态",
        "（Verifier / Operator）· FindingInstanceDetached 拆出新发现",
        "实例状态只由实例级回执改写：Verified · Falsified · NeedsRepair；Inconclusive 不变",
        "实例状态不影响父发现状态；已验证实例可把父严重度上调（Verifier 最多 +1）",
        "detach 把实例拆成新发现（Verified 或 Candidate）；Rejected 的发现不能再追加实例",
    ], color="#94a3b8", fs=9.8)
    fl.note(690, T + 238, [
        "Signed 与 Rejected 完全冻结发现级及实例级验证（#3，拒绝追加新验证回执与升严重度）",
        "Operator 仍可对 Signed 策展、追加已验证实例、合并、驳回；Signed 不能再签一次",
        "签署时自动向 Mind Palace 发布脱敏卡片 ⑬；报告支持 verified_only=true 仅导出 Verified / Signed（#15）",
    ], color="#94a3b8", fs=9.8)
    fl.note(690, T + 378, [
        "Curator / Lead / Operator 的 archive_reason 只能归档 Candidate；Verified 的归档、以及并进 Candidate 主发现，都要 Operator",
    ], color="#94a3b8", fs=9.8)
    return y + h + 20


# ===========================================================================
# ⑪ verification, curation, signoff
# ===========================================================================


def p_verify(fl, y):
    if not want("11"):
        return y
    T = y + 96
    h = 492
    fl.panel(X0, y, PW, h, "⑪", "验证管线、自动策展、签署", "事件：FindingVerified / FindingCurated / FindingSigned（落点见 ⑩）", "truth")
    trig = fl.node("v_trig", 56, T + 50, 180, 64, "E3 触发", ["Candidate · 无终局回执", "瞬时 Inconclusive<2 重试"], fs=12, sub_fs=9.0)
    t1 = fl.node("v_t1", 300, T + 20, 180, 124, "Tier 1", ["确定性重放"], kind="decision")
    o_ok = fl.node("v_ok", 560, T - 3, 170, 50, "Verified", fs=11.5)
    o_no = fl.node("v_no", 560, T + 57, 170, 50, "Falsified", fs=11.5)
    o_inc = fl.node("v_inc", 560, T + 118, 170, 50, "Inconclusive", fs=11.5)
    t2 = fl.node("v_t2", 800, T + 22, 180, 120, "Tier 2", ["盲评"], kind="decision")
    rcpt = fl.node("v_rcpt", 1090, T + 52, 220, 60, "回执", ["绑定规约哈希 · 引用新工件"], fs=12, sub_fs=9.6)
    fl.edge(trig.id, t1.id, cls="agent")
    fl.edge((390, T + 51), o_ok.id, frm="t", to="l", ft=0.5, tt=0.5, via=[(390, T + 22)], src="v_t1", cls="agent", label="重放命中", lpos=(500, T + 12))
    fl.edge((480, T + 82), o_no.id, frm="r", to="l", ft=0.5, tt=0.5, src="v_t1", cls="block")
    fl.edge((390, T + 113), o_inc.id, frm="b", to="l", ft=0.5, tt=0.5, via=[(390, T + 143)], src="v_t1", cls="runtime",
            label="传输错误 · 重放被拒 · 超时", lpos=(475, T + 161))
    fl.edge(o_ok.id, (765, T + 82), frm="r", to="l", ft=0.5, tt=0.5, via=[(765, T + 22)], cls="agent", arrow=False)
    fl.edge(o_no.id, (765, T + 82), frm="r", to="l", ft=0.5, tt=0.5, cls="block", arrow=False)
    fl.edge((765, T + 82), t2.id, frm="r", to="l", ft=0.5, tt=0.5, cls="agent")
    fl.edge(t2.id, rcpt.id, frm="r", to="l", ft=0.5, tt=0.5, cls="agent", label="Verified\nFalsified\nNeedsRepair", lpos=(1035, T + 50))
    fl.edge(o_inc.id, rcpt.id, frm="r", to="b", ft=0.5, tt=0.5, cls="runtime", via=[(1200, T + 143)],
            label="不进盲评，直接出回执", lpos=(965, T + 159))
    fl.edge(rcpt.id, trig.id, frm="t", to="t", ft=0.5, tt=0.5, cls="op", via=[(1200, T - 16), (146, T - 16)],
            label="NeedsRepair → E4 微策展改写规约（每条发现 ≤ 2 次）→ 新哈希 → 重进 E3", lpos=(673, T - 22))
    fl.note(56, T + 194, [
        "Tier 2 钳制与 σ_phys 盲评上限：Tier 1 未过时盲评最多救到 NeedsRepair；每案例非对称 2 次 BlindJudge 预算耗尽时记 Tier1ReplayedPendingReview",
        "瞬时 Inconclusive（传输/超时且当前规约哈希 < 2 次）由 E3 自动重试一次（#4）；Falsified 或 ≥ 2 次 Inconclusive 停等改规约或手动触发",
        "Verifier 的重放也过 Risk Gate #1：仅幂等读免交互审批；写回放没人批 → Inconclusive；禁令先于一切",
        "案例 Paused 时重放照常；Stopped 阻断全部直连/代理出网与发现级、实例级验证（#2）；Signed / Rejected 冻结一切验证（#3）",
    ], color="#94a3b8", fs=9.8, title="验证之后", bar="#34d399")
    fl.note(56, T + 282, [
        "自动策展 CuratorMode：UrgentMicro = E4 紧急（NeedsRepair / 候选洪泛 / 同源冲突）· DrainAuto = E6 全部空闲（每任务 ≤ 6 轮）· Manual = 手动 POST …/curate",
        "策展能做：改字段 · 换规约（Verified 会退回 Candidate）· 合并重复 · 归档；不能动 Signed / Rejected（#3）、不能归档 Verified",
        "Operator 接口：发现/实例 verify（均校验案例非 Stopped 且发现非 Signed / Rejected）· sign（仅 Verified → Signed）· confirm-append · detach",
        "报告导出（GET /cases/{id}/report 与 /programs/{id}/report）：verified_only=true 严格过滤为 Verified / Signed，零 Candidate 泄漏（#15）",
    ], color="#94a3b8", fs=9.8, title="策展与操作员", bar="#fbbf24")
    return y + h + 20


# ===========================================================================
# ⑫ guard rails: StallGuard, deferrals, scheduling
# ===========================================================================


def p_guard(fl, y):
    if not want("12"):
        return y
    T = y + 96
    h = 520
    fl.panel(X0, y, PW, h, "⑫", "护栏：StallGuard、延期方向、调度护栏", "事件：IntentUpserted（parked_by_guard）/ DirectionDeferred", "scope")
    g0 = fl.node("sg0", 56, T + 50, 200, 60, "正常（未触发）")
    g1 = fl.node("sg1", 376, T + 50, 270, 60, "已触发：可领取 Open 全部挂起", fs=11.5)
    g2 = fl.node("sg2", 766, T + 50, 250, 60, "已释放：挂起意图回 Open", fs=11.5)
    fl.edge(g0.id, g1.id, label="连续 3 次零产出结算尝试\n或连续 6 次微产出", cls="runtime", lpos=(316, T + 24))
    fl.edge(g1.id, g2.id, label="跳闸后的操作员输入", cls="op", lpos=(696, T + 44))
    fl.edge(g2.id, g0.id, frm="b", to="b", ft=0.5, tt=0.5, cls="kernel", via=[(891, T + 150), (156, T + 150)],
            label="回到正常；跳闸前结算的尝试不再计入", lpos=(523, T + 166))
    fl.cluster(1090, T + 16, 250, 136, "尝试内熔断（不写状态）", "#a78bfa", "4,4")
    fl.node("sga", 1106, T + 46, 218, 88, "逼出结算",
            ["连续 3 次工具自身出错", "连续 6 次 HTTP 探测无新信息", "边界变化会重置计数"], fs=12, sub_fs=9.4)
    fl.note(56, T + 190, [
        "已触发期间 Worker 不认领（睡眠 400 ms）；时间不会自动释放，Lead / Strategist / Worker 的活动也不释放",
        "产出 = 新发现 / 新原语 / 被支持的假设 + 新的有效端点 + 新跑通的角色结果；不足 3 个探测的尝试不计",
        "释放输入 = 操作员聊天 · 操作员认知批注 · 改策略 · 改范围 · 恢复案例 · 资产裁决；跳闸前结算的尝试不计入新连续计数",
    ], color="#94a3b8", fs=9.8, title="StallGuard（0 token）", bar="#a78bfa")
    fl.note(56, T + 278, [
        "谁写：StallGuard 跳闸 / 释放（Stalled）· 工作流停摆看门狗（4 小时无人认领，Stalled）· 改聚焦范围（Deprioritized）· Opaque 次数到上限（Deferred）· 模型经工具自报",
        "怎么算解决：相关的任一意图 Completed，或 StallGuard 释放；没有别的清除路径",
    ], color="#94a3b8", fs=9.8, title="延期方向 DeferredDirection", bar="#a78bfa")
    fl.note(56, T + 336, [
        "战术阶段 Phase1 侦察解锁 → Phase2 核心影响 → Phase3 外围卫生只影响认领顺序，不是硬闸；Phase3 的意图 15 分钟后按 Phase2 排",
        "反饥饿：有等了 5 分钟或 120 个版本没人碰的业务意图时，Verify 类意图让路，Strategist 不能再堆新意图",
    ], color="#94a3b8", fs=9.8, title="调度护栏（只排序，不硬拦）", bar="#a78bfa")
    return y + h + 20


# ===========================================================================
# ⑬ cross-case memory
# ===========================================================================


def p_memory(fl, y):
    if not want("13"):
        return y
    T = y + 96
    h = 278
    fl.panel(X0, y, PW, h, "⑬", "跨案例记忆与登记类对象", "都只追加，没有状态流转", "scope")
    link = fl.node("m_link", 56, T + 30, 200, 60, "MindPalaceLinked", ["仅 Operator"], fs=11.5, sub_fs=9.5)
    card = fl.node("m_card", 320, T + 30, 240, 60, "EpisodicCardImported", ["签署时自动发布脱敏卡片"], fs=11.5, sub_fs=9.5)
    fl.edge(link.id, card.id, cls="op")
    fl.node("m_tool", 620, T + 24, 250, 72, "ToolCrystallized", ["登记（须引用已注册工件）", "跨意图复用 usage_count++"], fs=11.5, sub_fs=9.5)
    fl.node("m_run", 930, T + 24, 250, 72, "MissionStarted", ["run_id + 调优摘要 →", "last_mission_run_id"], fs=11.5, sub_fs=9.5)
    fl.node("m_est", 1230, T + 24, 110, 72, "E7 投影", ["跨案例图"], fs=11.5, sub_fs=9.5)
    fl.note(56, T + 126, [
        "其余登记类事件（追加式写入；对象自身的状态见对应分区）：ArtifactRegistered · ChatMessageRecorded · CognitionNoteRecorded（OperatorHint 与校准确认仅 Operator 可写）",
        "RiskCoverageRecorded（⑧）· TrafficImported：Operator 导入流量 → 端点观测（⑧）· DomainFixturesUpdated（④）· BlockedEdgeUpserted（④）· 一次性闩锁与游标写在 logs/graph_cursors.json",
        "Event::Unknown：只在冷重放时容忍的向前兼容兜底（老版本看不懂的新事件）；实时写入一律 Denied",
    ], color="#94a3b8", fs=9.8)
    return y + h + 20
