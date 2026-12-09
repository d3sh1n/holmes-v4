"""Page chrome for the state-flow diagram: subtitle, summary cards, footer.

Item numbers in the third card are plain digits on purpose: circled digits ⓪-⑬ are panel numbers
inside the diagram and must not mean two things on one page."""

SUBTITLE = ("按 Holmes v4.2 代码逐条清点：55 种账本事件、状态与门禁枚举、System-1 校准流，以及它们之间的每一条确定性转移。"
            "图上每条边都对应一个账本事件或一段确定性代码。图下方三张卡片：读法、覆盖核对结果（48 枚举 / 252 值）、状态流转审计收敛台账。")

FOOTER = ("Holmes v4.2 端到端状态流转 • "
          "生成器与机械覆盖核对脚本纳管于 scripts/stateflow/（输出归档于 docs/holmes-v4-state-flow.html）")

REPRO = "【已复现】"
FIXED = "【v4.2 已收敛】"


def _md(text):
    import html
    import re
    t = html.escape(text, quote=False)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = t.replace(REPRO, '<span class="tag">已用 127.0.0.1 mock 动态复现</span>')
    t = t.replace(FIXED, '<span class="tag">v4.2 已收敛并附回归测试</span>')
    return t


def _li(text, no=None):
    mark = f'<span class="no">{no}</span>' if no is not None else "•"
    return f"      <li>{mark} {_md(text)}</li>"


def _card(dot, title, items, cls="", numbered=False):
    lis = "\n".join(_li(i, k + 1 if numbered else None) for k, i in enumerate(items))
    return f"""    <div class="card{cls}">
      <div class="card-header"><div class="card-dot {dot}"></div><h3>{title}</h3></div>
      <ul>
{lis}
      </ul>
    </div>"""


CARD_HOW = _card("cyan", "怎么读这张图", [
    "14 个分区，编号与顶部总览一一对应。箭头颜色 = 谁驱动这次转移：绿 = 某个角色写入账本，紫虚线 = 内核折叠时自动派生（0 token），"
    "黄 = 仅操作员可触发，橙 = 运行时 / 看门狗 / 租约时钟，红虚线 = 拒绝 / 失败 / 剪枝。",
    "双框 = 结算意义上的终态（是否真的不可改回，见图内说明）；菱形 = 判定；虚线框 = 只读的派生状态或不进账本的进程内对象。",
    "唯一事实源是账本：所有角色写入都要过 `CaseState::apply` 的确定性折叠。带 ⓪–⑬ 的箭头标签表示“流向那个分区”。",
    "证伪门（`falsification_gate`）默认开：图上涉及它的说明都标了“证伪门关闭时”的差别。",
    "下面两张卡片里的条目用阿拉伯数字编号，和分区编号 ⓪–⑬ 不是一回事。",
])

CARD_COVER = _card("emerald", "覆盖范围核对（cover.py 仅扫 <svg> 按名字逐个机械比对，48 枚举 / 252 值 100% 命中）", [
    "核对脚本只读图本身（`<svg>` 里的文字），不读这几张卡片，所以卡片里提到某个名字不算数。",
    "账本事件 55 / 55 在图中按名字出现（`events.rs` 的 `Event` 枚举，含 v4.2 新增 `PendingChatHoldUpserted` / `PendingChatHoldConfirmed` / `PendingChatHoldReleased` / `OriginEnvelopeCalibrated` / `OperationAxesEvaluated` 与冷重放 `Unknown`）。",
    "账本对象状态与分类枚举 25 个、共 110 个值全部出现：案例 3 + 7、资产 3、执行 5、拒绝分类 `DenialKind` 5、端点信号 12、业务信封 `EnvelopeVerdict` 3 + `CalibrationSource` 3、"
    "审批 2 + 3、风险等级 3、验证结果 5（含 `Tier1ReplayedPendingReview`）、实例 4、发现 4、延期 3、风险覆盖 5、渗透深度 5、假设 6、目标 4、结算 5、意图 8（含 `HoldDeferred`）、缺口 3、战术阶段 3、任务模式 3、盲评 3。",
    "决定转移条件的门禁枚举 3 个、共 22 个值全部出现：`OpaqueBlockerKind`（10 种，仅 2 种算瞬时）、`RequiredAxis`"
    "（7 个，全部有结论才升到 Evaluated）、`ExercisedWireAxis`（5 种纯物理 0 token 线路足迹，去除了启发式猜测）。",
    "进程内控制与 System-1 枚举 18 个（共 63 个值）+ 凭证库状态 2 个值全部出现：`LoopPhase`、`PhaseStopReason`（10 种退出原因）、四个钩子决策、`OperationalGate`、"
    "`GuardAction`、`CompletionGateDecision`、`ArchitectMilestone`、`GraphCommand`、`CuratorMode`、`LeadWakeupDecision`、"
    "`StrategistDecision`、`GraphTaskOutcome`、`CalibrationTier`（2 值）、`System1HealthState`（3 值）、`FetchOutcome`；另有凭证库档案 active / expired 和反应器触发边 E0–E8。",
    "没有单独画成节点的是三类：并发与路由配置（`PriorityLane`、`ModelRoute`、`EmptyRetryPrompt`、`RuntimeEvent`）；"
    "对象的静态分类属性（`IntentKind`、`FindingClass`、`SeverityCandidate`、`ActorRole`、`VerificationSpec` 等）；报错类型。",
])

CARD_ISSUES = _card("emerald", "状态流转审计台账（v4.2 收敛情况与既定设计边界）", [
    "`ExecutionStatus::Running` / `PendingApproval` 仅保留作冷重放反序列化兼容：每次执行只追加一条终态记录（`Succeeded` / `Failed` / `Denied`，后者带结构化 `DenialKind`）。",
    "案例 `Stopped` 后全面阻断运行时直连/代理出网及发现级、实例级 `Verifier` 回放（统一返回 `DenialKind::CaseNotRunnable`）。 " + FIXED,
    "`Signed` 与 `Rejected` 完全冻结发现级与实例级验证回执、升严重度及 Agent 策展，杜绝终态对象被继续改写。 " + FIXED,
    "瞬时传输型 `Inconclusive`（当前规约哈希 `< 2` 次）由 `E3` 自动重试一次；每案例非对称 2 次 `BlindJudge` 预算耗尽时记 `Tier1ReplayedPendingReview`。 " + FIXED,
    "租约过期且无活跃 Worker 持有的孤儿 `Claimed` 意图由 `GraphReactor` 自动回收重开为 `Open`。 " + FIXED,
    "`Worker` 与 `Strategist` 严禁将已达终态（`Completed` / `Pruned` / `Merged`）的意图重新写回 `Open`（仅允许 `Operator` 显式重开）。 " + FIXED,
    "`set_focus_targets` 失焦与聊天暂挂 `PendingChatHold` 均转入可逆第 8 态 `IntentStatus::HoldDeferred`：释放暂挂或恢复聚焦自动回 `Open`，确认封禁则转 `Pruned`。 " + FIXED,
    "资产被 reject 时若 `targets` 仅剩最后一个目标，则保留该目标并记入 `suppressed_target_keys`，避免案例落入零目标非法态。",
    "`control stop` 严格按序执行：① 先停并等待 `MissionHandle` → ② 账本持久化 `CaseStopped` → ③ 最后拆除审批 / 浏览器 / 代理 / 容器资源。 " + FIXED,
    "`start_mission` 对 `Paused` / `Stopped` 案例自动追加 `CaseResumed` / `CaseReopened` 时严格校验账本返回，失败即返回 `409` 而非忽略。 " + FIXED,
    "`escalation_tier = 1`（原语唤醒重排）在常规模型上重置干净上下文并扩增回合预算，`tier >= 2` 再升级强模型，三档分工明确。 " + FIXED,
    "`Merged` 由规划面 `upsert_intent(status=merged, merged_into=...)` 写入（校验目标为 `Open / Claimed`）；发现提案支持显式 `append_to_finding_id`。",
    "`CaseStopped` 实时写入收敛为仅允许 `ActorRole::Operator`（冷重放兼容历史账本记录）。 " + FIXED,
    "`CasePaused` 实时写入要求当前为 `Active`；服务端 `control pause` 对已 `Paused` 案例直接幂等返回，不再重复追加事件。 " + FIXED,
    "案例与资产项目报告（`md` / `json` / `sarif`）新增 `verified_only=true` 导出过滤，严格只输出 `Verified` 与 `Signed` 发现（零 `Candidate` / `Rejected` 泄漏）。 " + FIXED,
    "审批解决接口不校验陈旧 `expected_revision` 为 `#2` 既定设计，保障并发场景下操作员拍板即时生效。",
], cls=" wide", numbered=True)

CARDS_HTML = "\n".join([CARD_HOW, CARD_COVER, CARD_ISSUES])
