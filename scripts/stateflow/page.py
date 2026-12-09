"""Page chrome for the state-flow diagram: subtitle, summary cards, footer.

Item numbers in the third card are plain digits on purpose: circled digits ⓪-⑬ are panel numbers
inside the diagram and must not mean two things on one page."""

SUBTITLE = ("按 git 773e8fc 的代码逐条清点：账本事件、状态枚举、进程内控制流，以及它们之间的每一条转移。"
            "图上每条边都对应一个账本事件或一段确定性代码。图下方三张卡片：读法、覆盖核对结果、清点时发现的可疑转移。")

FOOTER = ("Holmes v4 端到端状态流转 • 代码基线 773e8fc（2026-12-09）• "
          "生成器与覆盖核对脚本已纳管至 scripts/stateflow/（输出归档于 docs/holmes-v4-state-flow.html）")

REPRO = "【已复现】"


def _md(text):
    import html
    import re
    t = html.escape(text, quote=False)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = t.replace(REPRO, '<span class="tag">已用 127.0.0.1 mock 动态复现</span>')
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

CARD_COVER = _card("emerald", "覆盖范围核对（脚本按名字逐个比对，不是目测）", [
    "核对脚本只读图本身（`<svg>` 里的文字），不读这几张卡片，所以卡片里提到某个名字不算数。",
    "账本事件 50 / 50 在图中按名字出现（`events.rs` 的 `Event` 枚举，含只用于重放的 `Unknown`）。",
    "账本对象的状态枚举 22 个、共 97 个值全部出现：案例 3 + 7、资产 3、执行 5、端点信号 12、审批 2 + 3、风险等级 3、"
    "验证结果 4、实例 4、发现 4、延期 3、风险覆盖 5、渗透深度 5、假设 6、目标 4、结算 5、意图 7、缺口 3、战术阶段 3、任务模式 3、盲评 3。",
    "决定转移条件的分类枚举 3 个、共 25 个值全部出现：`OpaqueBlockerKind`（10 种，只有 2 种算瞬时）、`RequiredAxis`"
    "（7 个，全部有结论才升到 Evaluated）、`ExercisedWireAxis`（8 种，0 token 线路足迹）。",
    "进程内控制枚举 16 个、共 60 个值全部出现：`LoopPhase`、`PhaseStopReason`（10 种退出原因）、四个钩子决策、`OperationalGate`、"
    "`GuardAction`、`CompletionGateDecision`、`ArchitectMilestone`、`GraphCommand`、`CuratorMode`、`LeadWakeupDecision`、"
    "`StrategistDecision`、`GraphTaskOutcome`、`FetchOutcome`；另有凭证库档案 active / expired 和反应器触发边 E0–E8。",
    "没有单独画成节点的是三类：并发与路由配置（`PriorityLane`、`ModelRoute`、`EmptyRetryPrompt`、`RuntimeEvent`）；"
    "对象的分类属性（`IntentKind`、`FindingClass`、`SeverityCandidate`、`ActorRole`、`VerificationSpec` 等），它们是字段不是状态机，"
    "会变的几处（严重度只升不降、策展换规约、upsert 改意图类别）在对应分区用文字说明；报错类型。",
])

CARD_ISSUES = _card("rose", "清点时发现的可疑转移（逐条对源码核实；2、3、4、14 另用回环 mock 动态复现，其余未复现）", [
    "`ExecutionStatus::Running` / `PendingApproval` 全仓库零引用：等待审批不是执行记录上的状态，每次执行只追加一条终态记录。",
    "案例停掉后，发现级的手动验证接口（`POST …/findings/{fid}/verify`）仍会把正向重放包发出去（复现用的是默认直连出网；"
    "走案例代理的流量在代理入口另有 Active 检查，那条路径没有复现）：`run_verification` 不查案例状态，"
    "Verifier 也不受运行闸的 Active 约束。随后第一笔账本写入被拒（Case is stopped; reopen before recording new events），"
    "对照请求不再发，执行记录和回执都落不下来。实例级验证接口有状态检查，不受影响。" + REPRO,
    "`FindingVerified` 没有 Signed / Rejected 守卫：对已驳回的发现调验证接口，回执照常追加（状态仍是 Rejected）。"
    "实例验证、升严重度查 Signed，但同样不查 Rejected。Rejected 只对“状态”是终态，对象本身没有冻结。" + REPRO,
    "Inconclusive 回执带当前规约哈希：一次传输错误之后，同一规约不会再被自动选中重验，发现停在 Candidate，"
    "直到有人改规约或手动触发。" + REPRO,
    "租约过期的 Claimed 意图在账本上仍是 Claimed，完成审计把它算作“进行中”；只能靠下一次认领接管，或停任务时统一重开。",
    "意图的终态能改回：`upsert_intent` 可把 Completed / Pruned / Merged 写回 Open；非 Worker 角色还能对已结算意图再次 "
    "`complete_intent` 覆盖状态。",
    "`set_focus_targets` 把失焦的 Open 意图直接写成终态 Pruned，同时记一条“已降级”的延期方向；焦点移回来也不会恢复。",
    "资产被 reject 时，如果 targets 里只剩它这一个，就不会被移出：资产标成 Rejected，目标却留在授权范围内。"
    "内核的判断只是 `targets.len() > 1`；读起来是有意避免案例零目标，这是我的推断，未找到对应说明。",
    "control stop 先拆审批 / 浏览器 / 代理 / 容器，再追加 CaseStopped；追加被拒时返回 409，资源已经拆了。"
    "它也不停任务句柄，反应器继续空转，直到 mission/stop 或下一次 start。",
    "启动任务时自动恢复 / 重开案例的写入失败被忽略，任务照常启动。",
    "`escalation_tier = 1`（注释里叫 Fresh-Eyes Retry）会被写入：新原语唤醒 Parked 意图时内核把它抬到 1，`upsert_intent` 也接受 0–2；"
    "但调度只看是否 `>= 2`，1 和 0 行为相同，这个档位名存实亡。",
    "`Merged` 没有专用写入工具，只能靠规划模型在 upsert 里显式写 status=merged。",
    "`CaseStopped` 内核允许 Lead，但全仓库只有服务端以 Operator 身份写入。",
    "`CasePaused` 没有前置状态守卫：对已暂停的案例再暂停，状态不变，但会多追加一条事件（CaseResumed 有这个守卫）。" + REPRO,
    "报告默认包含未验证的 Candidate（只排除 Rejected），带 CANDIDATE 标签。",
    "核对过、不算问题的一条：审批解决接口不校验 `expected_revision` 是 #2 的既定行为，有回归测试。",
], cls=" wide", numbered=True)

CARDS_HTML = "\n".join([CARD_HOW, CARD_COVER, CARD_ISSUES])
