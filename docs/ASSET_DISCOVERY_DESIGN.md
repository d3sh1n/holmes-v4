# Holmes v4.6.6 独立资产发现子系统设计（Asset Discovery）

> 本设计将「资产发现」与漏洞测试 Case 体系彻底解耦：独立领域模型、独立持久化存储、独立 Discovery Agent 与独立只读工具集。
> 实现位置：
> - Kernel：`crates/holmes-kernel/src/discovery.rs`
> - Runtime 数据源：`crates/holmes-runtime/src/discovery.rs`
> - Agent：`crates/holmes-agent/src/discovery.rs`
> - Server API：`crates/holmes-server/src/routes/discovery.rs`、`crates/holmes-server/src/routes/programs.rs`
> - Web：`web/src/components/ProgramDiscoveryPanel.tsx`、`web/src/components/ProgramWorkbench.tsx`、`web/src/App.tsx`

## 1. 概念边界

| 概念 | 归属 | 作用 |
| :--- | :--- | :--- |
| `AssetInventory` / `AssetRecord` | AssetProgram（`<program>/discovery/inventory.json`） | 权威台账：所有发现资产（discovered / verifying / verified / approved / rejected / archived），本身不是授权 Scope |
| `DiscoveryRun` | AssetProgram（`<program>/discovery/runs/<run_id>.json`） | 可恢复、有硬预算的独立发现任务；不使用 CaseState / Intent / Attempt / E0-E8 |
| `DiscoveryAgent` | holmes-agent | 专属 Agent：0-token 预收集 + 调度只读多源 OSINT 与受控只读 MCP 工具 + 写台账 |
| 测试 Case | 既有 Case 体系 | 仅消费已批准进入 Program Scope 的目标，可从台账一键拉起聚焦扫描 Case |

单向流转接口：

1. **创建项目 → 自动枚举**：`POST /api/programs` 支持 `auto_start_discovery: true`（含 `Organization` / `DomainWildcard` 种子时自动拉起异步 `DiscoveryRun`，无 Provider 时局部成功不回滚项目，前端直跳「资产发现」页）。
2. **台账 → Program Scope（精准粒度投影）**：操作员单条或批量 `approve` 资产时，通过 `target_spec_for_asset_with_options(asset, as_wildcard)` 投影到 `AssetProgram.targets`：
   - `Domain` → `DomainWildcard (*.domain)`；
   - `Subdomain` → 若 `as_wildcard=true` 则 `DomainWildcard (*.sub.domain)`；若已探测到存活且匹配主机的 `liveness.url` 则 `WebOrigin`；否则精准 `HostPort`；
   - `Url` → `WebOrigin`；`Ip` → `HostPort`。
3. **台账 → 扫描 Case**：支持在台账勾选资产后调用 `POST /api/programs/{id}/discovery/launch-scan`（自动批准选中资产、创建聚焦子 Case、写入 `linked_case_ids` 并启动 Mission），或显式开启 `auto_scan_verified_live`（发现完成后自动挑选最多 `auto_scan_max_assets` ≤ 25 个经观测背书且存活的资产派扫）。

## 2. 数据模型（Kernel）

- `AssetRecord`：`id`（`ast-<12hex>` canonical 派生）、`kind`（domain / subdomain / ip / url）、`value`（严格规范化：`Domain`/`Subdomain` 拒绝 IP 字面量与无点单标签）、`root_domain`、`parent_asset_id`、`lifecycle`、`confidence`、`sources`、`attribution`（含 `artifact_hashes`）、`dns`（`ips` / `cname` / `txt` / `ns` / `mx`）、`liveness`（`probed` / `alive` / `status` / `title` / `url` / `server` / `redirect_location`）、`tags`、`notes`、`discovered_by_run_id`、`linked_case_ids`、`promoted_to_scope`。
- 强归属证据种类（`is_deterministic_attribution_kind`）：`rdap_org / rdap / certificate / certificate_transparency / ct / icp / asn / whois / dns_zone / operator`。
- `DiscoveryRun`：`seeds`、`policy`、`status`、`provider_id`、`provider_name`、`model`、`spawned_case_id`、`used_tool_calls`、token 用量、`summary`、`error`、`tool_log`（上限 64 条）。
- `DiscoveryPolicy`：`allow_dns_enum`、`allow_ct_search`、`allow_alt_sources`、`allow_rdap_lookup`、`allow_http_probe`、`allow_mcp_tools`、`auto_scan_verified_live`、`auto_scan_max_assets`（默认 10，范围 1..=25），以及工具调用、步数、子域数、资产数与超时硬上限。
- `DiscoveryStore`：文件锁 + 0600 原子写；`upsert_asset` 合并证据且在新证据补齐强归属时自动将非终态记录升级为 `Verified`（绝不覆盖人工 `Approved`/`Rejected` 决策）；`link_asset_case` 记录关联 Case；`reconcile_stale_runs` 在服务启动与查询/启动前自动清理无活任务的僵尸 `Queued`/`Running` 记录。

## 3. Runtime 数据源与安全门禁

- **RDAP 安全重定向与双形态 jCard**：`discovery_rdap_lookup_with_proxy` 最多手动跟随 3 跳 `https://` 重定向，每跳校验公网 IP 钉扎；同时解析 RFC 7095 jCard `Value::String` 与 `Value::Array`，区分 `registrant_orgs` 与 `registrar_names`，避免将注册商误判为资产归属方。
- **多源子域枚举与 DoH**：`discovery_subdomain_enum` 并行聚合 `crt.sh` + `hackertarget` + `otx` + `urlscan`；`discovery_doh_records` 通过 `dns.alidns.com` / `cloudflare-dns.com` 查询 `CNAME` / `TXT` / `NS` / `MX`。
- **HTTP 存活与大页面标题**：`discovery_http_probe_with_proxy` 采用 `read_prefix`（读取前 64 KiB 即停，不因 >64 KiB 网页丢弃 `<title>`）、`resolve_to_addrs` 多地址公网钉扎，提取 `Server` / `Location`，并自动继承全局 `UpstreamProxyConfig`。
- **批量并发原语**：`discovery_dns_lookup_batch`（上限 50，并发 8）与 `discovery_http_probe_batch`（上限 20，并发 6）。
- **排除规则优先**：`discovery_seeds_allow_host` 始终先校验所有 `DomainWildcard.exclude_hosts`，再放行同组 `Organization` 或 `DomainWildcard` 匹配。

## 4. Discovery Agent 循环与反伪造门禁

- **0-token 预收集**：对非 RFC 2606 保留测试域的 `DomainWildcard` 种子（最多 3 个），在第 1 步 LLM 前并发执行 RDAP + `subdomain_enum` 并登记观测哈希（不扣工具预算）。
- **工具集**：`subdomain_enum`、`ct_search`、`dns_lookup`（支持 `include_records` DoH）、`dns_lookup_batch`、`rdap_lookup`、`http_probe`、`http_probe_batch`、`inventory_upsert_asset`、`inventory_upsert_assets`（单次最多 50 条）、`inventory_search`、`finish_discovery_run`，以及受控透传的只读外部 MCP 情报工具（`mcp__<server>__<tool>`，自动屏蔽浏览器/shell/写操作/漏洞利用类工具）。
- **运行时观测背书（反伪造）**：`RunCounters` 对本轮真实执行的 RDAP / CT / DNS / HTTP / MCP 工具结果计算 BLAKE3 观测哈希；`inventory_upsert_asset(s)` 要求强归属种类必须命中本轮真实观测（且禁止 Agent 自填 `operator`，禁止在纯 `Organization` 种子下用隐私隐藏仅见注册商的 RDAP 冒充归属），命中时自动写入 `artifact_hashes`，未命中时将种类降级为 `unverified_<kind>` 并封顶为 `verifying / medium`。
- **防死锁与可中断**：外层错误包装确保任意异常均落盘 `Failed`；预算耗尽后拒绝调用不再累加 `used_tool_calls`，并给 LLM 一次仅含 `finish_discovery_run` 的收尾回合；默认 `max_tokens=8192`，遇到 `reasoning_exhausted` 自动升级至 `16384` 重试 1 次；`tokio::select!` 监听取消信号毫秒级打断在途 LLM/工具调用。

## 5. Server API

```text
POST /api/programs
       body { ..., auto_start_discovery?, discovery_provider_id?, discovery_model?,
              discovery_max_tool_calls?, discovery_auto_scan_verified_live? }
       -> 201 { ...AssetProgram, discovery_launch?: { started, reason?, detail?, run? } }

GET  /api/programs/{program_id}/discovery
       -> { program_id, inventory, stats, runs, running_run_id }

POST /api/programs/{program_id}/discovery/start
       body { provider_id?, model?, seed_target_keys?, max_tool_calls?, max_agent_steps?,
              max_assets_per_run?, max_subdomains_per_run?, allow_http_probe?, allow_dns_enum?,
              allow_ct_search?, allow_alt_sources?, allow_rdap_lookup?, allow_mcp_tools?,
              auto_scan_verified_live?, auto_scan_max_assets? }

POST /api/programs/{program_id}/discovery/runs/{run_id}/cancel
POST /api/programs/{program_id}/inventory/{asset_id}/decision
       body { decision: "approve"|"reject", reason?, as_wildcard? }

POST /api/programs/{program_id}/inventory/batch-decision
       body { asset_ids: [...], decision: "approve"|"reject", reason?, as_wildcard? }

POST /api/programs/{program_id}/discovery/launch-scan
       body { asset_ids: [...], objective?, case_id?, provider_id?, as_wildcard?, auto_start? }
```

- `AppState::new` 启动时自动调用 `reconcile_stale_runs` 清理重启前遗留的僵尸任务。
- `DELETE /api/programs/{program_id}` 删除目录前先取消并等待该项目的所有活跃 Discovery 任务退出。

## 6. Web UI

- 新建资产项目向导（`App.tsx`）在含 `organization` / `domain_wildcard` 目标时默认勾选「创建后自动启动 OSINT 资产发现」，提供可选「核验存活后自动拉起扫描 Case」开关及纯中文简称非阻断别名/MCP 提示；创建后直跳 `#/program/<id>/discovery`（`VALID_PROG_TABS` 已包含 `"discovery"`）。
- `ProgramDiscoveryPanel` 提供编排参数（Provider、预算、子域源/MCP/自动派扫开关、多选种子增量跑）、可展开实时 `tool_log`、多维筛选（关键词/生命周期/类型/仅存活）、观测背书标记、分页加载、多选批量批准/排除及一键拉起扫描 Case。
