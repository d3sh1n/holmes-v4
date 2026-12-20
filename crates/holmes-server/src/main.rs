//! Holmes v4 CLI & single-binary Web Command Center entrypoint (`holmes`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use holmes_agent::bench_enterprise::{
    EvalConfig, EvalLlm, parse_eval_flags, plan_lines, render_markdown, ruler_self_check, run_eval,
    self_check_exit_code,
};
use holmes_agent::bench_tsec::{
    TSEC_MAX_CONCURRENT_CONTAINERS, TsecRunnerConfig, rewrite_tsec_gateway_url, run_tsec_benchmark,
};
use holmes_agent::{ProviderConfig, ProviderKind, TieredModels, build_provider};
use holmes_kernel::{BoundaryPolicy, CaseStore, Goal, GoalStatus, TargetSpec};
use holmes_server::auth::generate_operator_token;
use holmes_server::{AppState, VERSION, build_router, report};

fn print_cli_help() {
    println!(
        "Holmes v{VERSION} CLI\n\
         Usage:\n  \
           holmes serve [--root DIR] [--host IP] [--port PORT] [--token TOKEN]   # Or positional: holmes serve [DIR] [PORT]\n  \
           holmes tools <status|install|wordlists|doctor> [--root DIR] [--all] [--tool NAME] [--tier TIER] [--mirror URL]\n  \
           holmes browser <install|status|doctor> [--root DIR] [--mirror URL]     # Manage isolated standalone Chrome for Testing runtime\n  \
           holmes browser-pack [--root DIR]                          # Alias: package/download isolated browser runtime\n  \
           holmes bench tsec [OPTIONS]                               # Target-range testing adapter for TSecBench\n  \
           holmes eval-ablation [OPTIONS]                            # Ablation ruler on a loopback synthetic enterprise target\n  \
           holmes open <CASE_DIR> <CASE_ID> <OBJECTIVE> [TARGET_OR_FLAGS]\n    \
             Flags: --org <NAME> | --wildcard <*.domain> | --origin <URL> | --host <HOST[:PORT]> |\n    \
                    --cidr <CIDR> | --repo <PATH> | --goal <TITLE>\n  \
           holmes status <CASE_DIR>\n  \
           holmes trace <CASE_DIR>                                   # Inspect LLM & tool execution diagnostics\n  \
           holmes traffic-import --case <CASE_ID_OR_DIR> --file <HAR_PATH> [--strict]\n  \
           holmes report <CASE_DIR> [md|json|sarif]"
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "holmes_server=info,holmes_agent=info".into()),
        )
        .init();

    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "serve".into());

    match cmd.as_str() {
        "-h" | "--help" | "help" => {
            print_cli_help();
            return Ok(());
        }
        "-V" | "--version" | "version" => {
            println!("holmes {VERSION}");
            return Ok(());
        }
        "serve" => {
            let rest: Vec<String> = args.collect();
            let mut root: Option<PathBuf> = None;
            let mut bind_ip: std::net::IpAddr = std::env::var("HOLMES_BIND_HOST")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|s| {
                    s.trim()
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| format!("invalid HOLMES_BIND_HOST '{s}'"))
                })
                .transpose()?
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            let mut port: u16 = 8090;
            let mut explicit_token: Option<String> = None;
            let mut pos_idx = 0usize;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "-h" | "--help" => {
                        print_cli_help();
                        return Ok(());
                    }
                    "--root" | "--data-dir" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--root requires a directory path")?;
                        root = Some(PathBuf::from(val));
                    }
                    "--host" | "--bind" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or("--host requires an IP address (e.g. 127.0.0.1 or 0.0.0.0)")?;
                        bind_ip = val
                            .parse()
                            .map_err(|_| format!("invalid bind IP '{val}'"))?;
                    }
                    "-p" | "--port" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--port requires a port number")?;
                        port = val.parse().map_err(|_| format!("invalid port '{val}'"))?;
                    }
                    "--token" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or("--token requires a value (>= 16 chars)")?;
                        if val.len() < 16 {
                            return Err("operator token must be at least 16 characters".into());
                        }
                        explicit_token = Some(val.clone());
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!(
                            "unknown flag '{flag}' for `holmes serve` (supported: --root, --host, --port, --token)"
                        )
                        .into());
                    }
                    positional => {
                        if pos_idx == 0 {
                            root = Some(PathBuf::from(positional));
                        } else if pos_idx == 1 {
                            port = positional
                                .parse()
                                .map_err(|_| format!("invalid port '{positional}'"))?;
                        } else {
                            return Err(format!("unexpected argument '{positional}'").into());
                        }
                        pos_idx += 1;
                    }
                }
                i += 1;
            }
            let root = root.unwrap_or_else(default_platform_root);
            let (token, token_generated) = match explicit_token {
                Some(tok) => (tok, false),
                None => match std::env::var("HOLMES_OPERATOR_TOKEN") {
                    Ok(env_tok) if !env_tok.is_empty() => {
                        if env_tok.len() < 16 {
                            return Err(
                                "HOLMES_OPERATOR_TOKEN must be at least 16 characters".into()
                            );
                        }
                        (env_tok, false)
                    }
                    _ => (generate_operator_token(), true),
                },
            };

            let addr = SocketAddr::new(bind_ip, port);
            let listener = tokio::net::TcpListener::bind(addr).await?;
            let bound = listener.local_addr()?;

            let state = AppState::new(&root, token.clone())?.with_bound_addr(bound);
            tokio::spawn(async {
                holmes_runtime::DockerSandbox::cleanup_all_orphan_containers().await;
            });
            let _scheduler_handle =
                holmes_server::scheduler::spawn_discovery_scheduler(state.clone());
            state.reconnect_saved_mcp_servers().await;
            let app = build_router(state);

            println!("Holmes v{VERSION} — AI-Native Security Research Platform");
            println!("Platform root : {}", root.display());
            println!("Console URL   : http://{bound}/");
            if token_generated {
                println!("Operator Token: {token}");
            } else {
                println!(
                    "Operator Token: (supplied via --token / HOLMES_OPERATOR_TOKEN; hidden from stdout)"
                );
            }
            if bound.ip().is_loopback() {
                println!(
                    "(Loopback-only bind · Host DNS-Rebinding guard · Bearer Auth enforced on all /api/* routes)"
                );
            } else {
                println!(
                    "(Network bind {} · Port-pinned Host guard · Bearer Auth enforced on all /api/* routes)",
                    bound.ip()
                );
            }

            axum::serve(listener, app).await?;
        }
        "tools" => {
            let sub = args.next().unwrap_or_else(|| "status".into());
            let rest: Vec<String> = args.collect();
            let mut root: Option<PathBuf> = None;
            let mut mirror: Option<String> = None;
            let mut selected_tools: Vec<String> = Vec::new();
            let mut install_all = false;
            let mut selected_tiers: Vec<holmes_kernel::WordlistTier> = Vec::new();
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" | "--data-dir" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--root requires a directory path")?;
                        root = Some(PathBuf::from(val));
                    }
                    "--mirror" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--mirror requires a base URL")?;
                        mirror = Some(val.clone());
                    }
                    "--all" => {
                        install_all = true;
                    }
                    "--tool" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--tool requires a tool name")?;
                        for t in val.split(',') {
                            let clean = t.trim().to_ascii_lowercase();
                            if !clean.is_empty() {
                                selected_tools.push(clean);
                            }
                        }
                    }
                    "--tier" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or("--tier requires quick | standard | deep | all")?;
                        for part in val.split(',') {
                            match part.trim().to_ascii_lowercase().as_str() {
                                "quick" => selected_tiers.push(holmes_kernel::WordlistTier::Quick),
                                "standard" => {
                                    selected_tiers.push(holmes_kernel::WordlistTier::Standard)
                                }
                                "deep" => selected_tiers.push(holmes_kernel::WordlistTier::Deep),
                                "all" => {
                                    selected_tiers.push(holmes_kernel::WordlistTier::Quick);
                                    selected_tiers.push(holmes_kernel::WordlistTier::Standard);
                                    selected_tiers.push(holmes_kernel::WordlistTier::Deep);
                                }
                                other => {
                                    return Err(format!(
                                        "unknown wordlist tier '{other}' (expected quick|standard|deep|all)"
                                    )
                                    .into());
                                }
                            }
                        }
                    }
                    "-h" | "--help" => {
                        println!(
                            "Usage: holmes tools <status|install|wordlists|doctor> [--root DIR] [--all] [--tool NAME] [--tier quick|standard|deep|all] [--mirror URL]"
                        );
                        return Ok(());
                    }
                    pos if !pos.starts_with('-') && root.is_none() => {
                        root = Some(PathBuf::from(pos));
                    }
                    other => {
                        return Err(
                            format!("unknown argument '{other}' for `holmes tools {sub}`").into(),
                        );
                    }
                }
                i += 1;
            }
            let root = root.unwrap_or_else(default_platform_root);
            match sub.as_str() {
                "status" => {
                    let st = holmes_runtime::local_toolchain_status(&root);
                    println!("{}", serde_json::to_string_pretty(&st)?);
                }
                "doctor" => {
                    let rep = holmes_runtime::local_toolchain_doctor(&root).await;
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                    if !rep.ok {
                        std::process::exit(1);
                    }
                }
                "install" => {
                    let tools_to_install: Vec<String> = if install_all {
                        holmes_runtime::ALL_MANAGED_DISCOVERY_TOOLS
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect()
                    } else if selected_tools.is_empty() {
                        holmes_runtime::CORE_DISCOVERY_TOOLS
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect()
                    } else {
                        selected_tools
                    };
                    let mut results = Vec::new();
                    let mut any_failed = false;
                    for t in tools_to_install {
                        match holmes_runtime::install_managed_tool(
                            &root,
                            &t,
                            mirror.as_deref(),
                            None,
                        )
                        .await
                        {
                            Ok(st) => results.push(serde_json::json!({
                                "tool": t,
                                "ok": true,
                                "status": st,
                            })),
                            Err(err) => {
                                any_failed = true;
                                results.push(serde_json::json!({
                                    "tool": t,
                                    "ok": false,
                                    "error": err.to_string(),
                                }));
                            }
                        }
                    }
                    println!("{}", serde_json::to_string_pretty(&results)?);
                    if any_failed {
                        std::process::exit(1);
                    }
                }
                "wordlists" => {
                    let tiers = if selected_tiers.is_empty() {
                        vec![
                            holmes_kernel::WordlistTier::Quick,
                            holmes_kernel::WordlistTier::Standard,
                        ]
                    } else {
                        selected_tiers
                    };
                    let mut results = Vec::new();
                    let mut any_failed = false;
                    for tier in tiers {
                        match holmes_runtime::sync_managed_wordlist(
                            &root,
                            tier,
                            mirror.as_deref(),
                            None,
                        )
                        .await
                        {
                            Ok(st) => results.push(serde_json::json!({
                                "tier": tier.as_str(),
                                "ok": true,
                                "status": st,
                            })),
                            Err(err) => {
                                any_failed = true;
                                results.push(serde_json::json!({
                                    "tier": tier.as_str(),
                                    "ok": false,
                                    "error": err.to_string(),
                                }));
                            }
                        }
                    }
                    println!("{}", serde_json::to_string_pretty(&results)?);
                    if any_failed {
                        std::process::exit(1);
                    }
                }
                other => {
                    return Err(format!(
                        "unknown subcommand '{other}' for `holmes tools` (expected: status | install | wordlists | doctor)"
                    )
                    .into());
                }
            }
        }
        "browser" => {
            let sub = args.next().unwrap_or_else(|| "status".into());
            let rest: Vec<String> = args.collect();
            let mut root: Option<PathBuf> = None;
            let mut mirror: Option<String> = None;
            let mut expected_sha256: Option<String> = None;
            let mut force = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" | "--data-dir" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--root requires a directory path")?;
                        root = Some(PathBuf::from(val));
                    }
                    "--mirror" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--mirror requires a base URL")?;
                        mirror = Some(val.clone());
                    }
                    "--sha256" => {
                        i += 1;
                        let val = rest
                            .get(i)
                            .ok_or("--sha256 requires a 64-char hex digest")?;
                        expected_sha256 = Some(val.clone());
                    }
                    "--force" => {
                        force = true;
                    }
                    "-h" | "--help" => {
                        println!(
                            "Usage: holmes browser <install|status|doctor> [--root DIR] [--mirror URL] [--sha256 HEX] [--force]"
                        );
                        return Ok(());
                    }
                    pos if !pos.starts_with('-') && root.is_none() => {
                        root = Some(PathBuf::from(pos));
                    }
                    other => {
                        return Err(format!(
                            "unknown argument '{other}' for `holmes browser {sub}`"
                        )
                        .into());
                    }
                }
                i += 1;
            }
            let root = root.unwrap_or_else(default_platform_root);
            match sub.as_str() {
                "status" => {
                    let st = holmes_runtime::browser_status(Some(&root));
                    println!("{}", serde_json::to_string_pretty(&st)?);
                }
                "doctor" => {
                    let rep = holmes_runtime::browser_doctor(Some(&root));
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                    if !rep.ok {
                        std::process::exit(1);
                    }
                }
                "install" => {
                    let st = holmes_runtime::browser_install(
                        &root,
                        holmes_runtime::BrowserInstallOptions {
                            mirror_base_url: mirror,
                            expected_sha256,
                            target_platform: None,
                            force,
                        },
                    )
                    .await?;
                    println!("{}", serde_json::to_string_pretty(&st)?);
                }
                other => {
                    return Err(format!(
                        "unknown subcommand '{other}' for `holmes browser` (expected: install | status | doctor)"
                    )
                    .into());
                }
            }
        }
        "browser-pack" => {
            let rest: Vec<String> = args.collect();
            let mut root: Option<PathBuf> = None;
            let mut mirror: Option<String> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" | "--data-dir" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--root requires a directory path")?;
                        root = Some(PathBuf::from(val));
                    }
                    "--mirror" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--mirror requires a base URL")?;
                        mirror = Some(val.clone());
                    }
                    pos if !pos.starts_with('-') && root.is_none() => {
                        root = Some(PathBuf::from(pos));
                    }
                    other => {
                        return Err(format!(
                            "unknown argument '{other}' for `holmes browser-pack`"
                        )
                        .into());
                    }
                }
                i += 1;
            }
            let root = root.unwrap_or_else(default_platform_root);
            let mut st = holmes_runtime::browser_status(Some(&root));
            if (!st.ready || mirror.is_some())
                && let Ok(installed) = holmes_runtime::browser_install(
                    &root,
                    holmes_runtime::BrowserInstallOptions {
                        mirror_base_url: mirror,
                        expected_sha256: None,
                        target_platform: None,
                        force: false,
                    },
                )
                .await
            {
                st = installed;
            }
            let rt = holmes_runtime::ensure_bundled_browser_runtime(&root, !st.ready)?;
            println!("{}", serde_json::to_string_pretty(&rt)?);
        }
        "bench" => {
            let sub = args.next().unwrap_or_default();
            if sub != "tsec" {
                eprintln!(
                    "Usage: holmes bench tsec [--base-url URL] [--token TOKEN] [--work-dir DIR] \
                     [--concurrency 1..3] [--timeout SECS] [--workers N] [--only code1,code2] \
                     [--limit N] [--tsec-gateway] [--skip-vpn-check] [--allow-hints] \
                     [--no-proxy] [--no-swarm] [--no-strategist]"
                );
                std::process::exit(2);
            }
            run_bench_tsec_cli(args.collect()).await?;
        }
        "eval-ablation" => {
            run_eval_ablation_cli(args.collect()).await?;
        }
        "status" => {
            let case_dir = args.next().ok_or("usage: holmes status <CASE_DIR>")?;
            let overview = CaseStore::new(case_dir).overview()?;
            println!("{}", serde_json::to_string_pretty(&overview)?);
        }
        "trace" => {
            let case_dir = args.next().ok_or("usage: holmes trace <CASE_DIR>")?;
            print_case_trace(&PathBuf::from(case_dir))?;
        }
        "traffic-import" => {
            run_traffic_import_cli(args.collect())?;
        }
        "report" => {
            let case_dir = args
                .next()
                .ok_or("usage: holmes report <CASE_DIR> [md|json|sarif]")?;
            let fmt = args.next().unwrap_or_else(|| "md".into());
            let store = CaseStore::new(case_dir);
            let state = store.read_arc()?;
            match fmt.as_str() {
                "json" => println!(
                    "{}",
                    report::json_report_with_store_and_options(
                        &state,
                        Some(&store),
                        report::ReportExportOptions::default()
                    )
                ),
                "sarif" => println!(
                    "{}",
                    report::sarif_report_with_store_and_options(
                        &state,
                        Some(&store),
                        report::ReportExportOptions::default()
                    )
                ),
                _ => println!(
                    "{}",
                    report::markdown_report_with_store(&state, Some(&store))
                ),
            }
        }
        "open" => {
            let case_dir = args
                .next()
                .ok_or("usage: holmes open <CASE_DIR> <CASE_ID> <OBJECTIVE> [TARGET_OR_FLAGS]")?;
            let case_id = args.next().ok_or("missing CASE_ID")?;
            let objective = args.next().ok_or("missing OBJECTIVE")?;
            let rest: Vec<String> = args.collect();
            let mut targets: Vec<TargetSpec> = Vec::new();
            let mut goals: Vec<String> = Vec::new();
            let mut program_id: Option<String> = None;
            let mut cli_ignore_risk: Option<bool> = None;
            let mut cli_isolate_scope: Option<bool> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--program" => {
                        i += 1;
                        program_id = Some(rest.get(i).ok_or("--program requires an ID")?.clone());
                    }
                    "--ignore-risk" => {
                        cli_ignore_risk = Some(true);
                    }
                    "--isolate-scope" => {
                        cli_isolate_scope = Some(true);
                    }
                    "--shared-scope" | "--shared-program-scope" => {
                        cli_isolate_scope = Some(false);
                    }
                    "--org" => {
                        i += 1;
                        let name = rest.get(i).ok_or("--org requires a name")?.clone();
                        let slug = holmes_kernel::sanitize_slug(&name);
                        let id = if slug.is_empty() {
                            format!("org-{}", targets.len() + 1)
                        } else {
                            format!("org-{slug}")
                        };
                        targets.push(TargetSpec::Organization {
                            id,
                            name,
                            aliases: Vec::new(),
                            icp_or_asn: None,
                            notes: None,
                        });
                    }
                    "--wildcard" => {
                        i += 1;
                        let raw = rest.get(i).ok_or("--wildcard requires a *.domain")?.clone();
                        let pattern = if raw.starts_with("*.") {
                            raw
                        } else {
                            format!("*.{}", raw.trim_start_matches('.'))
                        };
                        targets.push(TargetSpec::DomainWildcard {
                            pattern,
                            exclude_hosts: Vec::new(),
                            notes: None,
                        });
                    }
                    "--origin" => {
                        i += 1;
                        let origin = rest.get(i).ok_or("--origin requires a URL")?.clone();
                        targets.push(TargetSpec::WebOrigin {
                            origin,
                            notes: None,
                        });
                    }
                    "--host" => {
                        i += 1;
                        let val = rest.get(i).ok_or("--host requires host[:port]")?;
                        let trimmed = val.trim();
                        let (host, port) = if let Some(rest_v6) = trimmed.strip_prefix('[') {
                            if let Some((v6, p_str)) = rest_v6.split_once("]:") {
                                let p = p_str
                                    .parse::<u16>()
                                    .map_err(|_| format!("invalid port in --host '{val}'"))?;
                                (v6.to_string(), Some(p))
                            } else if let Some(v6) = rest_v6.strip_suffix(']') {
                                (v6.to_string(), None)
                            } else {
                                return Err(format!("invalid bracketed IPv6 --host '{val}'").into());
                            }
                        } else {
                            match trimmed.rsplit_once(':') {
                                Some((h, p)) if !h.contains(':') => {
                                    let parsed_p = p
                                        .parse::<u16>()
                                        .map_err(|_| format!("invalid port in --host '{val}'"))?;
                                    (h.to_string(), Some(parsed_p))
                                }
                                _ => (trimmed.to_string(), None),
                            }
                        };
                        targets.push(TargetSpec::HostPort {
                            host,
                            port,
                            protocol: None,
                        });
                    }
                    "--cidr" => {
                        i += 1;
                        let cidr = rest.get(i).ok_or("--cidr requires a CIDR")?.clone();
                        targets.push(TargetSpec::Cidr { cidr, notes: None });
                    }
                    "--repo" => {
                        i += 1;
                        let path = rest.get(i).ok_or("--repo requires a path")?.clone();
                        targets.push(TargetSpec::RepoPath {
                            id: format!("repo-{}", targets.len() + 1),
                            path,
                            commit: None,
                            bound_web_origin: None,
                        });
                    }
                    "--goal" => {
                        i += 1;
                        let title = rest.get(i).ok_or("--goal requires a title")?.clone();
                        goals.push(title);
                    }
                    positional if !positional.starts_with('-') => {
                        if positional.starts_with("http://") || positional.starts_with("https://") {
                            targets.push(TargetSpec::WebOrigin {
                                origin: positional.to_string(),
                                notes: None,
                            });
                        } else if positional.starts_with("*.") {
                            targets.push(TargetSpec::DomainWildcard {
                                pattern: positional.to_string(),
                                exclude_hosts: Vec::new(),
                                notes: None,
                            });
                        } else {
                            targets.push(TargetSpec::Organization {
                                id: format!("org-{}", targets.len() + 1),
                                name: positional.to_string(),
                                aliases: Vec::new(),
                                icp_or_asn: None,
                                notes: None,
                            });
                        }
                    }
                    other => {
                        return Err(format!("unknown `holmes open` flag '{other}'").into());
                    }
                }
                i += 1;
            }
            if targets.is_empty() {
                return Err(
                    "missing target (supply <WEB_ORIGIN/WILDCARD/ORG> or --org / --wildcard / --origin / --host / --cidr / --repo)"
                        .into(),
                );
            }
            let store = CaseStore::new(&case_dir);
            targets = holmes_kernel::expand_target_specs(targets)?;
            let mut policy = BoundaryPolicy::default();
            let mut resolved_prog_name: Option<String> = None;
            let effective_isolate = if program_id.is_some() {
                cli_isolate_scope.unwrap_or(false)
            } else {
                cli_isolate_scope
                    .unwrap_or_else(|| targets.iter().all(|t| !t.is_broad_estate_target()))
            };
            policy.isolate_case_scope = effective_isolate;
            if program_id.is_none() && effective_isolate {
                let mut dummy = holmes_kernel::CaseState {
                    case_id: case_id.to_string(),
                    ..Default::default()
                };
                for t in &targets {
                    dummy.targets.insert(t.canonical_key(), t.clone());
                }
                let (_, derived_name) = holmes_kernel::derive_program_seed_from_case(&dummy);
                if !derived_name.trim().is_empty() {
                    resolved_prog_name = Some(derived_name);
                }
                program_id = Some(holmes_kernel::derive_isolated_program_id(&case_id));
            }
            if let Some(ref pid) = program_id {
                let mut prog_roots = Vec::new();
                if let Ok(custom_root) = std::env::var("HOLMES_ROOT")
                    && !custom_root.trim().is_empty()
                {
                    prog_roots.push(PathBuf::from(custom_root.trim()).join("platform/programs"));
                }
                if let Some(parent) = PathBuf::from(&case_dir).parent() {
                    prog_roots.push(parent.join("platform/programs"));
                }
                prog_roots.push(default_platform_root().join("platform/programs"));
                for proot in prog_roots {
                    let pstore = holmes_kernel::AssetProgramStore::new(proot);
                    if let Ok(prog) = pstore.load(pid) {
                        policy.auto_promote_high_confidence_assets = if effective_isolate {
                            false
                        } else {
                            prog.auto_promote_high_confidence_assets
                        };
                        policy.osint_allowed_hosts = prog.osint_allowed_hosts;
                        policy.web_intel = prog.web_intel;
                        policy.ignore_risk_approvals = prog.ignore_risk_approvals;
                        let trimmed = prog.name.trim().to_string();
                        if !trimmed.is_empty() {
                            resolved_prog_name = Some(trimmed);
                        }
                        break;
                    }
                }
            }
            if effective_isolate {
                policy.auto_promote_high_confidence_assets = false;
            }
            if let Some(ignore_risk) = cli_ignore_risk {
                policy.ignore_risk_approvals = ignore_risk;
            }
            let focus_keys: Vec<String> = targets.iter().map(TargetSpec::canonical_key).collect();
            let opened = store.open_case_in_program(
                case_id,
                objective,
                targets,
                policy,
                program_id,
                resolved_prog_name,
                focus_keys,
            )?;
            for (idx, title) in goals.into_iter().enumerate() {
                let _ = store.upsert_goal(
                    holmes_kernel::ActorRole::Operator,
                    "operator",
                    Goal {
                        id: format!("goal-{}", idx + 1),
                        parent_id: None,
                        title,
                        target: None,
                        status: GoalStatus::Open,
                        assigned_to: None,
                        priority: (90_i32).saturating_sub((idx as i32) * 10),
                        created_by_role: Some(holmes_kernel::ActorRole::Operator),
                        updated_at_revision: 0,
                    },
                );
            }
            let rev = store
                .overview()
                .map(|o| o.revision)
                .unwrap_or(opened.revision);
            println!("Opened Case {} at revision {}", opened.case_id, rev);
        }
        _ => {
            print_cli_help();
            std::process::exit(2);
        }
    }
    Ok(())
}

async fn run_bench_tsec_cli(flags: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let mut base_url = std::env::var("BENCHMARK_BASE_URL").unwrap_or_default();
    let mut token = std::env::var("BENCHMARK_TOKEN").unwrap_or_default();
    let mut work_dir = std::env::var("HOLMES_TSEC_WORK_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            default_platform_root()
                .join("tsec-runs")
                .join(format!("run-{ts}"))
        });
    let mut concurrency: usize = std::env::var("HOLMES_TSEC_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(TSEC_MAX_CONCURRENT_CONTAINERS);
    let mut timeout_secs: u64 = std::env::var("HOLMES_TSEC_TIMEOUT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);
    let mut workers: u32 = std::env::var("HOLMES_TSEC_WORKERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let mut only_challenges: Option<Vec<String>> = std::env::var("HOLMES_TSEC_ONLY")
        .ok()
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let mut max_challenges: Option<usize> = std::env::var("HOLMES_TSEC_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok());
    let mut use_gateway = env_flag("HOLMES_TSEC_GATEWAY");
    let mut skip_vpn_check = env_flag("HOLMES_TSEC_SKIP_VPN_CHECK");
    let mut allow_hints = env_flag("HOLMES_TSEC_ALLOW_HINTS");
    let mut enable_proxy = !env_flag("HOLMES_TSEC_NO_PROXY");
    let mut enable_swarm = !env_flag("HOLMES_TSEC_NO_SWARM");
    let mut enable_strategist = !env_flag("HOLMES_TSEC_NO_STRATEGIST");
    let mut enable_web_intel = env_flag("HOLMES_TSEC_WEB_INTEL");

    let mut idx = 0;
    while idx < flags.len() {
        match flags[idx].as_str() {
            "--base-url" => {
                idx += 1;
                base_url = flags.get(idx).cloned().unwrap_or_default();
            }
            "--token" => {
                idx += 1;
                token = flags.get(idx).cloned().unwrap_or_default();
            }
            "--work-dir" => {
                idx += 1;
                if let Some(v) = flags.get(idx) {
                    work_dir = PathBuf::from(v);
                }
            }
            "--concurrency" => {
                idx += 1;
                if let Some(v) = flags.get(idx).and_then(|s| s.parse().ok()) {
                    concurrency = v;
                }
            }
            "--timeout" => {
                idx += 1;
                if let Some(v) = flags.get(idx).and_then(|s| s.parse().ok()) {
                    timeout_secs = v;
                }
            }
            "--workers" => {
                idx += 1;
                if let Some(v) = flags.get(idx).and_then(|s| s.parse().ok()) {
                    workers = v;
                }
            }
            "--only" => {
                idx += 1;
                if let Some(v) = flags.get(idx) {
                    only_challenges = Some(
                        v.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect(),
                    );
                }
            }
            "--limit" => {
                idx += 1;
                max_challenges = flags.get(idx).and_then(|s| s.parse().ok());
            }
            "--tsec-gateway" => use_gateway = true,
            "--skip-vpn-check" => skip_vpn_check = true,
            "--allow-hints" => allow_hints = true,
            "--no-proxy" => enable_proxy = false,
            "--no-swarm" => enable_swarm = false,
            "--no-strategist" => enable_strategist = false,
            "--enable-web-intel" => enable_web_intel = true,
            "--no-web-intel" => enable_web_intel = false,
            other => {
                return Err(format!("unknown flag for `holmes bench tsec`: {other}").into());
            }
        }
        idx += 1;
    }

    if base_url.trim().is_empty() || token.trim().is_empty() {
        return Err(
            "BENCHMARK_BASE_URL and BENCHMARK_TOKEN must be set via env or --base-url / --token"
                .into(),
        );
    }

    let mut prov_cfg = resolve_bench_provider_from_env()?;
    if use_gateway {
        prov_cfg.base_url = rewrite_tsec_gateway_url(&prov_cfg.base_url);
    }
    let strong_provider = build_provider(&prov_cfg)?;
    let fast_model = prov_cfg
        .fast_model
        .clone()
        .unwrap_or_else(|| prov_cfg.default_model.clone());
    let models = TieredModels {
        strong_provider: Arc::clone(&strong_provider),
        strong_model: prov_cfg.default_model.clone(),
        fast_provider: strong_provider,
        fast_model: fast_model.clone(),
        verifier_model_label: Some(prov_cfg.default_model.clone()),
    };

    println!("Holmes v{VERSION} — TSecBench Target-Testing Harness");
    println!("Benchmark URL : {base_url}");
    println!("Work dir      : {}", work_dir.display());
    println!(
        "Model config  : {} ({:?}) | strong={} | fast={} | endpoint={}",
        prov_cfg.name, prov_cfg.kind, prov_cfg.default_model, fast_model, prov_cfg.base_url
    );
    println!(
        "Scheduling    : max_challenges={} | workers/challenge={} | timeout={}s | proxy={}",
        concurrency.clamp(1, TSEC_MAX_CONCURRENT_CONTAINERS),
        workers,
        timeout_secs,
        enable_proxy
    );

    let mut search_candidates = vec![prov_cfg.clone()];
    holmes_server::append_search_provider(
        &mut search_candidates,
        holmes_server::xai_search_provider_from_env(),
    );
    let mut runner_cfg = TsecRunnerConfig::new(base_url, token, work_dir.clone(), models);
    runner_cfg.max_concurrent_challenges = concurrency;
    runner_cfg.per_challenge_timeout_secs = timeout_secs;
    runner_cfg.workers_per_challenge = workers;
    runner_cfg.enable_proxy = enable_proxy;
    runner_cfg.enable_swarm = enable_swarm;
    runner_cfg.enable_strategist = enable_strategist;
    runner_cfg.enable_web_intel = enable_web_intel;
    runner_cfg.web_intel = if enable_web_intel {
        holmes_agent::backend_from_providers(&search_candidates)
    } else {
        None
    };
    runner_cfg.allow_hints = allow_hints;
    runner_cfg.skip_vpn_check = skip_vpn_check;
    runner_cfg.only_challenges = only_challenges;
    runner_cfg.max_challenges = max_challenges;

    let report = run_tsec_benchmark(runner_cfg).await?;
    println!("\n=== TSecBench Summary ===");
    println!(
        "Solved        : {}/{} challenges ({}/{} flags) | score={}",
        report.challenges_solved,
        report.challenges_attempted,
        report.flags_captured,
        report.flags_total,
        report.total_awarded_score
    );
    let bench_cache_pct = if report.total_usage.input_tokens == 0 {
        0.0
    } else {
        (((report
            .total_usage
            .cached_input_tokens
            .min(report.total_usage.input_tokens) as f64)
            * 1000.0)
            / (report.total_usage.input_tokens as f64))
            .round()
            / 10.0
    };
    println!(
        "Token usage   : {} in ({} cached, {:.1}% hit) / {} out ({} LLM calls) in {:.1}s",
        report.total_usage.input_tokens,
        report.total_usage.cached_input_tokens,
        bench_cache_pct,
        report.total_usage.output_tokens,
        report.total_usage.llm_calls,
        report.elapsed_secs
    );
    println!(
        "Full report   : {}",
        work_dir.join("tsec-report.json").display()
    );
    Ok(())
}

/// `holmes eval-ablation`: measure the Phase 4 subsystems on a synthetic target.
/// `--self-check` spends zero tokens and must pass before any real-model number
/// produced by this ruler is trusted.
async fn run_eval_ablation_cli(flags: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let cli = parse_eval_flags(&flags)?;
    if cli.self_check {
        println!("Holmes v{VERSION} — eval ruler self-check (zero tokens, loopback only)");
        let checks = ruler_self_check().await?;
        for c in &checks {
            println!(
                "{} {} — {}",
                if c.passed { "PASS" } else { "FAIL" },
                c.name,
                c.detail
            );
        }
        let passed = checks.iter().filter(|c| c.passed).count();
        println!("Ruler self-check: {passed}/{} passed", checks.len());
        std::process::exit(self_check_exit_code(&checks));
    }

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (model_label, llm) = if cli.scripted {
        (
            "scripted-zero-token".to_string(),
            EvalLlm::Scripted {
                prober: Arc::new(holmes_agent::bench_enterprise::ScriptedProber::default()),
            },
        )
    } else {
        let prov_cfg = resolve_bench_provider_from_env()?;
        let label = prov_cfg.default_model.clone();
        (
            label,
            EvalLlm::Real {
                provider: prov_cfg.clone(),
                prober: None,
            },
        )
    };
    let out_root = cli.out_dir.clone().unwrap_or_else(|| {
        default_platform_root()
            .join("eval-ablation")
            .join(format!("run-{ts}"))
    });
    let web_intel = if cli.scripted || !cli.enable_web_intel {
        None
    } else {
        let mut candidates = Vec::new();
        if let EvalLlm::Real { ref provider, .. } = llm {
            candidates.push(provider.clone());
        }
        holmes_server::append_search_provider(
            &mut candidates,
            holmes_server::xai_search_provider_from_env(),
        );
        holmes_agent::backend_from_providers(&candidates)
    };
    let eval_cfg = EvalConfig {
        arms: cli.arms.clone(),
        runs: cli.runs,
        timeout_secs: cli.timeout_secs,
        idle_stop_secs: cli
            .idle_stop_secs
            .or(Some(if cli.scripted { 4 } else { 60 })),
        workers: cli.workers,
        // The scripted plan is longer than 12 turns on purpose: the lineage path
        // (a second attempt) only exists when the first one runs out of turns.
        max_turns_per_intent: if cli.scripted { 12 } else { 30 },
        enable_strategist: cli.enable_strategist && !cli.scripted,
        enable_auto_curator: cli.enable_auto_curator && !cli.scripted,
        enable_blind_truth_gate: cli.enable_blind_truth_gate && !cli.scripted,
        enable_web_intel: cli.enable_web_intel,
        enable_risk_coverage_ledger: cli.enable_risk_coverage_ledger,
        enable_traffic_search: cli.enable_traffic_search,
        web_intel,
        enable_proxy: cli.enable_proxy,
        work_dir: out_root.clone(),
        llm,
    };
    println!("Holmes v{VERSION} — ablation ruler on a loopback synthetic enterprise target");
    println!(
        "Model config  : {}{}",
        model_label,
        if cli.scripted {
            " (zero-token scripted policy: a ruler sanity run, not a model baseline)"
        } else {
            ""
        }
    );
    println!("Work dir      : {}", out_root.display());
    println!("{}", plan_lines(&eval_cfg, &model_label).trim_end());
    if cli.plan_only {
        println!("  no LLM calls were made (--plan).");
        return Ok(());
    }

    let report = run_eval(&eval_cfg).await?;
    std::fs::create_dir_all(&out_root)?;
    let json_path = out_root.join("eval-report.json");
    std::fs::write(&json_path, serde_json::to_vec_pretty(&report)?)?;
    let md_path = out_root.join("eval-report.md");
    std::fs::write(&md_path, render_markdown(&report))?;
    println!("\n=== Ablation Summary ===");
    println!("{}", render_markdown(&report));
    println!("Full report   : {}", json_path.display());
    if !report.run_errors.is_empty() {
        eprintln!(
            "eval-ablation encountered {} run error(s); refusing exit 0.",
            report.run_errors.len()
        );
        std::process::exit(1);
    }
    Ok(())
}

fn resolve_bench_provider_from_env() -> Result<ProviderConfig, Box<dyn std::error::Error>> {
    if let Ok(key) = std::env::var("HOLMES_LLM_API_KEY")
        && !key.trim().is_empty()
    {
        let kind = match std::env::var("HOLMES_LLM_PROTOCOL")
            .unwrap_or_else(|_| "openai".into())
            .to_ascii_lowercase()
            .as_str()
        {
            "anthropic" => ProviderKind::Anthropic,
            "gemini" => ProviderKind::Gemini,
            "opencode" | "open_code" => ProviderKind::OpenCode,
            _ => ProviderKind::OpenAiCompatible,
        };
        let base_url = std::env::var("HOLMES_LLM_BASE_URL").unwrap_or_else(|_| match kind {
            ProviderKind::Anthropic => "https://api.anthropic.com".into(),
            ProviderKind::Gemini => "https://generativelanguage.googleapis.com/v1beta".into(),
            ProviderKind::OpenCode => "https://opencode.ai/zen/v1".into(),
            ProviderKind::OpenAiCompatible => "https://api.openai.com/v1".into(),
        });
        let default_model =
            std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "deepseek-reasoner".into());
        let fast_model = std::env::var("HOLMES_FAST_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        return Ok(ProviderConfig {
            id: "bench-custom".into(),
            name: "Bench Custom LLM".into(),
            kind,
            base_url,
            api_key: key,
            default_model,
            fast_model,
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("OPENCODE_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(ProviderConfig {
            id: "opencode".into(),
            name: "OpenCode Zen".into(),
            kind: ProviderKind::OpenCode,
            base_url: std::env::var("OPENCODE_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://opencode.ai/zen/v1".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "glm-5".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL").unwrap_or_else(|_| "glm-4.7-flash".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("DEEPSEEK_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(ProviderConfig {
            id: "deepseek".into(),
            name: "DeepSeek".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: std::env::var("DEEPSEEK_BASE_URL")
                .unwrap_or_else(|_| "https://api.deepseek.com/v1".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "deepseek-chat".into()),
            fast_model: std::env::var("HOLMES_FAST_MODEL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("BIGMODEL_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(ProviderConfig {
            id: "bigmodel".into(),
            name: "BigModel GLM".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: std::env::var("BIGMODEL_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://open.bigmodel.cn/api/paas/v4".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "glm-4.5".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL").unwrap_or_else(|_| "glm-4-air".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("OPENAI_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(ProviderConfig {
            id: "openai".into(),
            name: "OpenAI".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: std::env::var("OPENAI_BASE_URL")
                .unwrap_or_else(|_| "https://api.openai.com/v1".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL").unwrap_or_else(|_| "gpt-4.1".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL").unwrap_or_else(|_| "gpt-4.1-mini".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("ANTHROPIC_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(ProviderConfig {
            id: "anthropic".into(),
            name: "Anthropic".into(),
            kind: ProviderKind::Anthropic,
            base_url: std::env::var("ANTHROPIC_BASE_URL")
                .unwrap_or_else(|_| "https://api.anthropic.com".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL")
                .unwrap_or_else(|_| "claude-sonnet-4-20250514".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL")
                    .unwrap_or_else(|_| "claude-3-5-haiku-latest".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    if let Ok(key) = std::env::var("GEMINI_API_KEY")
        && !key.trim().is_empty()
    {
        return Ok(ProviderConfig {
            id: "gemini".into(),
            name: "Google Gemini".into(),
            kind: ProviderKind::Gemini,
            base_url: std::env::var("GEMINI_BASE_URL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".into()),
            api_key: key,
            default_model: std::env::var("HOLMES_MODEL")
                .unwrap_or_else(|_| "gemini-2.5-pro".into()),
            fast_model: Some(
                std::env::var("HOLMES_FAST_MODEL").unwrap_or_else(|_| "gemini-2.5-flash".into()),
            ),
            web_intel: None,
            max_output_tokens: None,
            max_concurrency: None,
            headers: Default::default(),
        });
    }
    // Fall back to saved Web Console provider configuration (`platform/providers.json`)
    // under `HOLMES_ROOT` or `default_platform_root()` when env API keys are unset.
    let mut candidate_roots = Vec::new();
    if let Ok(custom_root) = std::env::var("HOLMES_ROOT")
        && !custom_root.trim().is_empty()
    {
        candidate_roots.push(PathBuf::from(custom_root.trim()));
    }
    candidate_roots.push(default_platform_root());
    for root in candidate_roots {
        let providers_path = root.join("platform/providers.json");
        if let Ok(raw) = std::fs::read_to_string(&providers_path)
            && let Ok(list) = serde_json::from_str::<Vec<ProviderConfig>>(&raw)
            && let Some(mut saved) = list.into_iter().find(|p| !p.api_key.trim().is_empty())
        {
            if let Ok(override_model) = std::env::var("HOLMES_MODEL")
                && !override_model.trim().is_empty()
            {
                saved.default_model = override_model;
            }
            if let Ok(override_fast) = std::env::var("HOLMES_FAST_MODEL")
                && !override_fast.trim().is_empty()
            {
                saved.fast_model = Some(override_fast);
            }
            return Ok(saved);
        }
    }
    Err(
        "No LLM API key found. Configure a provider in the Web Console (platform/providers.json) \
         or set HOLMES_LLM_API_KEY (+ HOLMES_LLM_BASE_URL / HOLMES_MODEL), DEEPSEEK_API_KEY, \
         BIGMODEL_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or GEMINI_API_KEY."
            .into(),
    )
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn print_case_trace(case_dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::collections::BTreeMap;

    let gen_paths = holmes_agent::case_trace_generation_paths(case_dir);
    if !gen_paths.iter().any(|p| p.is_file()) {
        return Err(format!(
            "No trace log found at {}",
            case_dir.join("logs/trace.jsonl").display()
        )
        .into());
    }
    let merged_lines = holmes_agent::read_merged_case_trace_lines(case_dir);
    let mut llm_calls = 0u64;
    let mut llm_errors = 0u64;
    let mut compactions = 0u64;
    let mut tool_calls = 0u64;
    let mut tool_errors = 0u64;
    let mut policy_denials = 0u64;
    let mut folded_outputs = 0u64;
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    let mut total_cached_in = 0u64;
    let mut by_actor: BTreeMap<String, (u64, u64, u64, u64)> = BTreeMap::new(); // (calls, in_tok, out_tok, errs)
    let mut slow_tools: Vec<(u64, String, String, bool)> = Vec::new();
    let mut tail_lines: Vec<String> = Vec::new();

    for line in merged_lines.iter().map(String::as_str) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let kind = v["kind"].as_str().unwrap_or_default();
        let actor_id = v["actor_id"].as_str().unwrap_or("unknown").to_string();
        match kind {
            "llm_call" => {
                llm_calls += 1;
                let inp = v["input_tokens"].as_u64().unwrap_or(0);
                let out = v["output_tokens"].as_u64().unwrap_or(0);
                let cached_inp = v["cached_input_tokens"].as_u64().unwrap_or(0);
                let lat = v["latency_ms"].as_u64().unwrap_or(0);
                let err = v["error"].as_str();
                total_in += inp;
                total_out += out;
                total_cached_in += cached_inp;
                if v["compacted"].as_bool().unwrap_or(false) {
                    compactions += 1;
                }
                if err.is_some() {
                    llm_errors += 1;
                }
                let e = by_actor.entry(actor_id.clone()).or_default();
                e.0 += 1;
                e.1 += inp;
                e.2 += out;
                if err.is_some() {
                    e.3 += 1;
                }
                let model = v["model"].as_str().unwrap_or("-");
                let tcs = v["tool_calls"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let status_str = err
                    .map(|m| format!("ERR({m})"))
                    .unwrap_or_else(|| "ok".into());
                let cache_tag = if cached_inp > 0 {
                    format!("(cached={cached_inp})")
                } else {
                    String::new()
                };
                tail_lines.push(format!(
                    "[LLM] {actor_id} ({model}) {lat}ms tok={inp}/{out}{cache_tag} tools=[{tcs}] {status_str}"
                ));
            }
            "tool_exec" => {
                tool_calls += 1;
                let tool = v["tool_name"].as_str().unwrap_or("-").to_string();
                let dur = v["duration_ms"].as_u64().unwrap_or(0);
                let is_err = v["is_error"].as_bool().unwrap_or(false);
                if is_err {
                    if holmes_server::routes::is_policy_denial_trace(&v) {
                        policy_denials += 1;
                    } else {
                        tool_errors += 1;
                    }
                }
                if v["folded"].as_bool().unwrap_or(false) {
                    folded_outputs += 1;
                }
                let args = v["args_preview"].as_str().unwrap_or("").to_string();
                slow_tools.push((dur, actor_id.clone(), format!("{tool}({args})"), is_err));
                let art = v["artifact_hash"].as_str().unwrap_or("-");
                tail_lines.push(format!(
                    "[TOOL] {actor_id} {tool} {dur}ms {} art={art}",
                    if is_err { "ERR" } else { "ok" }
                ));
            }
            _ => {}
        }
    }

    println!(
        "=== Holmes v4 Case Trace Summary ({}) ===",
        case_dir.join("logs/trace.jsonl").display()
    );
    let cache_hit_pct = if total_in == 0 {
        0.0
    } else {
        (((total_cached_in.min(total_in) as f64) * 1000.0) / (total_in as f64)).round() / 10.0
    };
    println!(
        "LLM calls     : {llm_calls} (errors={llm_errors}, compactions={compactions}) | tokens={total_in} in ({total_cached_in} cached, {cache_hit_pct:.1}% hit) / {total_out} out"
    );
    println!(
        "Tool calls    : {tool_calls} (errors={tool_errors}, policy_denials={policy_denials}, folded_outputs={folded_outputs})"
    );
    println!("\nBy Actor:");
    for (actor, (calls, inp, out, errs)) in &by_actor {
        println!("  {actor:16} calls={calls:4} errs={errs:2} tokens={inp}/{out}");
    }
    slow_tools.sort_by(|a, b| b.0.cmp(&a.0));
    if !slow_tools.is_empty() {
        println!("\nTop Slowest Tool Calls:");
        for (dur, actor, call, is_err) in slow_tools.iter().take(5) {
            let short: String = call.chars().take(100).collect();
            println!(
                "  {dur:6}ms {actor:12} {} {short}",
                if *is_err { "[ERR]" } else { "[ok] " }
            );
        }
    }
    println!("\nRecent Timeline (last 15 events):");
    let start = tail_lines.len().saturating_sub(15);
    for line in &tail_lines[start..] {
        println!("  {line}");
    }
    Ok(())
}

fn run_traffic_import_cli(flags: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let usage = "usage: holmes traffic-import --case <case_id_or_dir> --file <har_or_json_path> [--strict] [--root <platform_root>] [--source <label>]";
    let mut case_spec: Option<String> = None;
    let mut file_path: Option<PathBuf> = None;
    let mut root_override: Option<PathBuf> = None;
    let mut source_label: Option<String> = None;
    let mut strict = false;

    let mut i = 0usize;
    while i < flags.len() {
        match flags[i].as_str() {
            "-h" | "--help" => {
                println!("{usage}");
                return Ok(());
            }
            "--case" => {
                i += 1;
                case_spec = Some(flags.get(i).ok_or(usage)?.clone());
            }
            "--file" => {
                i += 1;
                file_path = Some(PathBuf::from(flags.get(i).ok_or(usage)?));
            }
            "--root" | "--data-dir" => {
                i += 1;
                root_override = Some(PathBuf::from(flags.get(i).ok_or(usage)?));
            }
            "--source" | "--source-label" => {
                i += 1;
                source_label = Some(flags.get(i).ok_or(usage)?.clone());
            }
            "--strict" => {
                strict = true;
            }
            other => {
                return Err(
                    format!("unknown flag '{other}' for `holmes traffic-import`\n{usage}").into(),
                );
            }
        }
        i += 1;
    }

    let case_arg = case_spec.ok_or(usage)?;
    let har_file = file_path.ok_or(usage)?;
    let direct_path = PathBuf::from(&case_arg);
    let case_dir = if direct_path.join("events.jsonl").is_file() {
        direct_path
    } else {
        let base_root = root_override
            .or_else(|| {
                std::env::var("HOLMES_ROOT")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(default_platform_root);
        let candidate = base_root.join(&case_arg);
        if !candidate.join("events.jsonl").is_file() {
            return Err(format!(
                "Case '{}' not found at '{}' or '{}'",
                case_arg,
                direct_path.display(),
                candidate.display()
            )
            .into());
        }
        candidate
    };

    let raw_bytes = std::fs::read(&har_file)
        .map_err(|e| format!("failed to read HAR/JSON file '{}': {e}", har_file.display()))?;
    let parsed: serde_json::Value = serde_json::from_slice(&raw_bytes)
        .map_err(|e| format!("invalid JSON in '{}': {e}", har_file.display()))?;
    let har_val = parsed.get("har").cloned().unwrap_or(parsed);
    let effective_source = source_label.or_else(|| {
        har_file
            .file_name()
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned)
    });

    let store = CaseStore::new(case_dir);
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = holmes_runtime::RuntimeBroker::new(store, holmes_runtime::ApprovalHub::new(), tx)?;
    let report = broker.import_har_traffic(
        holmes_kernel::ActorRole::Operator,
        "operator-cli",
        &har_val,
        strict,
        effective_source,
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn default_platform_root() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("holmes-v4-workspace")
}
