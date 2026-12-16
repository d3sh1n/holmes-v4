//! Integration tests for streaming `.zip` repository upload endpoints:
//! - `POST /api/cases/{id}/targets/upload-repo`
//! - `POST /api/cases/from-repo-zip`

use std::io::{Cursor, Write};
use std::path::Path;

use holmes_runtime::{DEFAULT_MAX_UPLOAD_ZIP_BYTES, SourceZipExtractLimits};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use zip::CompressionMethod;
use zip::unstable::write::FileOptionsExt;
use zip::write::SimpleFileOptions;

use crate::{AppState, UploadConfig, build_router};

fn make_zip(entries: &[(&str, &[u8], Option<u32>, CompressionMethod)]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut out));
        for (name, data, mode, method) in entries {
            let mut opts = SimpleFileOptions::default().compression_method(*method);
            if let Some(m) = mode {
                opts = opts.unix_permissions(*m);
            }
            if name.ends_with('/') {
                writer.add_directory(*name, opts).unwrap();
            } else if mode.is_some_and(|m| (m & 0o170000) == 0o120000) {
                writer
                    .add_symlink(*name, std::str::from_utf8(data).unwrap(), opts)
                    .unwrap();
            } else {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
        }
        writer.finish().unwrap();
    }
    out
}

enum MultipartPart<'a> {
    Text {
        name: &'a str,
        value: &'a str,
    },
    File {
        name: &'a str,
        filename: &'a str,
        bytes: &'a [u8],
    },
}

fn build_multipart(boundary: &str, parts: &[MultipartPart<'_>]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        write!(body, "--{boundary}\r\n").unwrap();
        match part {
            MultipartPart::Text { name, value } => {
                write!(
                    body,
                    "Content-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                )
                .unwrap();
            }
            MultipartPart::File {
                name,
                filename,
                bytes,
            } => {
                write!(
                    body,
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: application/zip\r\n\r\n"
                )
                .unwrap();
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    write!(body, "--{boundary}--\r\n").unwrap();
    body
}

async fn spawn_test_server(
    root: &Path,
    token: &str,
    upload_cfg: Option<UploadConfig>,
) -> (AppState, String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut state = AppState::new(root, token.to_string())
        .unwrap()
        .with_bound_port(addr.port());
    if let Some(cfg) = upload_cfg {
        state = state.with_upload_config(cfg);
    }
    let app = build_router(state.clone());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, format!("http://{addr}"), handle)
}

#[test]
fn default_upload_limit_is_five_gib() {
    assert_eq!(DEFAULT_MAX_UPLOAD_ZIP_BYTES, 5 * 1024 * 1024 * 1024);
    assert_eq!(
        UploadConfig::default().max_zip_bytes,
        5 * 1024 * 1024 * 1024
    );
}

#[tokio::test]
async fn upload_repo_zip_to_existing_case_and_from_repo_zip_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let token = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let (state, base, server) = spawn_test_server(temp.path(), token, None).await;
    let client = reqwest::Client::new();
    let boundary = "----HolmesZipBoundary123";

    // Create base Web Case
    let create_res = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(token)
        .json(&json!({
            "case_id": "case-zip-e2e",
            "objective": "Greybox zip upload test",
            "targets": [{ "kind": "web_origin", "origin": "http://127.0.0.1:3080" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 201);

    let sample_zip = make_zip(&[
        ("demo-main/", b"", None, CompressionMethod::Stored),
        (
            "demo-main/src/app.py",
            b"def handler(user_id):\n    return user_id\n",
            Some(0o100755),
            CompressionMethod::Deflated,
        ),
        (
            "demo-main/evil_link",
            b"/etc/passwd",
            Some(0o120777),
            CompressionMethod::Stored,
        ),
        (
            "__MACOSX/._app.py",
            b"mac-meta",
            None,
            CompressionMethod::Stored,
        ),
    ]);

    // 1. Unauthenticated -> 401
    let mp = build_multipart(
        boundary,
        &[MultipartPart::File {
            name: "file",
            filename: "demo-main.zip",
            bytes: &sample_zip,
        }],
    );
    let unauth = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // 2. Nonexistent case -> 404
    let missing = client
        .post(format!("{base}/api/cases/no-such-case/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);

    // 3. Reject non-.zip extension and invalid ZIP magic
    let bad_ext = build_multipart(
        boundary,
        &[MultipartPart::File {
            name: "file",
            filename: "source.tar.gz",
            bytes: &sample_zip,
        }],
    );
    let r = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(bad_ext)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    let bad_magic = build_multipart(
        boundary,
        &[MultipartPart::File {
            name: "file",
            filename: "fake.zip",
            bytes: b"NOT_A_ZIP_ARCHIVE_AT_ALL",
        }],
    );
    let r = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(bad_magic)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // 4. Reject Zip-Slip traversal
    let evil_zip = make_zip(&[("../escaped.txt", b"boom", None, CompressionMethod::Stored)]);
    let evil_mp = build_multipart(
        boundary,
        &[MultipartPart::File {
            name: "file",
            filename: "evil.zip",
            bytes: &evil_zip,
        }],
    );
    let r = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(evil_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert!(
        !temp
            .path()
            .join("case-zip-e2e/uploads/escaped.txt")
            .exists()
    );
    assert!(!temp.path().join("case-zip-e2e/escaped.txt").exists());

    // 5. Valid upload with `file` BEFORE `id` and `bound_web_origin` (arbitrary field ordering)
    let ok_mp = build_multipart(
        boundary,
        &[
            MultipartPart::File {
                name: "file",
                filename: "demo-main.zip",
                bytes: &sample_zip,
            },
            MultipartPart::Text {
                name: "id",
                value: "demo-repo",
            },
            MultipartPart::Text {
                name: "bound_web_origin",
                value: "http://127.0.0.1:3080",
            },
        ],
    );
    let r = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(ok_mp.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["repo_id"], "demo-repo");
    assert_eq!(body["extracted_files"], 1);
    assert_eq!(body["skipped_symlinks"], 1);
    assert_eq!(body["skipped_metadata_entries"], 1);
    assert_eq!(body["unwrapped_root"], "demo-main");
    let extracted_root = Path::new(body["path"].as_str().unwrap());
    assert!(extracted_root.join("src/app.py").is_file());
    assert!(std::fs::symlink_metadata(extracted_root.join("evil_link")).is_err());

    // Verify no leftover staging directories or raw `.zip` inside `uploads/`
    let uploads_entries: Vec<String> = std::fs::read_dir(temp.path().join("case-zip-e2e/uploads"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(uploads_entries, vec!["repos".to_string()]);

    // Verify runtime `repo:` read and `code_graph` work on the uploaded repository
    let broker = state.ensure_live_broker("case-zip-e2e").await.unwrap();
    let content = broker
        .fs_read("repo:demo-repo/src/app.py", None, None)
        .unwrap();
    assert!(content.contains("def handler"));
    let case_state = broker.store().read_arc().unwrap();
    let (graph, _) = broker
        .load_or_build_code_graph(&case_state, Some("demo-repo"))
        .unwrap();
    assert!(
        graph.symbols.iter().any(|s| s.name.contains("handler")),
        "code graph should index handler() from uploaded zip"
    );

    // 6. Duplicate explicit `id` -> 409
    let dup = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(ok_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status().as_u16(), 409);

    // 7. Auto-derived ID + `unwrap_single_root=false`
    let auto1 = build_multipart(
        boundary,
        &[
            MultipartPart::Text {
                name: "unwrap_single_root",
                value: "false",
            },
            MultipartPart::File {
                name: "file",
                filename: "My App.zip",
                bytes: &sample_zip,
            },
        ],
    );
    let r1: Value = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(auto1.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["repo_id"], "my-app");
    assert!(r1["unwrapped_root"].is_null());
    assert!(
        Path::new(r1["path"].as_str().unwrap())
            .join("demo-main/src/app.py")
            .is_file()
    );
    let r2: Value = client
        .post(format!("{base}/api/cases/case-zip-e2e/targets/upload-repo"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(auto1)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["repo_id"], "my-app-2");

    // 8. `POST /api/cases/from-repo-zip` (multiple ZIPs + extra `web_origin`)
    let second_zip = make_zip(&[(
        "index.js",
        b"export const x = 1;\n",
        None,
        CompressionMethod::Stored,
    )]);
    let create_mp = build_multipart(
        boundary,
        &[
            MultipartPart::Text {
                name: "metadata",
                value: r#"{"case_id":"case-from-zip","objective":"Audit two zips","targets":[{"kind":"web_origin","origin":"https://app.example.test"}]}"#,
            },
            MultipartPart::Text {
                name: "repo_meta",
                value: r#"[{"id":"backend","bound_web_origin":"https://app.example.test"},{"id":"frontend"}]"#,
            },
            MultipartPart::File {
                name: "files",
                filename: "backend.zip",
                bytes: &sample_zip,
            },
            MultipartPart::File {
                name: "files",
                filename: "frontend.zip",
                bytes: &second_zip,
            },
        ],
    );
    let created_res = client
        .post(format!("{base}/api/cases/from-repo-zip"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(create_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(created_res.status().as_u16(), 201);
    let created_body: Value = created_res.json().await.unwrap();
    assert_eq!(created_body["case_id"], "case-from-zip");
    assert_eq!(created_body["isolate_case_scope"], true);
    assert_eq!(created_body["uploads"].as_array().unwrap().len(), 2);

    let snap: Value = client
        .get(format!("{base}/api/cases/case-from-zip"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(snap["state"]["targets"].get("repo:backend").is_some());
    assert!(snap["state"]["targets"].get("repo:frontend").is_some());
    assert!(
        snap["state"]["targets"]
            .get("https://app.example.test")
            .is_some()
    );
    assert!(!temp.path().join(".upload-staging").exists());

    // 9. Deleting the Case removes all uploaded repo files cleanly
    let backend_path =
        Path::new(created_body["uploads"][0]["path"].as_str().unwrap()).to_path_buf();
    assert!(backend_path.is_dir());
    let del = client
        .delete(format!("{base}/api/cases/case-from-zip"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);
    assert!(!backend_path.exists());

    server.abort();
}

#[tokio::test]
async fn upload_repo_zip_enforces_size_limit_zip_bomb_and_keeps_global_json_limit() {
    let temp = tempfile::tempdir().unwrap();
    let token = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let small_cfg = UploadConfig {
        max_zip_bytes: 2048,
        extract_limits: SourceZipExtractLimits {
            max_entries: 100,
            max_total_bytes: 32 * 1024,
            max_single_file_bytes: 32 * 1024,
            ratio_check_floor_bytes: 16 * 1024,
            max_compression_ratio: 10,
        },
    };
    let (_state, base, server) = spawn_test_server(temp.path(), token, Some(small_cfg)).await;
    let client = reqwest::Client::new();
    let boundary = "----HolmesLimitBoundary";

    // Oversized stored ZIP (> 2048 bytes) -> 413 and no leftover case/staging dir
    let big_data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let big_zip = make_zip(&[("data.bin", &big_data, None, CompressionMethod::Stored)]);
    assert!(big_zip.len() > 2048);
    let mp_big = build_multipart(
        boundary,
        &[
            MultipartPart::Text {
                name: "metadata",
                value: r#"{"case_id":"case-too-big"}"#,
            },
            MultipartPart::File {
                name: "file",
                filename: "big.zip",
                bytes: &big_zip,
            },
        ],
    );
    let r = client
        .post(format!("{base}/api/cases/from-repo-zip"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp_big)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);
    assert!(!temp.path().join("case-too-big").exists());
    assert!(!temp.path().join(".upload-staging").exists());

    // Zip bomb (compressed < 1 KB, expands to 64 KB > 32 KB limit) -> 400 and cleaned up
    let bomb_zip = make_zip(&[(
        "zeros.txt",
        &vec![b'0'; 64 * 1024],
        None,
        CompressionMethod::Deflated,
    )]);
    assert!(bomb_zip.len() < 2048);
    let mp_bomb = build_multipart(
        boundary,
        &[
            MultipartPart::Text {
                name: "metadata",
                value: r#"{"case_id":"case-bomb"}"#,
            },
            MultipartPart::File {
                name: "file",
                filename: "bomb.zip",
                bytes: &bomb_zip,
            },
        ],
    );
    let r = client
        .post(format!("{base}/api/cases/from-repo-zip"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp_bomb)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert!(!temp.path().join("case-bomb").exists());
    assert!(!temp.path().join(".upload-staging").exists());

    // Regular JSON endpoint retains axum's 2 MiB default limit (DefaultBodyLimit::disable is route-local)
    let huge_json = format!(
        r#"{{"objective":"{}","targets":[{{"kind":"web_origin","origin":"https://a.test"}}]}}"#,
        "x".repeat(3 * 1024 * 1024)
    );
    let r = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(token)
        .header("content-type", "application/json")
        .body(huge_json)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 413);

    server.abort();
}

#[tokio::test]
async fn upload_encrypted_repo_zips_under_isolated_program_case() {
    let temp = tempfile::tempdir().unwrap();
    let token = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    let (_state, base, server) = spawn_test_server(temp.path(), token, None).await;
    let client = reqwest::Client::new();
    let boundary = "----HolmesEncBoundary";

    // Create parent AssetProgram with a live web target that MUST NOT bleed into the isolated Case.
    let prog_res = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(token)
        .json(&json!({
            "id": "demo-prog",
            "name": "Demo Program",
            "targets": [{ "kind": "web_origin", "origin": "https://prod.example.test" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prog_res.status().as_u16(), 201);

    let make_enc_zip = |fname: &str, body: &[u8]| {
        let mut out = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut out));
            #[allow(deprecated)]
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .with_deprecated_encryption(b"top-secret-pw");
            writer.start_file(fname, opts).unwrap();
            writer.write_all(body).unwrap();
            writer.finish().unwrap();
        }
        out
    };
    let z1 = make_enc_zip("index.php", b"<?php echo 1;\n");
    let z2 = make_enc_zip("cms.php", b"<?php echo 2;\n");

    // Wrong password -> 400 and no leftover case directory
    let bad_mp = build_multipart(
        boundary,
        &[
            MultipartPart::Text {
                name: "metadata",
                value: r#"{"case_id":"demo-enc-bad","program_id":"demo-prog","isolate_case_scope":true}"#,
            },
            MultipartPart::Text {
                name: "password",
                value: "wrong-pw",
            },
            MultipartPart::File {
                name: "files",
                filename: "app_one.zip",
                bytes: &z1,
            },
        ],
    );
    let r = client
        .post(format!("{base}/api/cases/from-repo-zip"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(bad_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert!(!temp.path().join("demo-enc-bad").exists());

    // Correct shared password -> 201, isolated Case contains ONLY the 2 repos (no prod web_origin),
    // and password is NOT leaked into `events.jsonl`.
    let ok_mp = build_multipart(
        boundary,
        &[
            MultipartPart::Text {
                name: "metadata",
                value: r#"{"case_id":"demo-enc-ok","program_id":"demo-prog","isolate_case_scope":true,"initial_goals":[{"title":"Audit app-one","priority":90}]}"#,
            },
            MultipartPart::Text {
                name: "password",
                value: "top-secret-pw",
            },
            MultipartPart::File {
                name: "files",
                filename: "app_one.zip",
                bytes: &z1,
            },
            MultipartPart::File {
                name: "files",
                filename: "app_two.zip",
                bytes: &z2,
            },
        ],
    );
    let r = client
        .post(format!("{base}/api/cases/from-repo-zip"))
        .bearer_auth(token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(ok_mp)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 201);

    let snap: Value = client
        .get(format!("{base}/api/cases/demo-enc-ok"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["state"]["program_id"], "demo-prog");
    assert_eq!(snap["state"]["policy"]["isolate_case_scope"], true);
    let targets = snap["state"]["targets"].as_object().unwrap();
    assert_eq!(targets.len(), 2);
    assert!(targets.contains_key("repo:app-one"));
    assert!(targets.contains_key("repo:app-two"));
    assert!(!targets.contains_key("https://prod.example.test"));

    let ledger = std::fs::read_to_string(temp.path().join("demo-enc-ok/events.jsonl")).unwrap();
    assert!(!ledger.contains("top-secret-pw"));

    server.abort();
}
