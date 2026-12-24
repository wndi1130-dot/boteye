#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

/// Regression (`P1-21`): `boteye check` on a directory with no `.html/.htm` files is an
/// operator error and must exit non-zero instead of vacuously reporting a pass.
#[test]
fn check_on_empty_directory_exits_non_zero() {
    let dir = std::env::temp_dir().join(format!(
        "boteye-empty-dir-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("failed to create temp dir {}: {e}", dir.display());
    }

    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let output = match Command::new(bin).arg("check").arg(&dir).output() {
        Ok(o) => o,
        Err(e) => panic!("failed to run boteye binary: {e}"),
    };

    let _ = std::fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "empty directory must not exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        stderr
    );
    assert!(
        stderr.contains("no .html/.htm files found"),
        "expected explicit empty-directory diagnostic, got: {stderr}"
    );
}

#[test]
fn registry_and_check_reject_invalid_ref_date_non_zero() {
    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let reg_out = match Command::new(&bin)
        .args(["registry", "--ref-date", "not-a-date"])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run boteye registry: {e}"),
    };
    assert!(!reg_out.status.success(), "registry must fail on bad date");
    assert!(
        String::from_utf8_lossy(&reg_out.stderr).contains("invalid --ref-date"),
        "stderr={}",
        String::from_utf8_lossy(&reg_out.stderr)
    );

    let dir = std::env::temp_dir().join(format!("boteye-refdate-{}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("mkdir {}: {e}", dir.display());
    }
    let html = dir.join("index.html");
    if let Err(e) = std::fs::write(
        &html,
        "<html><body><main><p>Hello world sample text.</p></main></body></html>",
    ) {
        panic!("write html: {e}");
    }
    let chk_out = match Command::new(&bin)
        .args(["check", "--ref-date", "2026-02-31"])
        .arg(&html)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run boteye check: {e}"),
    };
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !chk_out.status.success(),
        "check must reject invalid --ref-date"
    );
    assert!(
        String::from_utf8_lossy(&chk_out.stderr).contains("invalid --ref-date"),
        "stderr={}",
        String::from_utf8_lossy(&chk_out.stderr)
    );
}

#[test]
fn batch_empty_urls_exits_non_zero_and_mcp_handles_errors_explicitly() {
    use std::io::Write;
    use std::process::Stdio;

    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let dir = std::env::temp_dir().join(format!("boteye-cli-{}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("mkdir {}: {e}", dir.display());
    }
    let urls = dir.join("empty.txt");
    let out_json = dir.join("out.json");
    let html = dir.join("page.html");
    if let Err(e) = std::fs::write(&urls, "# comments only\n\n") {
        panic!("write urls: {e}");
    }
    if let Err(e) = std::fs::write(
        &html,
        "<html><head><title>Page</title></head><body><main><h1>Page</h1><p>Static server-rendered documentation body with facts 2026-12-01.</p></main></body></html>",
    ) {
        panic!("write html: {e}");
    }

    let batch_out = match Command::new(&bin)
        .arg("batch")
        .arg(&urls)
        .arg("--out")
        .arg(&out_json)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run batch: {e}"),
    };
    assert!(
        !batch_out.status.success(),
        "empty batch must exit non-zero"
    );

    let mut child = match Command::new(&bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn mcp: {e}"),
    };

    if let Some(stdin) = child.stdin.as_mut() {
        let missing_path = dir.join("missing.html").to_string_lossy().into_owned();
        let html_path = html.to_string_lossy().into_owned();
        let reqs = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}\n\
             {{bad-json\n\
             {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"boteye_xray\",\"arguments\":{{\"target\":{}}}}}}}\n\
             {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"boteye_xray\",\"arguments\":{{\"target\":{}}}}}}}\n",
            serde_json::json!(missing_path),
            serde_json::json!(html_path)
        );
        if let Err(e) = stdin.write_all(reqs.as_bytes()) {
            panic!("write mcp stdin: {e}");
        }
    } else {
        panic!("mcp stdin missing");
    }
    let mcp_out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("wait mcp: {e}"),
    };
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        mcp_out.status.success(),
        "mcp stdio should exit 0 after clean EOF"
    );
    let stdout_str = match std::str::from_utf8(&mcp_out.stdout) {
        Ok(s) => s,
        Err(e) => panic!("utf8 stdout: {e}"),
    };
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(lines.len(), 4, "expected 4 JSON-RPC responses: {lines:?}");
    let init_res: serde_json::Value = match serde_json::from_str(lines[0]) {
        Ok(v) => v,
        Err(e) => panic!("json line 0: {e}"),
    };
    assert_eq!(init_res["jsonrpc"], "2.0");
    assert_eq!(init_res["id"], 1);
    assert!(init_res["error"].is_null(), "init error: {init_res:?}");
    assert!(
        init_res["result"]["protocolVersion"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "missing protocolVersion: {init_res:?}"
    );
    assert_eq!(init_res["result"]["serverInfo"]["name"], "boteye");
    let parse_err: serde_json::Value = match serde_json::from_str(lines[1]) {
        Ok(v) => v,
        Err(e) => panic!("json line 1: {e}"),
    };
    assert_eq!(parse_err["error"]["code"], -32700);
    let missing_res: serde_json::Value = match serde_json::from_str(lines[2]) {
        Ok(v) => v,
        Err(e) => panic!("json line 2: {e}"),
    };
    assert_eq!(missing_res["result"]["isError"], true);
    let valid_res: serde_json::Value = match serde_json::from_str(lines[3]) {
        Ok(v) => v,
        Err(e) => panic!("json line 3: {e}"),
    };
    assert_ne!(valid_res["result"]["isError"], true);
    let txt = valid_res["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        txt.contains("Bot-Eye") || txt.contains("verdict") || txt.contains("PASS"),
        "txt={txt}"
    );
}
