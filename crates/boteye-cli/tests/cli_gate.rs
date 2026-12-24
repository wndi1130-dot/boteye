#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

/// A page that passes every gate on its own, so robots.txt alone decides the verdict.
const PASSING_HTML: &str = "<!doctype html><html lang=\"en\"><head><title>BOM Fixture</title>\
<script type=\"application/ld+json\">{\"@context\":\"https://schema.org\",\"@type\":\"Article\",\"headline\":\"BOM Fixture\"}</script>\
</head><body><main><h1>BOM Fixture</h1>\
<p>Deterministic non-JS crawler reachability gate benchmark: latency 12 ms, accuracy 99.4%, 1,250 documents verified in 2026. Zero unsafe code and bounded streaming memory under 128 MiB ensure stable CI execution across multilingual pages.</p>\
</main></body></html>";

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

/// A UTF-8 BOM written by Notepad/PowerShell must not hide the first robots.txt group.
/// Before the fix the BOM made `User-agent: OAI-SearchBot` unreadable and the directory passed.
#[test]
fn check_fails_on_bom_prefixed_robots_txt() {
    let dir = std::env::temp_dir().join(format!(
        "boteye-bom-robots-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("failed to create temp dir {}: {e}", dir.display());
    }
    let html = dir.join("index.html");
    if let Err(e) = std::fs::write(&html, PASSING_HTML) {
        panic!("write html: {e}");
    }
    let robots = "\u{FEFF}User-agent: OAI-SearchBot\nDisallow: /\n";
    if let Err(e) = std::fs::write(dir.join("robots.txt"), robots.as_bytes()) {
        panic!("write robots: {e}");
    }

    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let out = match Command::new(&bin).arg("check").arg(&dir).output() {
        Ok(o) => o,
        Err(e) => panic!("failed to run boteye binary: {e}"),
    };

    // Same robots.txt without the BOM, as the control.
    if let Err(e) = std::fs::write(
        dir.join("robots.txt"),
        robots.trim_start_matches('\u{FEFF}'),
    ) {
        panic!("write robots: {e}");
    }
    let control = match Command::new(&bin).arg("check").arg(&dir).output() {
        Ok(o) => o,
        Err(e) => panic!("failed to run boteye binary: {e}"),
    };

    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        out.status.code(),
        Some(2),
        "BOM-prefixed robots.txt must fail the gate; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("G_ROBOTS_SEARCH_ACCESS"),
        "expected G_ROBOTS_SEARCH_ACCESS in the report, got: {stdout}"
    );
    assert_eq!(
        control.status.code(),
        Some(2),
        "control (no BOM) must agree; stdout={}",
        String::from_utf8_lossy(&control.stdout)
    );
}

/// PowerShell 5.1 `>` writes UTF-16, which is not valid UTF-8. `check` must abort (exit 1)
/// rather than treat the undecodable robots.txt as a permissive one.
#[test]
fn check_aborts_on_utf16_robots_txt_with_encoding_hint() {
    let dir = std::env::temp_dir().join(format!("boteye-utf16-robots-{}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("failed to create temp dir {}: {e}", dir.display());
    }
    let html = dir.join("index.html");
    if let Err(e) = std::fs::write(&html, PASSING_HTML) {
        panic!("write html: {e}");
    }
    let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
    for unit in "User-agent: OAI-SearchBot\nDisallow: /\n".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    if let Err(e) = std::fs::write(dir.join("robots.txt"), &bytes) {
        panic!("write robots: {e}");
    }

    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let out = match Command::new(&bin).arg("check").arg(&dir).output() {
        Ok(o) => o,
        Err(e) => panic!("failed to run boteye binary: {e}"),
    };
    let _ = std::fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "UTF-16 robots.txt must abort; stderr={stderr}"
    );
    assert!(
        stderr.contains("error reading") && stderr.contains("save it as UTF-8"),
        "expected an encoding hint in stderr, got: {stderr}"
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

/// Feeds newline-delimited JSON-RPC requests into `boteye mcp` over stdio and returns the
/// parsed response lines in order.
fn mcp_exchange(bin: &std::path::Path, requests: &[serde_json::Value]) -> Vec<serde_json::Value> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = match Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn mcp: {e}"),
    };
    let mut payload = String::new();
    for req in requests {
        payload.push_str(&req.to_string());
        payload.push('\n');
    }
    match child.stdin.as_mut() {
        Some(stdin) => {
            if let Err(e) = stdin.write_all(payload.as_bytes()) {
                panic!("write mcp stdin: {e}");
            }
        }
        None => panic!("mcp stdin missing"),
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("wait mcp: {e}"),
    };
    let stdout = match std::str::from_utf8(&out.stdout) {
        Ok(s) => s,
        Err(e) => panic!("utf8 stdout: {e}"),
    };
    stdout
        .lines()
        .map(|l| match serde_json::from_str::<serde_json::Value>(l) {
            Ok(v) => v,
            Err(e) => panic!("json line {l}: {e}"),
        })
        .collect()
}

fn mcp_tool_call_text(resp: &serde_json::Value) -> String {
    resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

/// The MCP server must actually expose the tool names that `boteye mcp --help` and
/// `skills/boteye-xray/SKILL.md` advertise; `boteye_check` used to answer -32601.
#[test]
fn mcp_tools_list_covers_documented_tool_names() {
    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let help = match Command::new(&bin).args(["mcp", "--help"]).output() {
        Ok(o) => o,
        Err(e) => panic!("run boteye mcp --help: {e}"),
    };
    assert!(help.status.success(), "mcp --help must succeed");
    let help_text = String::from_utf8_lossy(&help.stdout).into_owned();
    let skill = match std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../skills/boteye-xray/SKILL.md"),
    ) {
        Ok(s) => s,
        Err(e) => panic!("read SKILL.md: {e}"),
    };

    let mut documented: Vec<String> = Vec::new();
    for text in [&help_text, &skill] {
        for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if token.starts_with("boteye_") && token.len() > "boteye_".len() {
                documented.push(token.to_string());
            }
        }
    }
    documented.sort();
    documented.dedup();
    assert!(
        documented.contains(&"boteye_check".to_string())
            && documented.contains(&"boteye_xray".to_string()),
        "expected both tool names in the docs, got {documented:?}"
    );

    let resps = mcp_exchange(
        &bin,
        &[serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})],
    );
    assert_eq!(resps.len(), 1, "expected 1 response: {resps:?}");
    let listed: Vec<String> = resps[0]["result"]["tools"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|t| t["name"].as_str())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    for name in &documented {
        assert!(
            listed.contains(name),
            "documented tool {name} is missing from tools/list: {listed:?}"
        );
    }
}

/// `tools/call boteye_check`: blocked directory -> fail, clean directory -> pass, missing
/// directory -> isError, and a URL pointing at loopback still blocked by the SSRF guard.
#[test]
fn mcp_boteye_check_reports_fail_pass_and_error() {
    let bin: PathBuf = std::env::var_os("CARGO_BIN_EXE_boteye")
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("CARGO_BIN_EXE_boteye must be set by cargo"));

    let root = std::env::temp_dir().join(format!(
        "boteye-mcp-check-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let blocked_dir = root.join("blocked");
    let clean_dir = root.join("clean");
    let missing_dir = root.join("missing");
    for d in [&blocked_dir, &clean_dir] {
        if let Err(e) = std::fs::create_dir_all(d) {
            panic!("mkdir {}: {e}", d.display());
        }
        if let Err(e) = std::fs::write(d.join("index.html"), PASSING_HTML) {
            panic!("write html: {e}");
        }
    }
    if let Err(e) = std::fs::write(
        blocked_dir.join("robots.txt"),
        "User-agent: OAI-SearchBot\nDisallow: /\n",
    ) {
        panic!("write robots: {e}");
    }

    let call = |id: u32, target: &str| {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "boteye_check", "arguments": { "target": target } }
        })
    };
    let many_dir = root.join("many");
    if let Err(e) = std::fs::create_dir_all(&many_dir) {
        panic!("mkdir: {e}");
    }
    for i in 0..25 {
        if let Err(e) = std::fs::write(many_dir.join(format!("{i:02}.html")), PASSING_HTML) {
            panic!("write html: {e}");
        }
    }
    if let Err(e) = std::fs::copy(blocked_dir.join("robots.txt"), many_dir.join("robots.txt")) {
        panic!("copy robots: {e}");
    }
    let mistyped = |id: u32, key: &str, value: serde_json::Value| {
        let mut req = call(id, &clean_dir.to_string_lossy());
        req["params"]["arguments"][key] = value;
        req
    };
    let resps = mcp_exchange(
        &bin,
        &[
            call(1, &blocked_dir.to_string_lossy()),
            call(2, &clean_dir.to_string_lossy()),
            call(3, &missing_dir.to_string_lossy()),
            call(4, "http://127.0.0.1:9/"),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "boteye_check", "arguments": { "target": "" } }
            }),
            // No Chrome render runs here, so a BVR floor could never fail: refuse it.
            mistyped(6, "min_bvr", 1.0.into()),
            mistyped(7, "max_script_ratio", 1.5.into()),
            mistyped(8, "expect", "one fact".into()),
            call(9, &many_dir.to_string_lossy()),
            mistyped(10, "render_chrome", true.into()),
        ],
    );
    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(resps.len(), 10, "expected 10 responses: {resps:?}");
    for refused in resps[5..8].iter().chain(&resps[9..]) {
        assert_eq!(refused["error"]["code"], -32602, "{refused}");
    }
    let many_text = mcp_tool_call_text(&resps[8]);
    assert!(many_text.len() < 20_000, "{} bytes", many_text.len());
    let many: serde_json::Value = serde_json::from_str(&many_text).unwrap_or_default();
    assert_eq!(many["failed_count"], 25);
    assert_eq!(many["failed"].as_array().map(Vec::len), Some(20));
    assert_eq!(many["omitted_pages"], 5);

    let blocked_text = mcp_tool_call_text(&resps[0]);
    assert_ne!(resps[0]["result"]["isError"], true, "text={blocked_text}");
    let blocked: serde_json::Value = match serde_json::from_str(&blocked_text) {
        Ok(v) => v,
        Err(e) => panic!("blocked summary json: {e} ({blocked_text})"),
    };
    assert_eq!(blocked["verdict"], "fail");
    assert_eq!(blocked["checked"], 1);
    assert_eq!(
        blocked["failed"][0]["failed_gates"][0],
        "G_ROBOTS_SEARCH_ACCESS"
    );
    assert!(
        blocked["failed"][0]["gates"][0]["observed"]
            .as_str()
            .is_some_and(|text| text.contains("blocked")),
        "a failed gate must say what was observed: {blocked}"
    );
    assert_eq!(blocked["omitted_pages"], 0);

    let clean_text = mcp_tool_call_text(&resps[1]);
    assert_ne!(resps[1]["result"]["isError"], true, "text={clean_text}");
    let clean: serde_json::Value = match serde_json::from_str(&clean_text) {
        Ok(v) => v,
        Err(e) => panic!("clean summary json: {e} ({clean_text})"),
    };
    assert_eq!(clean["verdict"], "pass", "{clean}");
    assert_eq!(clean["checked"], 1);
    assert_eq!(clean["failed"].as_array().map(Vec::len), Some(0));

    assert_eq!(
        resps[2]["result"]["isError"], true,
        "missing directory must be an error: {:?}",
        resps[2]
    );
    assert!(
        !mcp_tool_call_text(&resps[2]).is_empty(),
        "isError must carry a reason"
    );

    // allow_local is never enabled from MCP, so a loopback URL stays blocked.
    assert_eq!(
        resps[3]["result"]["isError"], true,
        "loopback URL must still be blocked: {:?}",
        resps[3]
    );
    assert_eq!(
        resps[4]["error"]["code"], -32602,
        "empty target must be an invalid-params error: {:?}",
        resps[4]
    );
}
