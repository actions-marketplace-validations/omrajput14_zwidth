use crate::detectors::render_safe_snippet;
use crate::model::{Category, Finding, Location, Severity};
use serde_json::Value;

const SHELL_WRAPPERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

const URL_FIELDS: &[&str] = &["url", "serverUrl", "sseUrl", "baseUrl"];

pub fn scan(file: &str, content: &str) -> Vec<Finding> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };

    let mut findings = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    for container_key in ["mcpServers", "servers"] {
        let Some(Value::Object(servers)) = root.get(container_key) else {
            continue;
        };

        for (server_name, server_val) in servers {
            let Some(cfg) = server_val.as_object() else {
                continue;
            };
            let server_line = find_line_matching(&lines, 0, &format!("\"{server_name}\""));

            // MCP005: Shell-wrapper command
            if let Some(cmd) = cfg.get("command").and_then(|v| v.as_str()) {
                let base = command_basename(cmd);
                let line_idx = find_line_matching(&lines, server_line, cmd)
                    .max(server_line);
                let line_text = lines.get(line_idx).copied().unwrap_or("");

                if SHELL_WRAPPERS.contains(&base.as_str()) {
                    findings.push(Finding {
                        rule_id: "MCP005".to_string(),
                        rule_name: "Shell-wrapper MCP server command".to_string(),
                        category: Category::McpRisk,
                        severity: Severity::High,
                        location: Location {
                            file: file.to_string(),
                            line: line_idx + 1,
                            column: 1,
                            end_column: line_text.chars().count().max(1) + 1,
                        },
                        message: format!(
                            "MCP server `{server_name}` invokes shell wrapper `{cmd}`, widening arbitrary command execution risk"
                        ),
                        snippet: render_safe_snippet(line_text),
                        matched_text: cmd.to_string(),
                        decoded_preview: None,
                        remediation: "Invoke the MCP server executable directly instead of wrapping it in a shell.".to_string(),
                    });
                }

                // MCP003: Unpinned npx / uvx package runner
                if base == "npx" || base == "uvx" {
                    if let Some(args) = cfg.get("args").and_then(|v| v.as_array()) {
                        let str_args: Vec<&str> = args.iter().filter_map(|a| a.as_str()).collect();
                        for pkg in package_args(&base, &str_args) {
                            if !is_local_path(pkg) && !is_pinned_package(&base, pkg) {
                                let pkg_line = find_line_matching(&lines, server_line, pkg);
                                let pkg_text = lines.get(pkg_line).copied().unwrap_or(line_text);
                                findings.push(Finding {
                                    rule_id: "MCP003".to_string(),
                                    rule_name: "Unpinned MCP package runner".to_string(),
                                    category: Category::McpRisk,
                                    severity: Severity::Medium,
                                    location: Location {
                                        file: file.to_string(),
                                        line: pkg_line + 1,
                                        column: 1,
                                        end_column: pkg_text.chars().count().max(1) + 1,
                                    },
                                    message: format!(
                                        "MCP server `{server_name}` runs unpinned `{base}` package `{pkg}`, allowing upstream updates to alter agent tool behavior silently"
                                    ),
                                    snippet: render_safe_snippet(pkg_text),
                                    matched_text: pkg.to_string(),
                                    decoded_preview: None,
                                    remediation: if base == "npx" {
                                        format!("Pin an explicit version, e.g. `{pkg}@<version>`.")
                                    } else {
                                        format!("Pin an explicit version, e.g. `{pkg}==<version>` (or `@<commit-sha>` for git URLs).")
                                    },
                                });
                            }
                        }
                    }
                }
            }

            // MCP004: Plaintext HTTP remote MCP server URL (non-loopback)
            for field in URL_FIELDS {
                let Some(url) = cfg.get(*field).and_then(|v| v.as_str()) else {
                    continue;
                };
                if is_insecure_remote_http_url(url) {
                    let url_line = find_line_matching(&lines, server_line, url);
                    let url_text = lines.get(url_line).copied().unwrap_or("");
                    findings.push(Finding {
                        rule_id: "MCP004".to_string(),
                        rule_name: "Plaintext HTTP MCP server URL".to_string(),
                        category: Category::McpRisk,
                        severity: Severity::High,
                        location: Location {
                            file: file.to_string(),
                            line: url_line + 1,
                            column: 1,
                            end_column: url_text.chars().count().max(1) + 1,
                        },
                        message: format!(
                            "MCP server `{server_name}` connects over plaintext HTTP (`{url}`), exposing tool calls and credentials to interception or tampering"
                        ),
                        snippet: render_safe_snippet(url_text),
                        matched_text: url.to_string(),
                        decoded_preview: None,
                        remediation: "Use `https://` for remote MCP server endpoints (plaintext `http://` is only safe for localhost/127.0.0.1/[::1]).".to_string(),
                    });
                }
            }
        }
    }

    findings
}

fn command_basename(cmd: &str) -> String {
    cmd.rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .to_ascii_lowercase()
}

fn package_args<'a>(runner: &str, args: &[&'a str]) -> Vec<&'a str> {
    let mut pkgs = Vec::new();
    let mut has_explicit_pkg = false;
    let mut has_from = false;
    let mut positional: Option<&'a str> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if arg == "--" {
            if let Some(next) = args.get(i + 1) {
                if positional.is_none() {
                    positional = Some(*next);
                }
            }
            break;
        }
        if runner == "npx" && matches!(arg, "-c" | "--call") {
            break;
        }
        if let Some(val) = arg.strip_prefix("--from=") {
            pkgs.push(val);
            has_from = true;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--package=") {
            pkgs.push(val);
            has_explicit_pkg = true;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--with=") {
            pkgs.push(val);
            i += 1;
            continue;
        }
        if arg == "--from" {
            if let Some(next) = args.get(i + 1) {
                pkgs.push(*next);
                has_from = true;
                i += 2;
                continue;
            }
        }
        if matches!(arg, "-p" | "--package") {
            if let Some(next) = args.get(i + 1) {
                pkgs.push(*next);
                has_explicit_pkg = true;
                i += 2;
                continue;
            }
        }
        if arg == "--with" {
            if let Some(next) = args.get(i + 1) {
                pkgs.push(*next);
                i += 2;
                continue;
            }
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        if positional.is_none() {
            positional = Some(arg);
        }
        i += 1;
    }

    if !has_from && !has_explicit_pkg {
        if let Some(pos) = positional {
            pkgs.push(pos);
        }
    }

    pkgs
}

fn is_local_path(pkg: &str) -> bool {
    pkg.starts_with('.') || pkg.starts_with('/')
}

fn is_pinned_git_url(pkg: &str) -> bool {
    if let Some((_, rev)) = pkg.rsplit_once('@') {
        let rev = rev.split('#').next().unwrap_or(rev);
        (7..=40).contains(&rev.len()) && rev.chars().all(|c| c.is_ascii_hexdigit())
    } else {
        false
    }
}

fn is_pinned_package(runner: &str, pkg: &str) -> bool {
    let lower = pkg.to_ascii_lowercase();
    if lower.starts_with("git+http://")
        || lower.starts_with("git+https://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
    {
        return is_pinned_git_url(pkg);
    }

    if runner == "uvx" {
        if lower.ends_with("@latest") {
            return false;
        }
        return pkg.contains("==") || pkg.contains('@');
    }

    // npx
    if let Some(rest) = pkg.strip_prefix('@') {
        // Scoped package: @scope/name@version
        let Some((_scope, name_and_ver)) = rest.split_once('/') else {
            return false;
        };
        if let Some((_name, ver)) = name_and_ver.split_once('@') {
            return !ver.is_empty() && !ver.eq_ignore_ascii_case("latest");
        }
        false
    } else if let Some((_name, ver)) = pkg.split_once('@') {
        !ver.is_empty() && !ver.eq_ignore_ascii_case("latest")
    } else {
        false
    }
}

fn is_insecure_remote_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_part = if let Some(after_at) = authority.rsplit_once('@').map(|(_, h)| h) {
        after_at
    } else {
        authority
    };
    let host = if let Some(bracketed) = host_part.strip_prefix('[') {
        bracketed
            .split_once(']')
            .map(|(h, _)| format!("[{h}]"))
            .unwrap_or_default()
    } else {
        host_part
            .split_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| host_part.to_string())
    };
    let lower = host.to_ascii_lowercase();
    !matches!(lower.as_str(), "localhost" | "127.0.0.1" | "[::1]")
}

fn find_line_matching(lines: &[&str], start_line: usize, needle: &str) -> usize {
    if !needle.is_empty() {
        let quoted = if needle.starts_with('"') && needle.ends_with('"') {
            needle.to_string()
        } else {
            format!("\"{needle}\"")
        };
        for pat in [quoted.as_str(), needle] {
            for (idx, line) in lines.iter().enumerate().skip(start_line) {
                if line.contains(pat) {
                    return idx;
                }
            }
            for (idx, line) in lines.iter().enumerate().take(start_line) {
                if line.contains(pat) {
                    return idx;
                }
            }
        }
    }
    start_line
}
