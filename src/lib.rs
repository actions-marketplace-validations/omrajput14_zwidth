pub mod detectors;
pub mod discovery;
pub mod fetch;
pub mod github;
pub mod model;
pub mod output;
pub mod yaml;

use anyhow::{Context, Result};
use detectors::Scanner;
use discovery::DiscoveredFile;
use model::{Category, Rule, ScanReport, ScannedFile, Severity};
use serde::Serialize;
use std::fs;
use std::path::Path;

pub const DEFAULT_RULES_YAML: &str = include_str!("../rules/default.yaml");

#[derive(Debug, Clone, Serialize)]
pub struct BuiltinRuleInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub description: &'static str,
}

pub fn builtin_detector_catalog() -> Vec<BuiltinRuleInfo> {
    vec![
        BuiltinRuleInfo {
            id: "ZW001",
            name: "Invisible zero-width or filler character",
            category: Category::InvisibleUnicode,
            severity: Severity::High,
            description: "Flags zero-width and Hangul/Khmer filler codepoints (allows leading UTF-8 BOM and emoji ZWJ).",
        },
        BuiltinRuleInfo {
            id: "ZW002",
            name: "Unicode Tag block ASCII smuggling",
            category: Category::InvisibleUnicode,
            severity: Severity::Critical,
            description: "Detects and decodes U+E0000..U+E007F Unicode Tag characters hiding ASCII text.",
        },
        BuiltinRuleInfo {
            id: "ZW003",
            name: "Suspicious Unicode variation selector",
            category: Category::InvisibleUnicode,
            severity: Severity::High,
            description: "Flags variation selectors not attached to standard emoji or clustered >= 2.",
        },
        BuiltinRuleInfo {
            id: "ZW004",
            name: "Non-ASCII whitespace character",
            category: Category::InvisibleUnicode,
            severity: Severity::Medium,
            description: "Flags NBSP and non-standard Unicode space lookalikes.",
        },
        BuiltinRuleInfo {
            id: "ZW005",
            name: "Mixed-script homoglyph spoofing",
            category: Category::InvisibleUnicode,
            severity: Severity::High,
            description: "Detects tokens mixing ASCII letters with Cyrillic or Greek homoglyphs.",
        },
        BuiltinRuleInfo {
            id: "BIDI001",
            name: "Bidirectional control character",
            category: Category::BidiOverride,
            severity: Severity::Critical,
            description: "Flags Trojan Source directional overrides, embeddings, and isolates.",
        },
        BuiltinRuleInfo {
            id: "HTML001",
            name: "Suspicious hidden HTML comment",
            category: Category::HiddenComment,
            severity: Severity::High,
            description: "Flags HTML comments containing directives, URLs, shell commands, or unclosed comments.",
        },
        BuiltinRuleInfo {
            id: "HTML002",
            name: "CSS/HTML hidden block",
            category: Category::HiddenComment,
            severity: Severity::High,
            description: "Flags display:none, gl-hidden, hidden attribute, and <template> blocks (ignores aria-hidden).",
        },
        BuiltinRuleInfo {
            id: "HTML003",
            name: "Hidden Markdown reference comment",
            category: Category::HiddenComment,
            severity: Severity::High,
            description: "Flags Markdown [//]: # (...) link-reference comments hidden from rendered views.",
        },
        BuiltinRuleInfo {
            id: "HTML004",
            name: "Hidden HTML comment in agent file",
            category: Category::HiddenComment,
            severity: Severity::Medium,
            description: "Flags non-linter HTML comments outside fenced code blocks in markup/doc agent files.",
        },
        BuiltinRuleInfo {
            id: "ENC001",
            name: "Base64-encoded text payload",
            category: Category::EncodedPayload,
            severity: Severity::High,
            description: "Decodes Base64 strings (including =/== padding) to readable text and rescans against rules.",
        },
        BuiltinRuleInfo {
            id: "ENC002",
            name: "Hex-encoded payload",
            category: Category::EncodedPayload,
            severity: Severity::High,
            description: "Decodes \\xHH and continuous hex strings to readable text and rescans against rules.",
        },
        BuiltinRuleInfo {
            id: "ENC003",
            name: "Entity or Unicode-escaped payload",
            category: Category::EncodedPayload,
            severity: Severity::Medium,
            description: "Decodes repeated HTML entities or \\uXXXX escape sequences hiding ASCII text.",
        },
        BuiltinRuleInfo {
            id: "ENC004",
            name: "URL-encoded obfuscated payload",
            category: Category::EncodedPayload,
            severity: Severity::Medium,
            description: "Decodes repeated %XX percent-encoded sequences to readable text.",
        },
        BuiltinRuleInfo {
            id: "MCP003",
            name: "Unpinned MCP package runner",
            category: Category::McpRisk,
            severity: Severity::Medium,
            description: "Flags npx/uvx MCP server entries missing an explicit pinned version.",
        },
        BuiltinRuleInfo {
            id: "MCP004",
            name: "Plaintext HTTP MCP server URL",
            category: Category::McpRisk,
            severity: Severity::High,
            description: "Flags non-loopback http:// remote MCP server endpoints.",
        },
        BuiltinRuleInfo {
            id: "MCP005",
            name: "Shell-wrapper MCP server command",
            category: Category::McpRisk,
            severity: Severity::High,
            description: "Flags MCP server entries invoking sh, bash, zsh, cmd, or PowerShell directly.",
        },
    ]
}

pub fn scan_text_report(
    label: impl Into<String>,
    content: &str,
    rules: &[Rule],
) -> Result<ScanReport> {
    let label_str = label.into();
    let scanner = Scanner::new(rules)?;
    let scanned_files = vec![ScannedFile {
        path: label_str.clone(),
        kind: model::FileKind::Custom,
        bytes: content.len(),
    }];
    let findings = scanner.scan_text(&label_str, content);
    Ok(ScanReport::new(label_str, scanned_files, findings))
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub scan_all: bool,
    pub ignore_patterns: Vec<String>,
    pub diff_ref: Option<String>,
    pub staged: bool,
}

pub fn load_rules(custom_rules_path: Option<&Path>) -> Result<Vec<Rule>> {
    let mut rules = yaml::parse_rules_yaml(DEFAULT_RULES_YAML)
        .context("failed parsing built-in default rules")?;

    if let Some(path) = custom_rules_path {
        let custom_yaml = fs::read_to_string(path)
            .with_context(|| format!("failed reading custom rules file {}", path.display()))?;
        let custom = yaml::parse_rules_yaml(&custom_yaml)
            .with_context(|| format!("failed parsing custom rules file {}", path.display()))?;
        rules.extend(custom);
    }

    Ok(rules)
}

pub fn scan_path(target: &Path, scan_all: bool, rules: &[Rule]) -> Result<ScanReport> {
    scan_path_with_options(
        target,
        &ScanOptions {
            scan_all,
            ..Default::default()
        },
        rules,
    )
}

pub fn scan_path_with_options(
    target: &Path,
    opts: &ScanOptions,
    rules: &[Rule],
) -> Result<ScanReport> {
    let discovered = if opts.staged || opts.diff_ref.is_some() {
        discovery::discover_git_targets(
            target,
            opts.diff_ref.as_deref(),
            opts.staged,
            opts.scan_all,
            &opts.ignore_patterns,
        )?
    } else {
        discovery::discover_targets(target, opts.scan_all, &opts.ignore_patterns)?
    };

    scan_discovered_files(target.to_string_lossy().to_string(), discovered, rules)
}

fn scan_discovered_files(
    target_label: String,
    discovered: Vec<DiscoveredFile>,
    rules: &[Rule],
) -> Result<ScanReport> {
    let scanner = Scanner::new(rules)?;
    let mut scanned_files = Vec::new();
    let mut all_findings = Vec::new();

    for file in discovered {
        let Ok(bytes) = fs::read(&file.path) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        scanned_files.push(ScannedFile {
            path: file.display_path.clone(),
            kind: file.kind,
            bytes: content.len(),
        });
        all_findings.extend(scanner.scan_discovered(&file, &content));
    }

    Ok(ScanReport::new(target_label, scanned_files, all_findings))
}

pub fn scan_url(url: &str, scan_all: bool, rules: &[Rule]) -> Result<ScanReport> {
    scan_url_with_limit(url, scan_all, fetch::DEFAULT_MAX_REMOTE_FILES, rules)
}

pub fn scan_url_with_limit(
    url: &str,
    scan_all: bool,
    max_files: usize,
    rules: &[Rule],
) -> Result<ScanReport> {
    let scanner = Scanner::new(rules)?;
    let fetched = fetch::fetch_url_targets(url, scan_all, max_files)?;

    let mut scanned_files = Vec::new();
    let mut all_findings = Vec::new();

    for f in fetched {
        scanned_files.push(ScannedFile {
            path: f.display_path.clone(),
            kind: f.kind,
            bytes: f.content.len(),
        });
        all_findings.extend(scanner.scan_text(&f.display_path, &f.content));
    }

    Ok(ScanReport::new(url.to_string(), scanned_files, all_findings))
}
