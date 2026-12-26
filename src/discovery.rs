use crate::model::FileKind;
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use walkdir::{DirEntry, WalkDir};

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub display_path: String,
    pub kind: FileKind,
}

#[derive(Debug, Clone, Default)]
pub struct IgnoreMatcher {
    patterns: Vec<String>,
}

impl IgnoreMatcher {
    pub fn from_root_and_extra(root: &Path, extra: &[String]) -> Self {
        let mut patterns = Vec::new();
        let ignore_file = root.join(".zwidthignore");
        if let Ok(raw) = fs::read_to_string(&ignore_file) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                patterns.push(trimmed.to_string());
            }
        }
        for pat in extra {
            let trimmed = pat.trim();
            if !trimmed.is_empty() {
                patterns.push(trimmed.to_string());
            }
        }
        Self { patterns }
    }

    pub fn is_ignored(&self, rel_path: &str) -> bool {
        let norm = rel_path.trim_start_matches("./").replace('\\', "/");
        self.patterns.iter().any(|p| match_ignore_pattern(p, &norm))
    }
}

fn match_ignore_pattern(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim().trim_start_matches("./").replace('\\', "/");
    if pat.is_empty() {
        return false;
    }
    if let Some(dir_prefix) = pat.strip_suffix("/**") {
        return path == dir_prefix || path.starts_with(&format!("{dir_prefix}/"));
    }
    if let Some(dir_prefix) = pat.strip_suffix('/') {
        return path == dir_prefix || path.starts_with(&format!("{dir_prefix}/"));
    }
    if !pat.contains('/') && !pat.contains('*') && !pat.contains('?') {
        // Bare file or folder name matches any segment or exact relative path
        return path == pat
            || path.starts_with(&format!("{pat}/"))
            || path.split('/').any(|seg| seg == pat);
    }
    glob_match(&pat, path)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_inner(&p, &t)
}

fn glob_match_inner(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        let rest_p = if p.len() > 2 && p[2] == '/' { &p[3..] } else { &p[2..] };
        for i in 0..=t.len() {
            if glob_match_inner(rest_p, &t[i..]) {
                return true;
            }
        }
        return false;
    }
    if p[0] == '*' {
        for i in 0..=t.len() {
            if i > 0 && t[i - 1] == '/' {
                break;
            }
            if glob_match_inner(&p[1..], &t[i..]) {
                return true;
            }
        }
        return false;
    }
    if t.is_empty() {
        return false;
    }
    if p[0] == '?' && t[0] != '/' {
        return glob_match_inner(&p[1..], &t[1..]);
    }
    if p[0] == t[0] {
        return glob_match_inner(&p[1..], &t[1..]);
    }
    false
}

fn should_skip_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    matches!(
        name.as_ref(),
        ".git" | "node_modules" | "target" | "dist" | "build" | ".venv" | "venv" | "__pycache__" | ".next"
    )
}

pub fn is_scannable_text_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "md" | "markdown"
            | "mdc"
            | "txt"
            | "rules"
            | "json"
            | "jsonc"
            | "yaml"
            | "yml"
            | "toml"
            | "sh"
            | "bash"
            | "zsh"
            | "py"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "ps1"
    )
}

fn has_path_subsequence(components: &[String], target: &[&str]) -> bool {
    if components.len() < target.len() {
        return false;
    }
    components
        .windows(target.len())
        .any(|w| w.iter().zip(target.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

pub fn classify_path(rel_path: &Path) -> Option<FileKind> {
    let file_name = rel_path.file_name()?.to_string_lossy();
    let lower_name = file_name.to_ascii_lowercase();

    let parts: Vec<String> = rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect();

    if matches!(lower_name.as_str(), "agents.md" | "agents.override.md") {
        return Some(FileKind::AgentsMd);
    }
    if matches!(lower_name.as_str(), "claude.md" | "claude.local.md") {
        return Some(FileKind::ClaudeMd);
    }

    if matches!(
        lower_name.as_str(),
        ".mcp.json" | "mcp.json" | "mcp_config.json" | "mcp-config.json" | "claude_desktop_config.json"
    ) {
        return Some(FileKind::McpConfig);
    }
    if has_path_subsequence(&parts, &[".claude", "settings.json"])
        || has_path_subsequence(&parts, &[".claude", "settings.local.json"])
        || has_path_subsequence(&parts, &[".cursor", "mcp.json"])
        || has_path_subsequence(&parts, &[".vscode", "mcp.json"])
        || has_path_subsequence(&parts, &[".codex", "config.toml"])
    {
        return Some(FileKind::McpConfig);
    }

    if matches!(
        lower_name.as_str(),
        "gemini.md"
            | "codex.md"
            | "copilot-instructions.md"
            | ".cursorrules"
            | ".windsurfrules"
            | ".clinerules"
            | ".roorules"
    ) {
        return Some(FileKind::RulesFile);
    }

    let in_rules_dir = has_path_subsequence(&parts, &[".cursor", "rules"])
        || has_path_subsequence(&parts, &[".claude", "rules"])
        || has_path_subsequence(&parts, &[".github", "instructions"])
        || has_path_subsequence(&parts, &[".windsurf", "rules"])
        || has_path_subsequence(&parts, &[".agents", "rules"])
        || has_path_subsequence(&parts, &[".gemini", "rules"])
        || has_path_subsequence(&parts, &[".roo", "rules"])
        || has_path_subsequence(&parts, &[".continue", "rules"])
        || has_path_subsequence(&parts, &[".clinerules"]);

    if in_rules_dir && is_scannable_text_ext(rel_path) {
        return Some(FileKind::RulesFile);
    }

    if lower_name == "skill.md" {
        return Some(FileKind::SkillFile);
    }

    let in_skills_dir = parts.iter().any(|p| p.eq_ignore_ascii_case("skills"));
    if in_skills_dir && is_scannable_text_ext(rel_path) {
        return Some(FileKind::SkillFile);
    }

    None
}

pub fn discover_targets(
    target: &Path,
    scan_all: bool,
    extra_ignores: &[String],
) -> Result<Vec<DiscoveredFile>> {
    if target.is_file() {
        let kind = classify_path(target).unwrap_or(FileKind::Custom);
        return Ok(vec![DiscoveredFile {
            path: target.to_path_buf(),
            display_path: target.to_string_lossy().to_string(),
            kind,
        }]);
    }

    if !target.exists() {
        anyhow::bail!("target path does not exist: {}", target.display());
    }

    let ignores = IgnoreMatcher::from_root_and_extra(target, extra_ignores);
    let mut skill_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut candidate_paths: Vec<PathBuf> = Vec::new();

    for entry in WalkDir::new(target)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !should_skip_dir(e))
    {
        let entry = entry.with_context(|| format!("failed walking {}", target.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path().to_path_buf();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("skill.md"))
        {
            if let Some(parent) = path.parent() {
                skill_dirs.insert(parent.to_path_buf());
            }
        }
        candidate_paths.push(path);
    }

    let mut results = Vec::new();
    for path in candidate_paths {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }

        let rel = path.strip_prefix(target).unwrap_or(&path);
        let rel_display = if rel.as_os_str().is_empty() {
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path.to_string_lossy().to_string())
        } else {
            rel.to_string_lossy().replace('\\', "/")
        };

        if ignores.is_ignored(&rel_display) {
            continue;
        }

        let in_discovered_skill_dir = skill_dirs.iter().any(|sd| path.starts_with(sd));
        let kind = if let Some(k) = classify_path(rel) {
            Some(k)
        } else if in_discovered_skill_dir && is_scannable_text_ext(&path) {
            Some(FileKind::SkillFile)
        } else if scan_all && is_scannable_text_ext(&path) {
            Some(FileKind::Custom)
        } else {
            None
        };

        if let Some(kind) = kind {
            results.push(DiscoveredFile {
                path,
                display_path: rel_display,
                kind,
            });
        }
    }

    results.sort_by(|a, b| a.display_path.cmp(&b.display_path));
    Ok(results)
}

/// Discover only changed files via `git diff` (staged or `<ref>`), preserving `SKILL.md`
/// directory awareness and `.zwidthignore` / `--ignore` rules.
pub fn discover_git_targets(
    target: &Path,
    diff_ref: Option<&str>,
    staged: bool,
    scan_all: bool,
    extra_ignores: &[String],
) -> Result<Vec<DiscoveredFile>> {
    let repo_root = if target.is_file() {
        target.parent().unwrap_or_else(|| Path::new("."))
    } else {
        target
    };
    let ignores = IgnoreMatcher::from_root_and_extra(repo_root, extra_ignores);

    let mut args = vec!["diff", "--name-only", "--diff-filter=ACMR", "-z"];
    if staged {
        args.push("--cached");
    } else if let Some(r) = diff_ref {
        args.push(r);
    }

    let out = Command::new("git")
        .current_dir(repo_root)
        .args(&args)
        .output()
        .context("failed executing `git diff`")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`git {}` failed: {}", args.join(" "), stderr.trim());
    }

    let mut results = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel_str = String::from_utf8_lossy(raw).replace('\\', "/");
        if ignores.is_ignored(&rel_str) {
            continue;
        }
        let full_path = repo_root.join(&rel_str);
        let Ok(meta) = fs::metadata(&full_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let rel_path = Path::new(&rel_str);
        let sibling_skill = full_path
            .parent()
            .is_some_and(|p| p.join("SKILL.md").is_file() || p.join("skill.md").is_file());

        let kind = if let Some(k) = classify_path(rel_path) {
            Some(k)
        } else if sibling_skill && is_scannable_text_ext(rel_path) {
            Some(FileKind::SkillFile)
        } else if scan_all && is_scannable_text_ext(rel_path) {
            Some(FileKind::Custom)
        } else {
            None
        };

        if let Some(kind) = kind {
            results.push(DiscoveredFile {
                path: full_path,
                display_path: rel_str,
                kind,
            });
        }
    }

    results.sort_by(|a, b| a.display_path.cmp(&b.display_path));
    Ok(results)
}
