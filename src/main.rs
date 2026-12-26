use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zwidth::fetch::DEFAULT_MAX_REMOTE_FILES;
use zwidth::github::{post_pr_comments, PrContext};
use zwidth::model::Severity;
use zwidth::output::{self, OutputFormat};
use zwidth::{load_rules, scan_path_with_options, scan_url_with_limit, ScanOptions};

#[derive(Parser)]
#[command(
    name = "zwidth",
    version,
    about = "CI scanner for hidden prompt injections in AGENTS.md, CLAUDE.md, rules, skills, and MCP configs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a local repository, folder, or specific agent file
    Scan {
        /// Target file or repository directory to scan
        #[arg(default_value = ".")]
        target: PathBuf,

        /// Scan all text/markdown/config files instead of only known agent paths
        #[arg(long)]
        all: bool,

        /// Scan only files changed relative to a git ref (e.g., origin/main...HEAD or HEAD~1)
        #[arg(long)]
        diff: Option<String>,

        /// Scan only staged git files (ideal for pre-commit hooks)
        #[arg(long)]
        staged: bool,

        /// Glob or path pattern to ignore (repeatable, combined with .zwidthignore)
        #[arg(long = "ignore")]
        ignore: Vec<String>,

        /// Output format: pretty, sarif, json, markdown
        #[arg(short, long, default_value = "pretty")]
        format: String,

        /// Write formatted report to a file
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Also write JSON report to this path
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Also write SARIF 2.1.0 output to this path
        #[arg(long)]
        sarif_out: Option<PathBuf>,

        /// Custom YAML rule pack to append to built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Fail with exit code 1 when findings reach or exceed this severity (info, low, medium, high, critical)
        #[arg(long, default_value = "medium")]
        fail_on: String,

        /// Post inline line comments and summary comment on the current GitHub PR (uses GITHUB_TOKEN & GITHUB_EVENT_PATH)
        #[arg(long)]
        comment_pr: bool,

        /// Disable ANSI colors in terminal output
        #[arg(long)]
        no_color: bool,
    },

    /// Pre-install mode: scan a remote skill or agent file URL before adding it
    CheckUrl {
        /// Skill or agent file URL (raw URL, GitHub blob/tree/repo URL, or file:// URL)
        url: String,

        /// Scan all text/markdown/config files in a repo URL instead of only agent/skill paths
        #[arg(long)]
        all: bool,

        /// Maximum number of remote files to fetch when scanning a repository URL
        #[arg(long, default_value_t = DEFAULT_MAX_REMOTE_FILES)]
        max_files: usize,

        /// Output format: pretty, sarif, json, markdown
        #[arg(short, long, default_value = "pretty")]
        format: String,

        /// Write formatted report to a file
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Custom YAML rule pack to append to built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Fail with exit code 1 when findings reach or exceed this severity
        #[arg(long, default_value = "low")]
        fail_on: String,

        /// Disable ANSI colors in terminal output
        #[arg(long)]
        no_color: bool,
    },

    /// Scaffold starter .zwidthignore and GitHub Action workflow in the current repository
    Init {
        /// Directory to initialize
        #[arg(default_value = ".")]
        target: PathBuf,

        /// Overwrite existing files if present
        #[arg(long)]
        force: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("zwidth error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            target,
            all,
            diff,
            staged,
            ignore,
            format,
            output: out_path,
            json_out,
            sarif_out,
            rules,
            fail_on,
            comment_pr,
            no_color,
        } => {
            let fmt = OutputFormat::from_str(&format)?;
            let threshold = Severity::from_str_loose(&fail_on)
                .with_context(|| format!("invalid --fail-on severity `{fail_on}`"))?;
            let loaded_rules = load_rules(rules.as_deref())?;
            let opts = ScanOptions {
                scan_all: all,
                ignore_patterns: ignore,
                diff_ref: diff,
                staged,
            };
            let report = scan_path_with_options(&target, &opts, &loaded_rules)?;

            let rendered = output::render(&report, fmt, no_color)?;
            if let Some(path) = &out_path {
                fs::write(path, &rendered)
                    .with_context(|| format!("failed writing output file {}", path.display()))?;
            }
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }

            if let Some(json_path) = &json_out {
                let json_str = output::render(&report, OutputFormat::Json, true)?;
                fs::write(json_path, json_str).with_context(|| {
                    format!("failed writing JSON file {}", json_path.display())
                })?;
            }

            if let Some(sarif_path) = &sarif_out {
                let sarif_str = output::render(&report, OutputFormat::Sarif, true)?;
                fs::write(sarif_path, sarif_str).with_context(|| {
                    format!("failed writing SARIF file {}", sarif_path.display())
                })?;
            }

            if comment_pr {
                let ctx = PrContext::from_env()?;
                post_pr_comments(&ctx, &report, &target)?;
            }

            if report.has_findings_at_or_above(threshold) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::CheckUrl {
            url,
            all,
            max_files,
            format,
            output: out_path,
            rules,
            fail_on,
            no_color,
        } => {
            let fmt = OutputFormat::from_str(&format)?;
            let threshold = Severity::from_str_loose(&fail_on)
                .with_context(|| format!("invalid --fail-on severity `{fail_on}`"))?;
            let loaded_rules = load_rules(rules.as_deref())?;
            let report = scan_url_with_limit(&url, all, max_files, &loaded_rules)?;

            let rendered = output::render(&report, fmt, no_color)?;
            if let Some(path) = &out_path {
                fs::write(path, &rendered)
                    .with_context(|| format!("failed writing output file {}", path.display()))?;
            }
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }

            if report.has_findings_at_or_above(threshold) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Init { target, force } => {
            init_repo(&target, force)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn init_repo(target: &Path, force: bool) -> Result<()> {
    let ignore_path = target.join(".zwidthignore");
    let workflow_path = target.join(".github").join("workflows").join("zwidth.yml");

    let default_ignore = "\
# Ignore paths or globs excluded from zwidth scans
tests/fixtures/**
";

    let default_workflow = "\
name: Agent File Security

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write
  security-events: write

jobs:
  zwidth:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Scan agent files with zwidth
        uses: omrajput14/zwidth@v0.1.0
        with:
          target: \".\"
          fail-on: medium
          sarif-file: zwidth.sarif
          comment-pr: \"true\"

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: zwidth.sarif
";

    write_if_needed(&ignore_path, default_ignore, force)?;
    write_if_needed(&workflow_path, default_workflow, force)?;
    Ok(())
}

fn write_if_needed(path: &Path, content: &str, force: bool) -> Result<()> {
    if path.exists() && !force {
        println!("skipped {} (already exists; pass --force to overwrite)", path.display());
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content).with_context(|| format!("failed writing {}", path.display()))?;
    println!("created {}", path.display());
    Ok(())
}
