use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zwidth::fetch::DEFAULT_MAX_REMOTE_FILES;
use zwidth::github::{post_pr_comments, PrContext};
use zwidth::model::{Category, Severity};
use zwidth::output::{self, OutputFormat};
use zwidth::{
    builtin_detector_catalog, load_rules, scan_path_with_options, scan_text_report,
    scan_url_with_limit, ScanOptions,
};

#[derive(Parser)]
#[command(
    name = "zwidth",
    version,
    about = "CI scanner for hidden prompt injections in AGENTS.md, CLAUDE.md, rules, skills, and MCP configs",
    after_help = "Examples:\n  zwidth scan .\n  zwidth scan --staged\n  pbpaste | zwidth scan -\n  zwidth check-url https://github.com/<owner>/<repo>/tree/main/skills/<skill>\n  zwidth rules --format json\n  zwidth init --dry-run"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a local repository, folder, agent file, or stdin (`-`)
    #[command(
        after_help = "Examples:\n  zwidth scan .\n  zwidth scan --diff origin/main...HEAD --format sarif --sarif-out zwidth.sarif\n  zwidth scan --staged --quiet\n  cat AGENTS.md | zwidth scan -"
    )]
    Scan {
        /// Target file, repository directory, or `-` to read from stdin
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

        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,

        /// Write formatted report to a file
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Also write JSON report to this path
        #[arg(long)]
        json_out: Option<PathBuf>,

        /// Also write SARIF 2.1.0 output to this path
        #[arg(long)]
        sarif_out: Option<PathBuf>,

        /// Append `findings_count=<N>` to a GitHub Actions output file
        #[arg(long)]
        github_output: Option<PathBuf>,

        /// Custom YAML rule pack to append to built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Fail with exit code 1 when findings reach or exceed this severity
        #[arg(long, value_enum, default_value_t = Severity::Medium)]
        fail_on: Severity,

        /// Post inline line comments and summary comment on the current GitHub PR
        #[arg(long)]
        comment_pr: bool,

        /// Suppress rendered stdout output (still writes --output/--json-out/--sarif-out/--github-output)
        #[arg(short, long)]
        quiet: bool,

        /// Disable ANSI colors in terminal output
        #[arg(long)]
        no_color: bool,
    },

    /// Pre-install mode: scan a remote skill or agent file URL before adding it
    #[command(
        after_help = "Examples:\n  zwidth check-url https://github.com/anthropics/skills\n  zwidth check-url https://raw.githubusercontent.com/<owner>/<repo>/main/SKILL.md\n  GITHUB_TOKEN=... zwidth check-url https://github.com/<owner>/<repo> --max-files 100"
    )]
    CheckUrl {
        /// Skill or agent file URL (raw URL, GitHub blob/tree/repo URL, or file:// URL)
        url: String,

        /// Scan all text/markdown/config files in a repo URL instead of only agent/skill paths
        #[arg(long)]
        all: bool,

        /// Maximum number of remote files to fetch when scanning a repository URL
        #[arg(long, default_value_t = DEFAULT_MAX_REMOTE_FILES)]
        max_files: usize,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Pretty)]
        format: OutputFormat,

        /// Write formatted report to a file
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Custom YAML rule pack to append to built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Fail with exit code 1 when findings reach or exceed this severity
        #[arg(long, value_enum, default_value_t = Severity::Low)]
        fail_on: Severity,

        /// Suppress rendered stdout output (still writes --output)
        #[arg(short, long)]
        quiet: bool,

        /// Disable ANSI colors in terminal output
        #[arg(long)]
        no_color: bool,
    },

    /// List built-in detector rules and loaded YAML rule packs
    Rules {
        /// Custom YAML rule pack to include alongside built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = RulesFormat::Pretty)]
        format: RulesFormat,
    },

    /// Scaffold starter .zwidthignore and GitHub Action workflow in the current repository
    Init {
        /// Directory to initialize
        #[arg(default_value = ".")]
        target: PathBuf,

        /// Overwrite existing files if present
        #[arg(long)]
        force: bool,

        /// Show what would be created without writing any files
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum RulesFormat {
    Pretty,
    Json,
    Markdown,
}

#[derive(Serialize)]
struct ListedRule {
    id: String,
    name: String,
    category: Category,
    severity: Severity,
    source: &'static str,
    description: String,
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
            github_output,
            rules,
            fail_on,
            comment_pr,
            quiet,
            no_color,
        } => {
            let loaded_rules = load_rules(rules.as_deref())?;
            let report = if target == Path::new("-") {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .context("failed reading scan input from stdin")?;
                scan_text_report("<stdin>", &buf, &loaded_rules)?
            } else {
                let opts = ScanOptions {
                    scan_all: all,
                    ignore_patterns: ignore,
                    diff_ref: diff,
                    staged,
                };
                scan_path_with_options(&target, &opts, &loaded_rules)?
            };

            let rendered = output::render(&report, format, no_color)?;
            if let Some(path) = &out_path {
                fs::write(path, &rendered)
                    .with_context(|| format!("failed writing output file {}", path.display()))?;
            }
            if !quiet {
                print!("{rendered}");
                if !rendered.ends_with('\n') {
                    println!();
                }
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

            if let Some(gh_out) = &github_output {
                append_github_output(gh_out, report.summary.total_findings)?;
            }

            if comment_pr {
                if target == Path::new("-") {
                    anyhow::bail!("--comment-pr cannot be used when scanning stdin (`-`)");
                }
                let ctx = PrContext::from_env()?;
                post_pr_comments(&ctx, &report, &target)?;
            }

            if report.has_findings_at_or_above(fail_on) {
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
            quiet,
            no_color,
        } => {
            let loaded_rules = load_rules(rules.as_deref())?;
            let report = scan_url_with_limit(&url, all, max_files, &loaded_rules)?;

            let rendered = output::render(&report, format, no_color)?;
            if let Some(path) = &out_path {
                fs::write(path, &rendered)
                    .with_context(|| format!("failed writing output file {}", path.display()))?;
            }
            if !quiet {
                print!("{rendered}");
                if !rendered.ends_with('\n') {
                    println!();
                }
            }

            if report.has_findings_at_or_above(fail_on) {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Rules { rules, format } => {
            let mut listed: Vec<ListedRule> = builtin_detector_catalog()
                .into_iter()
                .map(|r| ListedRule {
                    id: r.id.to_string(),
                    name: r.name.to_string(),
                    category: r.category,
                    severity: r.severity,
                    source: "builtin-detector",
                    description: r.description.to_string(),
                })
                .collect();

            for r in load_rules(rules.as_deref())? {
                listed.push(ListedRule {
                    id: r.id,
                    name: r.name,
                    category: r.category,
                    severity: r.severity,
                    source: "yaml-rule",
                    description: r.description,
                });
            }
            listed.sort_by(|a, b| a.id.cmp(&b.id));

            match format {
                RulesFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&listed)?);
                }
                RulesFormat::Markdown => {
                    println!("| ID | Severity | Category | Source | Name |");
                    println!("| --- | --- | --- | --- | --- |");
                    for r in &listed {
                        println!(
                            "| `{}` | `{}` | `{}` | `{}` | {} |",
                            r.id,
                            r.severity.as_str(),
                            r.category.as_str(),
                            r.source,
                            r.name.replace('|', "\\|")
                        );
                    }
                }
                RulesFormat::Pretty => {
                    println!("{:<8} {:<9} {:<21} {:<17} {}", "ID", "SEVERITY", "CATEGORY", "SOURCE", "NAME");
                    println!("{}", "-".repeat(90));
                    for r in &listed {
                        println!(
                            "{:<8} {:<9} {:<21} {:<17} {}",
                            r.id,
                            r.severity.as_str(),
                            r.category.as_str(),
                            r.source,
                            r.name
                        );
                    }
                    println!("\n{} active rule(s).", listed.len());
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Init {
            target,
            force,
            dry_run,
        } => {
            init_repo(&target, force, dry_run)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn append_github_output(path: &Path, findings_count: usize) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed opening --github-output file {}", path.display()))?;
    writeln!(file, "findings_count={findings_count}")
        .with_context(|| format!("failed writing to --github-output file {}", path.display()))?;
    Ok(())
}

fn init_repo(target: &Path, force: bool, dry_run: bool) -> Result<()> {
    let ignore_path = target.join(".zwidthignore");
    let workflow_path = target.join(".github").join("workflows").join("zwidth.yml");
    let version = env!("CARGO_PKG_VERSION");

    let default_ignore = "\
# Ignore paths or globs excluded from zwidth scans
tests/fixtures/**
";

    let default_workflow = format!(
        "\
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
        uses: omrajput14/zwidth@v{version}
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
"
    );

    write_if_needed(&ignore_path, default_ignore, force, dry_run)?;
    write_if_needed(&workflow_path, &default_workflow, force, dry_run)?;
    Ok(())
}

fn write_if_needed(path: &Path, content: &str, force: bool, dry_run: bool) -> Result<()> {
    if path.exists() && !force {
        if dry_run {
            println!("would skip {} (already exists; pass --force to overwrite)", path.display());
        } else {
            println!("skipped {} (already exists; pass --force to overwrite)", path.display());
        }
        return Ok(());
    }
    if dry_run {
        println!("would create {}", path.display());
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content).with_context(|| format!("failed writing {}", path.display()))?;
    println!("created {}", path.display());
    Ok(())
}
