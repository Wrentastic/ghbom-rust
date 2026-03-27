use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::sync::Arc;

use clap::Parser;
use tokio::sync::{mpsc, Semaphore};
use tokio::task;

use crate::cache::{is_scanned, mark_scanned, read_manifest, write_manifest, CacheManifest};
use crate::error::Result;
use crate::github::GhClient;
use crate::output::{print_findings_json, print_findings_sarif, print_findings_text, print_summary_text};
use crate::scanner::{clone_to_temp, scan_repo, Finding};

mod cache;
mod error;
mod github;
mod output;
mod scanner;

#[derive(Parser, Debug)]
#[command(name = "ghbom")]
#[command(version, about = "Scan GitHub organizations for compromised GitHub Actions")]
struct Args {
    #[arg(long)]
    org: String,

    #[arg(long, default_value = "3")]
    concurrency: usize,

    #[arg(long, default_value = "text")]
    format: String,

    #[arg(long)]
    output: Option<std::path::PathBuf>,

    #[arg(long)]
    skip_existing: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    if let Err(e) = run().await {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let args = Args::parse();

    let cache = if args.skip_existing {
        read_manifest(&args.org).ok().flatten()
    } else {
        None
    };

    let gh = GhClient::new().await?;

    let mut all_repos = Vec::new();
    let mut page = 1u32;
    loop {
        let repos = gh.list_org_repos(&args.org, page).await?;
        if repos.is_empty() {
            break;
        }
        let repos_len = repos.len();
        all_repos.extend(repos);
        if repos_len < 100 {
            break;
        }
        page += 1;
    }

    let total_repos = all_repos.len();
    let repos_to_scan: Vec<_> = all_repos
        .into_iter()
        .filter(|r| !is_scanned(&cache, &r.name))
        .collect();

    let mut manifest = cache.unwrap_or(CacheManifest {
        version: 1,
        org: args.org.clone(),
        entries: vec![],
    });

    let sem = Arc::new(Semaphore::new(args.concurrency));
    let (tx, mut rx) = mpsc::channel::<Finding>(100);

    for repo in repos_to_scan {
        let permit = Arc::clone(&sem).acquire_owned().await.map_err(|_| {
            crate::error::AppError::GhCli("semaphore acquire failed".to_string())
        })?;
        let tx_clone = tx.clone();
        let gh_clone = gh.clone();
        let org_for_clone = args.org.clone();
        let repo_name = repo.name.clone();

        task::spawn(async move {
            let default_branch = match gh_clone.get_default_branch(&org_for_clone, &repo_name).await {
                Ok(branch) => branch,
                Err(e) => {
                    tracing::warn!(
                        "Failed to get default branch for {}/{}: {}",
                        org_for_clone,
                        repo_name,
                        e
                    );
                    drop(permit);
                    return;
                }
            };

            eprintln!("Scanning {}/{}...", org_for_clone, repo_name);

            let tmp = match clone_to_temp(&org_for_clone, &repo_name, &default_branch) {
                Ok(tmp) => tmp,
                Err(e) => {
                    tracing::warn!("Failed to clone {}/{}: {}", org_for_clone, repo_name, e);
                    drop(permit);
                    return;
                }
            };

            let findings = scan_repo(tmp.path(), &format!("{}/{}", org_for_clone, repo_name));

            for f in findings {
                if tx_clone.send(f).await.is_err() {
                    break;
                }
            }

            drop(permit);
        });
    }
    drop(tx);

    let mut findings = Vec::new();
    while let Some(f) = rx.recv().await {
        let repo_name = f.repository.clone();
        findings.push(f);
        mark_scanned(&mut manifest, repo_name);
    }

    if args.skip_existing {
        if let Err(e) = write_manifest(&args.org, &manifest) {
            tracing::warn!("Failed to write cache: {}", e);
        }
    }

    let output_writer: Box<dyn Write> = if let Some(ref path) = args.output {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(crate::error::AppError::Io)?;
        }
        let file = File::create(path).map_err(crate::error::AppError::Io)?;
        Box::new(BufWriter::new(file))
    } else {
        Box::new(BufWriter::new(io::stdout()))
    };

    match args.format.as_str() {
        "text" => {
            let mut writer = output_writer;
            print_findings_text(&findings, &mut *writer).map_err(crate::error::AppError::Io)?;
            print_summary_text(total_repos, &findings, &mut *writer)
                .map_err(crate::error::AppError::Io)?;
        }
        "json" => {
            let mut writer = output_writer;
            print_findings_json(&args.org, total_repos, &findings, &mut *writer)
                .map_err(crate::error::AppError::Io)?;
        }
        "sarif" => {
            let mut writer = output_writer;
            print_findings_sarif(&findings, &args.org, &mut *writer)
                .map_err(crate::error::AppError::Io)?;
        }
        _ => {
            return Err(crate::error::AppError::GhCli(format!(
                "Unknown format: {}",
                args.format
            )));
        }
    }

    Ok(())
}
