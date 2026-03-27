use std::io::Write;

use chrono::Utc;
use serde::Serialize;

use crate::scanner::Finding;

#[derive(Serialize)]
struct JsonOutput {
    org: String,
    #[serde(rename = "scanned_at")]
    scanned_at: String,
    #[serde(rename = "total_repos_scanned")]
    total_repos_scanned: usize,
    findings: Vec<Finding>,
}

pub fn print_findings_json(
    org: &str,
    total_repos: usize,
    findings: &[Finding],
    mut writer: impl Write,
) -> std::io::Result<()> {
    let output = JsonOutput {
        org: org.to_string(),
        scanned_at: Utc::now().to_rfc3339(),
        total_repos_scanned: total_repos,
        findings: findings.to_vec(),
    };

    let json = serde_json::to_string_pretty(&output).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    })?;

    writer.write_all(json.as_bytes())?;
    writer.write_all(b"\n")?;
    Ok(())
}
