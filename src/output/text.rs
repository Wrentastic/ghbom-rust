use std::io::Write;

use crate::scanner::Finding;

pub fn print_findings_text(
    findings: &[Finding],
    mut writer: impl Write,
) -> std::io::Result<()> {
    for (i, f) in findings.iter().enumerate() {
        writeln!(writer, "[REPO] {}", f.repository)?;
        writeln!(writer, "  WORKFLOW: {}", f.workflow_file)?;
        writeln!(writer, "  ACTION: {}@{}", f.action, f.action_ref)?;
        writeln!(writer, "  CVE: {}", f.cve_id)?;
        writeln!(writer, "  REASON: {}", f.reason)?;
        if i < findings.len() - 1 {
            writeln!(writer)?;
        }
    }
    Ok(())
}

pub fn print_summary_text(
    total_repos: usize,
    findings: &[Finding],
    mut writer: impl Write,
) -> std::io::Result<()> {
    let vulnerable_repos: std::collections::HashSet<_> = findings.iter().map(|f| &f.repository).collect();
    writeln!(
        writer,
        "Scanned {} repos, found {} vulnerable actions in {} repos.",
        total_repos,
        findings.len(),
        vulnerable_repos.len()
    )?;
    Ok(())
}
