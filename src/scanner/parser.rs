use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::Result;
use crate::scanner::known_bad::is_known_bad;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub repository: String,
    pub workflow_file: String,
    pub action: String,
    pub action_ref: String,
    pub cve_id: String,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
struct Workflow {
    #[serde(rename = "on", default)]
    #[allow(dead_code)]
    pub on: Option<serde_yaml::Value>,
    jobs: Option<BTreeMap<String, Job>>,
}

#[derive(Debug, Deserialize)]
struct Job {
    steps: Option<Vec<Step>>,
}

#[derive(Debug, Deserialize)]
struct Step {
    #[serde(rename = "uses")]
    pub uses: Option<String>,
}

pub fn parse_workflow_file(
    repo_name: &str,
    workflow_path: &Path,
) -> Result<Vec<Finding>> {
    let content = std::fs::read_to_string(workflow_path)?;
    let workflow: Workflow = serde_yaml::from_str(&content)?;

    let mut findings = Vec::new();

    if let Some(jobs) = workflow.jobs {
        for (_job_name, job) in jobs {
            if let Some(steps) = job.steps {
                for step in steps {
                    if let Some(uses) = step.uses {
                        if let Some((action_name, action_ref)) = parse_uses(&uses) {
                            if let Some(kb) = is_known_bad(&action_name, &action_ref) {
                                findings.push(Finding {
                                    repository: repo_name.to_string(),
                                    workflow_file: workflow_path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("unknown")
                                        .to_string(),
                                    action: action_name,
                                    action_ref: action_ref.clone(),
                                    cve_id: kb.cve_id.to_string(),
                                    reason: kb.reason.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(findings)
}

fn parse_uses(uses: &str) -> Option<(String, String)> {
    if let Some((action_name, action_ref)) = uses.split_once('@') {
        Some((action_name.to_string(), action_ref.to_string()))
    } else {
        None
    }
}

pub fn scan_repo(temp_dir: &Path, repo_name: &str) -> Vec<Finding> {
    let workflow_dir = temp_dir.join(".github").join("workflows");

    if !workflow_dir.exists() {
        return Vec::new();
    }

    let mut findings = Vec::new();

    for entry in WalkDir::new(&workflow_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        if let Some(ext) = path.extension() {
            if ext == "yml" || ext == "yaml" {
                match parse_workflow_file(repo_name, path) {
                    Ok(mut f) => findings.append(&mut f),
                    Err(e) => tracing::trace!("Failed to parse {:?}: {}", path, e),
                }
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_parse_workflow_with_known_bad() {
        let tmp = TempDir::new().unwrap();
        let workflow_path = tmp.path().join("ci.yml");

        let yaml = r#"
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aquasecurity/trivy-action@v0.34.2
        with:
          args: run
"#;

        std::fs::write(&workflow_path, yaml).unwrap();

        let findings = parse_workflow_file("test-org/test-repo", &workflow_path).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].action, "aquasecurity/trivy-action");
        assert_eq!(findings[0].action_ref, "v0.34.2");
        assert_eq!(findings[0].cve_id, "CVE-2026-33634");
    }

    #[test]
    fn test_parse_workflow_clean() {
        let tmp = TempDir::new().unwrap();
        let workflow_path = tmp.path().join("ci.yml");

        let yaml = r#"
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aquasecurity/trivy-action@v0.34.0
"#;

        std::fs::write(&workflow_path, yaml).unwrap();

        let findings = parse_workflow_file("test-org/test-repo", &workflow_path).unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn test_parse_workflow_different_version_no_match() {
        let tmp = TempDir::new().unwrap();
        let workflow_path = tmp.path().join("ci.yml");

        let yaml = r#"
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/trivy-action@v0.34.1
"#;

        std::fs::write(&workflow_path, yaml).unwrap();

        let findings = parse_workflow_file("test-org/test-repo", &workflow_path).unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn test_parse_malformed_yaml() {
        let tmp = TempDir::new().unwrap();
        let workflow_path = tmp.path().join("broken.yml");

        std::fs::write(&workflow_path, "not: valid: yaml: :").unwrap();

        let result = parse_workflow_file("test-org/test-repo", &workflow_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_uses() {
        assert_eq!(parse_uses("actions/checkout@v4"), Some(("actions/checkout".to_string(), "v4".to_string())));
        assert_eq!(parse_uses("owner/action@ref"), Some(("owner/action".to_string(), "ref".to_string())));
        assert_eq!(parse_uses("no-at-sign"), None);
    }

    #[test]
    fn test_scan_repo_no_workflows() {
        let tmp = TempDir::new().unwrap();
        let findings = scan_repo(tmp.path(), "test-org/test-repo");
        assert!(findings.is_empty());
    }

    #[test]
    fn test_scan_repo_with_workflows() {
        let tmp = TempDir::new().unwrap();
        let workflows_dir = tmp.path().join(".github").join("workflows");
        std::fs::create_dir_all(&workflows_dir).unwrap();

        let yaml = r#"
name: CI
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/trivy-action@v0.34.2
"#;
        std::fs::write(workflows_dir.join("ci.yml"), yaml).unwrap();

        let findings = scan_repo(tmp.path(), "test-org/test-repo");
        assert_eq!(findings.len(), 1);
    }
}
