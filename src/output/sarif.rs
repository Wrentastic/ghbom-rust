use std::collections::BTreeMap;
use std::io::Write;

use serde::Serialize;

use crate::scanner::known_bad::KNOWN_BAD_ACTIONS;
use crate::scanner::Finding;

#[derive(Serialize)]
struct SarifOutput {
    #[serde(rename = "$schema")]
    schema: String,
    version: String,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
    artifacts: SarifArtifacts,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
struct SarifDriver {
    name: String,
    version: String,
    #[serde(rename = "informationUri")]
    information_uri: String,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
struct SarifRule {
    id: String,
    name: String,
    #[serde(rename = "shortDescription")]
    short_description: SarifMessage,
}

#[derive(Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Serialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    #[serde(rename = "ruleIndex")]
    rule_index: usize,
    level: String,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
    #[serde(rename = "uriBaseId")]
    uri_base_id: String,
}

#[derive(Serialize)]
struct SarifArtifacts {
    contents: SarifArtifactContents,
}

#[derive(Serialize)]
struct SarifArtifactContents {
    added: Vec<SarifArtifactLocation>,
}

fn rule_index_for_action(action: &str, ref_: &str) -> usize {
    for (i, kb) in KNOWN_BAD_ACTIONS.iter().enumerate() {
        if kb.action == action && kb.ref_ == ref_ {
            return i;
        }
    }
    0
}

#[allow(dead_code)]
fn cve_to_rule_id(cve: &str) -> String {
    format!("GHBOM-{}", cve.replace("CVE-", "").replace("-", ""))
}

pub fn print_findings_sarif(
    findings: &[Finding],
    org: &str,
    mut writer: impl Write,
) -> std::io::Result<()> {
    let rules: Vec<SarifRule> = KNOWN_BAD_ACTIONS
        .iter()
        .enumerate()
        .map(|(i, kb)| SarifRule {
            id: format!("GHBOM{}", i + 1),
            name: "KnownVulnerableAction".to_string(),
            short_description: SarifMessage {
                text: format!(
                    "Action '{}@{}' is known to be compromised ({})",
                    kb.action, kb.ref_, kb.cve_id
                ),
            },
        })
        .collect();

    let mut seen_repos: BTreeMap<String, ()> = BTreeMap::new();
    for f in findings {
        seen_repos.insert(f.repository.clone(), ());
    }

    let results: Vec<SarifResult> = findings
        .iter()
        .map(|f| {
            let rule_idx = rule_index_for_action(&f.action, &f.action_ref);
            SarifResult {
                rule_id: format!("GHBOM{}", rule_idx + 1),
                rule_index: rule_idx,
                level: "warning".to_string(),
                message: SarifMessage {
                    text: format!(
                        "Action '{}@{}' is known to be compromised ({})",
                        f.action, f.action_ref, f.cve_id
                    ),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: f.workflow_file.clone(),
                            uri_base_id: "SRC_ROOT".to_string(),
                        },
                    },
                }],
            }
        })
        .collect();

    let run = SarifRun {
        tool: SarifTool {
            driver: SarifDriver {
                name: "ghbom".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                information_uri: format!("https://github.com/{}/ghbom", org),
                rules,
            },
        },
        results,
        artifacts: SarifArtifacts {
            contents: SarifArtifactContents {
                added: seen_repos
                    .keys()
                    .map(|repo| SarifArtifactLocation {
                        uri: format!("https://github.com/{}", repo),
                        uri_base_id: "SRC_ROOT".to_string(),
                    })
                    .collect(),
            },
        },
    };

    let output = SarifOutput {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
            .to_string(),
        version: "2.1.0".to_string(),
        runs: vec![run],
    };

    let json = serde_json::to_string_pretty(&output).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    })?;

    writer.write_all(json.as_bytes())?;
    writer.write_all(b"\n")?;
    Ok(())
}
