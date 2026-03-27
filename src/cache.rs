use std::fs;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CacheEntry {
    pub repo: String,
    #[serde(rename = "scanned_at")]
    pub scanned_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CacheManifest {
    pub version: u32,
    pub org: String,
    pub entries: Vec<CacheEntry>,
}

fn cache_base_dir() -> PathBuf {
    directories::ProjectDirs::from("com", "ghbom", "ghbom")
        .map(|d| d.cache_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("~/.ghbom/cache"))
}

pub fn cache_path(org: &str) -> PathBuf {
    cache_base_dir().join(format!("{}.json", org))
}

pub fn read_manifest(org: &str) -> Result<Option<CacheManifest>> {
    let path = cache_path(org);
    if !path.exists() {
        return Ok(None);
    }

    match fs::read_to_string(&path) {
        Ok(contents) => match serde_json::from_str(&contents) {
            Ok(manifest) => Ok(Some(manifest)),
            Err(e) => {
                tracing::warn!(
                    "Corrupt cache file {}: {}. Treating as empty.",
                    path.display(),
                    e
                );
                Ok(None)
            }
        },
        Err(e) => {
            tracing::warn!(
                "Failed to read cache file {}: {}. Treating as empty.",
                path.display(),
                e
            );
            Ok(None)
        }
    }
}

pub fn write_manifest(org: &str, manifest: &CacheManifest) -> Result<()> {
    let path = cache_path(org);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let contents = serde_json::to_string_pretty(manifest)
        .map_err(|e| AppError::Cache(format!("serialization failed: {}", e)))?;

    fs::write(&path, contents)?;

    Ok(())
}

pub fn is_scanned(manifest: &Option<CacheManifest>, repo: &str) -> bool {
    match manifest {
        Some(m) => m.entries.iter().any(|e| e.repo == repo),
        None => false,
    }
}

pub fn mark_scanned(manifest: &mut CacheManifest, repo: String) {
    if !manifest.entries.iter().any(|e| e.repo == repo) {
        manifest.entries.push(CacheEntry {
            repo,
            scanned_at: Utc::now(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache_path(org: &str, dir: &std::path::Path) -> PathBuf {
        dir.join(format!("{}.json", org))
    }

    fn temp_write_manifest(path: &PathBuf, manifest: &CacheManifest) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let contents = serde_json::to_string_pretty(manifest)
            .map_err(|e| AppError::Cache(format!("serialization failed: {}", e)))?;
        fs::write(path, contents)?;
        Ok(())
    }

    fn temp_read_manifest(path: &PathBuf) -> Result<Option<CacheManifest>> {
        if !path.exists() {
            return Ok(None);
        }
        match fs::read_to_string(path) {
            Ok(contents) => match serde_json::from_str(&contents) {
                Ok(manifest) => Ok(Some(manifest)),
                Err(e) => {
                    tracing::warn!("Corrupt cache: {}", e);
                    Ok(None)
                }
            },
            Err(e) => {
                tracing::warn!("Failed to read cache: {}", e);
                Ok(None)
            }
        }
    }

    #[test]
    fn test_cache_roundtrip() {
        let tmp = tempfile::TempDir::new().unwrap();
        let org = "test-org";
        let path = temp_cache_path(org, tmp.path());

        let manifest = CacheManifest {
            version: 1,
            org: org.to_string(),
            entries: vec![CacheEntry {
                repo: "repo-a".to_string(),
                scanned_at: Utc::now(),
            }],
        };

        temp_write_manifest(&path, &manifest).unwrap();

        let loaded = temp_read_manifest(&path).unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        assert_eq!(loaded.org, "test-org");
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].repo, "repo-a");
    }

    #[test]
    fn test_corrupt_cache_treated_as_empty() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("test.json");
        fs::write(&path, "not valid json{{{").unwrap();

        let result = temp_read_manifest(&path);
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn test_mark_scanned() {
        let mut manifest = CacheManifest {
            version: 1,
            org: "test-org".to_string(),
            entries: vec![],
        };

        mark_scanned(&mut manifest, "repo-a".to_string());
        assert!(is_scanned(&Some(manifest.clone()), "repo-a"));
        assert!(!is_scanned(&Some(manifest.clone()), "repo-b"));

        mark_scanned(&mut manifest, "repo-a".to_string());
        assert_eq!(manifest.entries.len(), 1);
    }

    #[test]
    fn test_is_scanned_empty_manifest() {
        assert!(!is_scanned(&None, "repo-a"));
    }
}
