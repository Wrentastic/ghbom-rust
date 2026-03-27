use std::time::Duration;

use reqwest::Client;
use serde::Deserialize;

use crate::error::{AppError, Result};

use super::models::RateLimitStatus;

const GITHUB_API_URL: &str = "https://api.github.com";
const BASE_BACKOFF_MS: u64 = 1000;
const MAX_RETRIES: u32 = 5;

#[derive(Clone)]
pub struct GhClient {
    client: Client,
    token: String,
}

impl GhClient {
    pub async fn new() -> Result<Self> {
        let token = Self::read_auth_token().await?;
        let client = Client::builder()
            .user_agent("ghbom/0.1.0")
            .build()
            .map_err(AppError::Http)?;
        Ok(Self { client, token })
    }

    async fn read_auth_token() -> Result<String> {
        let output = tokio::process::Command::new("gh")
            .args(["auth", "token"])
            .output()
            .await
            .map_err(|e| AppError::GhCli(format!("failed to spawn gh: {}", e)))?;

        if !output.status.success() {
            return Err(AppError::GhCli(
                "gh auth token failed. Is GitHub CLI authenticated?".to_string(),
            ));
        }

        let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if token.is_empty() {
            return Err(AppError::GhCli("gh auth token returned empty string".to_string()));
        }

        Ok(token)
    }

    #[allow(dead_code)]
    pub async fn get_rate_limit_status(&self) -> Result<RateLimitStatus> {
        let output = tokio::process::Command::new("gh")
            .args(["api", "rate_limit"])
            .output()
            .await
            .map_err(|e| AppError::GhCli(format!("failed to spawn gh api rate_limit: {}", e)))?;

        if !output.status.success() {
            return Err(AppError::GhCli("gh api rate_limit failed".to_string()));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let rate_limit: serde_json::Value =
            serde_json::from_str(&stdout).map_err(|e| AppError::GhCli(format!("bad rate_limit JSON: {}", e)))?;

        let remaining = rate_limit["resources"]["core"]["remaining"]
            .as_u64()
            .unwrap_or(0) as u32;
        let reset = rate_limit["resources"]["core"]["reset"]
            .as_u64()
            .unwrap_or(0);

        Ok(RateLimitStatus { remaining, reset })
    }

    pub async fn list_org_repos(&self, org: &str, page: u32) -> Result<Vec<super::models::Repo>> {
        let url = format!("{}/orgs/{}/repos?page={}&per_page=100", GITHUB_API_URL, org, page);

        let mut retries = 0;
        loop {
            let response = self
                .client
                .get(&url)
                .header("Authorization", format!("Bearer {}", self.token))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await
                .map_err(AppError::Http)?;

            if response.status() == reqwest::StatusCode::FORBIDDEN {
                if retries >= MAX_RETRIES {
                    return Err(AppError::RateLimit { retry_after: None });
                }

                let retry_after = response
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok());

                if let Some(seconds) = retry_after {
                    tracing::warn!("Rate limited, waiting {} seconds", seconds);
                    tokio::time::sleep(Duration::from_secs(seconds + 5)).await;
                } else {
                    let backoff = BASE_BACKOFF_MS * 2u64.pow(retries);
                    tracing::warn!("Rate limited, backing off for {}ms", backoff);
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
                retries += 1;
                continue;
            }

            if !response.status().is_success() {
                let status = response.status();
                let body = response.text().await.unwrap_or_default();
                return Err(AppError::Api(format!("HTTP {}: {}", status, body)));
            }

            let repos: Vec<super::models::Repo> = response.json().await.map_err(AppError::Http)?;
            return Ok(repos);
        }
    }

    pub async fn get_default_branch(&self, owner: &str, repo: &str) -> Result<String> {
        let url = format!("{}/repos/{}/{}", GITHUB_API_URL, owner, repo);

        #[derive(Deserialize)]
        struct RepoInfo {
            default_branch: String,
        }

        let mut retries = 0;
        loop {
            let response = self
                .client
                .get(&url)
                .header("Authorization", format!("Bearer {}", self.token))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .send()
                .await
                .map_err(AppError::Http)?;

            if response.status() == reqwest::StatusCode::FORBIDDEN {
                if retries >= MAX_RETRIES {
                    return Err(AppError::RateLimit { retry_after: None });
                }
                let backoff = BASE_BACKOFF_MS * 2u64.pow(retries);
                tracing::warn!("Rate limited on repo info, backing off for {}ms", backoff);
                tokio::time::sleep(Duration::from_millis(backoff)).await;
                retries += 1;
                continue;
            }

            if !response.status().is_success() {
                let status = response.status();
                let body = response.text().await.unwrap_or_default();
                return Err(AppError::Api(format!("HTTP {}: {}", status, body)));
            }

            let info: RepoInfo = response.json().await.map_err(AppError::Http)?;
            return Ok(info.default_branch);
        }
    }
}
