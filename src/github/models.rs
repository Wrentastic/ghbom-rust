use serde::Deserialize;

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct Repo {
    pub name: String,
    pub default_branch: String,
    pub clone_url: String,
    pub html_url: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct RepoList {
    pub total_count: u32,
    pub repositories: Vec<Repo>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct RateLimitResource {
    pub limit: u32,
    pub remaining: u32,
    pub reset: u64,
    pub used: u32,
    #[serde(rename = "resource_name")]
    pub resource_name: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct RateLimit {
    pub resources: RateLimitResources,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
pub struct RateLimitResources {
    pub core: RateLimitResource,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RateLimitStatus {
    pub remaining: u32,
    pub reset: u64,
}
