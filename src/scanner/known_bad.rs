#[derive(Debug, Clone)]
pub struct KnownBadAction {
    pub action: &'static str,
    pub ref_: &'static str,
    pub cve_id: &'static str,
    pub reason: &'static str,
}

pub const KNOWN_BAD_ACTIONS: &[KnownBadAction] = &[KnownBadAction {
    action: "aquasecurity/trivy-action",
    ref_: "v0.34.2",
    cve_id: "CVE-2026-33634",
    reason: "Supply chain attack via compromised commit",
}];

#[allow(dead_code)]
pub fn is_known_bad(action_name: &str, action_ref: &str) -> Option<&'static KnownBadAction> {
    KNOWN_BAD_ACTIONS
        .iter()
        .find(|kb| kb.action == action_name && kb.ref_ == action_ref)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_bad_match() {
        let result = is_known_bad("aquasecurity/trivy-action", "v0.34.2");
        assert!(result.is_some());
        assert_eq!(result.unwrap().cve_id, "CVE-2026-33634");
    }

    #[test]
    fn test_known_bad_no_match_different_version() {
        let result = is_known_bad("aquasecurity/trivy-action", "v0.34.1");
        assert!(result.is_none());
    }

    #[test]
    fn test_known_bad_no_match_different_action() {
        let result = is_known_bad("some/other-action", "v0.34.2");
        assert!(result.is_none());
    }
}
