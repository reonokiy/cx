use cx_protocol::host_matches_pattern;
use globset::{Glob, GlobMatcher};
use thiserror::Error;

use crate::manifest::{PolicyEffect, PolicyRuleConfig};
use crate::sigv4::extract_all_aws_actions;
use crate::mcp::{
    McpActionItem, format_mcp_action_label, parse_mcp_jsonrpc_body, summarize_mcp_actions,
};

#[derive(Debug, Error)]
pub enum PolicyCompileError {
    #[error("invalid path glob '{0}': {1}")]
    InvalidGlob(String, String),
    #[error("invalid MCP method glob '{0}': {1}")]
    InvalidMcpMethodGlob(String, String),
    #[error("invalid MCP tool glob '{0}': {1}")]
    InvalidMcpToolGlob(String, String),
    #[error("invalid AWS action glob '{0}': {1}")]
    InvalidAwsActionGlob(String, String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

struct CompiledRule {
    effect: PolicyEffect,
    methods: Vec<String>,
    hosts: Vec<String>,
    paths: Vec<GlobMatcher>,
    mcp_methods: Vec<GlobMatcher>,
    mcp_tools: Vec<GlobMatcher>,
    aws_actions: Vec<GlobMatcher>,
}

impl CompiledRule {
    fn is_aws_constrained(&self) -> bool {
        !self.aws_actions.is_empty()
    }

    fn matches_host_path(&self, host_lc: &str, path_only: &str) -> bool {
        let host_ok = self.hosts.is_empty()
            || self
                .hosts
                .iter()
                .any(|p| p == "*" || host_matches_pattern(host_lc, p));
        host_ok && (self.paths.is_empty() || self.paths.iter().any(|m| m.is_match(path_only)))
    }

    /// Methods list is a narrow (non-wildcard) selection.
    fn has_narrow_methods(&self) -> bool {
        !self.methods.is_empty() && !self.methods.iter().any(|m| m == "*")
    }

    fn any_aws_action_matches(&self, actions: &[String]) -> bool {
        actions
            .iter()
            .any(|a| self.aws_actions.iter().any(|g| g.is_match(a.as_str())))
    }

    fn all_aws_actions_match(&self, actions: &[String]) -> bool {
        !actions.is_empty()
            && actions
                .iter()
                .all(|a| self.aws_actions.iter().any(|g| g.is_match(a.as_str())))
    }

    fn is_mcp_constrained(&self) -> bool {
        !self.mcp_methods.is_empty() || !self.mcp_tools.is_empty()
    }

    fn matches_http(&self, method_up: &str, host_lc: &str, path_only: &str) -> bool {
        let method_ok = self.methods.is_empty()
            || self.methods.iter().any(|m| m == "*" || m == method_up);
        if !method_ok {
            return false;
        }
        let host_ok = self.hosts.is_empty()
            || self
                .hosts
                .iter()
                .any(|p| p == "*" || host_matches_pattern(host_lc, p));
        if !host_ok {
            return false;
        }
        self.paths.is_empty() || self.paths.iter().any(|m| m.is_match(path_only))
    }

    fn matches_mcp_item(&self, item: &McpActionItem) -> bool {
        if !self.is_mcp_constrained() {
            return true;
        }
        let method_ok = if self.mcp_methods.is_empty() {
            item.method == "tools/call"
        } else {
            self.mcp_methods.iter().any(|m| m.is_match(&item.method))
        };
        if !method_ok {
            return false;
        }
        if self.mcp_tools.is_empty() {
            return true;
        }
        item.method == "tools/call"
            && item
                .tool
                .as_deref()
                .is_some_and(|tool| self.mcp_tools.iter().any(|g| g.is_match(tool)))
    }
}

/// Deny-by-default L7 HTTP policy engine (explicit deny always wins over allow).
pub struct CompiledPolicy {
    rules: Vec<CompiledRule>,
}

impl CompiledPolicy {
    pub fn compile(configs: &[PolicyRuleConfig]) -> Result<Self, PolicyCompileError> {
        let mut rules = Vec::with_capacity(configs.len());
        for cfg in configs {
            let mut paths = Vec::with_capacity(cfg.paths.len());
            for p in &cfg.paths {
                let glob = Glob::new(p)
                    .map_err(|e| PolicyCompileError::InvalidGlob(p.clone(), e.to_string()))?;
                paths.push(glob.compile_matcher());
            }
            let mut mcp_methods = Vec::with_capacity(cfg.mcp_methods.len());
            for m in &cfg.mcp_methods {
                let glob = Glob::new(m).map_err(|e| {
                    PolicyCompileError::InvalidMcpMethodGlob(m.clone(), e.to_string())
                })?;
                mcp_methods.push(glob.compile_matcher());
            }
            let mut mcp_tools = Vec::with_capacity(cfg.mcp_tools.len());
            for t in &cfg.mcp_tools {
                let glob = Glob::new(t).map_err(|e| {
                    PolicyCompileError::InvalidMcpToolGlob(t.clone(), e.to_string())
                })?;
                mcp_tools.push(glob.compile_matcher());
            }
            let mut aws_actions = Vec::with_capacity(cfg.aws_actions.len());
            for a in &cfg.aws_actions {
                let glob = Glob::new(a).map_err(|e| {
                    PolicyCompileError::InvalidAwsActionGlob(a.clone(), e.to_string())
                })?;
                aws_actions.push(glob.compile_matcher());
            }
            rules.push(CompiledRule {
                effect: cfg.effect,
                methods: cfg.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
                hosts: cfg
                    .hosts
                    .iter()
                    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
                    .collect(),
                paths,
                mcp_methods,
                mcp_tools,
                aws_actions,
            });
        }
        Ok(Self { rules })
    }

    /// Fast pre-body HTTP check: denies early if an unconditional Deny hits or no Allow rule matches HTTP fields.
    pub fn evaluate_http_precheck(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
    ) -> Option<PolicyDecision> {
        let method_up = method.to_ascii_uppercase();
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let path_only = path_and_query
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(path_and_query);

        let mut has_allow = false;
        for rule in &self.rules {
            if !rule.matches_http(&method_up, &host_lc, path_only) {
                continue;
            }
            match rule.effect {
                PolicyEffect::Deny if !rule.is_mcp_constrained() && !rule.is_aws_constrained() => {
                    return Some(PolicyDecision::Deny(format!(
                        "explicitly denied by policy ({method_up} {host_lc}{path_only})"
                    )));
                }
                PolicyEffect::Allow => has_allow = true,
                PolicyEffect::Deny => {}
            }
        }
        if !has_allow {
            Some(PolicyDecision::Deny(format!(
                "no allow policy matched ({method_up} {host_lc}{path_only})"
            )))
        } else {
            None
        }
    }

    pub fn evaluate(&self, method: &str, host: &str, path_and_query: &str) -> PolicyDecision {
        self.evaluate_with_body(method, host, path_and_query, b"").0
    }

    pub fn evaluate_simulated(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        mcp_method: Option<&str>,
        mcp_tool: Option<&str>,
    ) -> PolicyDecision {
        self.evaluate_simulated_with_aws(method, host, path_and_query, mcp_method, mcp_tool, None)
    }

    pub fn evaluate_simulated_with_aws(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        mcp_method: Option<&str>,
        mcp_tool: Option<&str>,
        aws_action: Option<&str>,
    ) -> PolicyDecision {
        let clean_method = mcp_method.map(str::trim).filter(|s| !s.is_empty());
        let clean_tool = mcp_tool.map(str::trim).filter(|s| !s.is_empty());
        let clean_aws = aws_action.map(str::trim).filter(|s| !s.is_empty());
        let headers: Vec<(String, Vec<u8>)> = clean_aws
            .map(|a| vec![("x-amz-target".to_string(), a.as_bytes().to_vec())])
            .unwrap_or_default();
        if clean_method.is_none() && clean_tool.is_none() {
            return self
                .evaluate_with_request(method, host, path_and_query, &headers, b"")
                .0;
        }
        let eff_method = clean_method.unwrap_or("tools/call");
        let payload = if eff_method == "tools/call" {
            if let Some(tool) = clean_tool {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": eff_method,
                    "params": { "name": tool, "arguments": {} }
                })
            } else {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": eff_method
                })
            }
        } else {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": eff_method
            })
        };
        let bytes = serde_json::to_vec(&payload).unwrap_or_default();
        self.evaluate_with_request(method, host, path_and_query, &headers, &bytes)
            .0
    }

    /// Evaluate HTTP + optional JSON-RPC MCP payload, returning decision plus optional `(mcp_method, mcp_tool)` audit summary.
    pub fn evaluate_with_body(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> (PolicyDecision, Option<(String, Option<String>)>) {
        self.evaluate_with_request(method, host, path_and_query, &[], body)
    }

    /// Evaluate HTTP + request headers (for AWS `X-Amz-Target`) + optional MCP / AWS payload.
    pub fn evaluate_with_request(
        &self,
        method: &str,
        host: &str,
        path_and_query: &str,
        headers: &[(String, Vec<u8>)],
        body: &[u8],
    ) -> (PolicyDecision, Option<(String, Option<String>)>) {
        let method_up = method.to_ascii_uppercase();
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let path_only = path_and_query
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(path_and_query);

        let aws_actions = extract_all_aws_actions(headers, path_and_query, body);
        // Any rule scoped to this host/path that uses `aws_actions` marks the endpoint as AWS-aware.
        let policy_uses_aws = self
            .rules
            .iter()
            .any(|r| r.is_aws_constrained() && r.matches_host_path(&host_lc, path_only));
        let safe_read_method = matches!(method_up.as_str(), "GET" | "HEAD");

        let http_rules: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| r.matches_http(&method_up, &host_lc, path_only))
            .filter(|r| match (r.effect, r.is_aws_constrained()) {
                (PolicyEffect::Allow, true) => r.all_aws_actions_match(&aws_actions),
                (PolicyEffect::Deny, true) => r.any_aws_action_matches(&aws_actions),
                // A narrow GET/HEAD allow must not smuggle `?Action=<Mutation>` past aws_actions rules.
                (PolicyEffect::Allow, false) => {
                    !(policy_uses_aws
                        && safe_read_method
                        && !aws_actions.is_empty()
                        && r.has_narrow_methods())
                }
                (PolicyEffect::Deny, false) => true,
            })
            .collect();

        if http_rules
            .iter()
            .any(|r| r.effect == PolicyEffect::Deny && !r.is_mcp_constrained())
        {
            return (
                PolicyDecision::Deny(format!(
                    "explicitly denied by policy ({method_up} {host_lc}{path_only})"
                )),
                None,
            );
        }

        if !http_rules.iter().any(|r| r.effect == PolicyEffect::Allow) {
            return (
                PolicyDecision::Deny(format!(
                    "no allow policy matched ({method_up} {host_lc}{path_only})"
                )),
                None,
            );
        }

        let any_mcp_deny = http_rules
            .iter()
            .any(|r| r.effect == PolicyEffect::Deny && r.is_mcp_constrained());
        let any_pure_http_allow = http_rules
            .iter()
            .any(|r| r.effect == PolicyEffect::Allow && !r.is_mcp_constrained());

        let has_non_ws_body = body.iter().any(|b| !b.is_ascii_whitespace());
        if has_non_ws_body && (method_up == "POST" || any_mcp_deny || !any_pure_http_allow) {
            match parse_mcp_jsonrpc_body(body) {
                Ok(items) => {
                    let summary = Some(summarize_mcp_actions(&items));
                    for item in &items {
                        let mut item_allowed = false;
                        for rule in &http_rules {
                            if !rule.matches_mcp_item(item) {
                                continue;
                            }
                            match rule.effect {
                                PolicyEffect::Deny => {
                                    return (
                                        PolicyDecision::Deny(format!(
                                            "explicitly denied by policy ({method_up} {host_lc}{path_only} [{}])",
                                            format_mcp_action_label(item)
                                        )),
                                        summary,
                                    );
                                }
                                PolicyEffect::Allow => {
                                    item_allowed = true;
                                }
                            }
                        }
                        if !item_allowed {
                            return (
                                PolicyDecision::Deny(format!(
                                    "no allow policy matched ({method_up} {host_lc}{path_only} [{}])",
                                    format_mcp_action_label(item)
                                )),
                                summary,
                            );
                        }
                    }
                    return (PolicyDecision::Allow, summary);
                }
                Err(_) => {
                    if any_mcp_deny {
                        return (
                            PolicyDecision::Deny(format!(
                                "invalid MCP JSON-RPC payload denied by active MCP policy ({method_up} {host_lc}{path_only})"
                            )),
                            None,
                        );
                    }
                    if any_pure_http_allow {
                        return (PolicyDecision::Allow, None);
                    }
                    return (
                        PolicyDecision::Deny(format!(
                            "no allow policy matched ({method_up} {host_lc}{path_only}: invalid or missing MCP JSON-RPC body)"
                        )),
                        None,
                    );
                }
            }
        }

        if any_mcp_deny && !matches!(method_up.as_str(), "GET" | "HEAD" | "DELETE" | "OPTIONS") {
            return (
                PolicyDecision::Deny(format!(
                    "empty body denied by active MCP policy ({method_up} {host_lc}{path_only})"
                )),
                None,
            );
        }

        if any_pure_http_allow {
            (PolicyDecision::Allow, None)
        } else {
            (
                PolicyDecision::Deny(format!(
                    "no allow policy matched ({method_up} {host_lc}{path_only})"
                )),
                None,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_structured_rules_and_deny_precedence() {
        let rules = vec![
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["GET".into(), "HEAD".into()],
                hosts: vec!["api.github.com".into()],
                paths: vec!["/user".into(), "/repos/my-org/**".into()],
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Deny,
                methods: vec!["*".into()],
                hosts: vec!["api.github.com".into()],
                paths: vec!["/repos/my-org/secret-repo/**".into()],
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
        ];
        let policy = CompiledPolicy::compile(&rules).unwrap();

        assert_eq!(
            policy.evaluate("GET", "api.github.com", "/repos/my-org/cx/pulls?state=open"),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate("GET", "api.github.com", "/user"),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate("POST", "api.github.com", "/repos/my-org/cx/pulls"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            policy.evaluate("GET", "api.github.com", "/repos/my-org/secret-repo/issues"),
            PolicyDecision::Deny(_)
        ));
    }

    #[test]
    fn enforces_mcp_tool_rules_batch_and_fail_closed() {
        let rules = vec![
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["GET".into(), "DELETE".into()],
                hosts: vec!["mcp.example.com".into()],
                paths: vec!["/mcp".into()],
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["POST".into()],
                hosts: vec!["mcp.example.com".into()],
                paths: vec!["/mcp".into()],
                mcp_methods: vec!["initialize".into(), "notifications/*".into(), "tools/list".into()],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["POST".into()],
                hosts: vec!["mcp.example.com".into()],
                paths: vec!["/mcp".into()],
                mcp_methods: vec!["tools/call".into()],
                mcp_tools: vec!["get_*".into(), "list_*".into()],
                aws_actions: vec![],
            },
        ];
        let policy = CompiledPolicy::compile(&rules).unwrap();

        assert_eq!(policy.evaluate("GET", "mcp.example.com", "/mcp"), PolicyDecision::Allow);
        assert_eq!(
            policy.evaluate_http_precheck("DELETE", "mcp.example.com", "/mcp"),
            None
        );

        let list_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
        let (dec, sum) = policy.evaluate_with_body("POST", "mcp.example.com", "/mcp", list_req);
        assert_eq!(dec, PolicyDecision::Allow);
        assert_eq!(sum, Some(("tools/list".into(), None)));

        let notif_req = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let (dec, _) = policy.evaluate_with_body("POST", "mcp.example.com", "/mcp", notif_req);
        assert_eq!(dec, PolicyDecision::Allow);

        let read_req = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#;
        let (dec, sum) = policy.evaluate_with_body("POST", "mcp.example.com", "/mcp", read_req);
        assert_eq!(dec, PolicyDecision::Allow);
        assert_eq!(sum, Some(("tools/call".into(), Some("get_status".into()))));

        let write_req = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_message","arguments":{}}}"#;
        let (dec, sum) = policy.evaluate_with_body("POST", "mcp.example.com", "/mcp", write_req);
        assert!(matches!(dec, PolicyDecision::Deny(ref msg) if msg.contains("tools/call:send_message")));
        assert_eq!(sum, Some(("tools/call".into(), Some("send_message".into()))));

        // Batch smuggling: [tools/list, tools/call:delete_all] -> MUST DENY
        let batch_smuggle = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/list"},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_all"}}
        ]"#;
        let (dec, _) = policy.evaluate_with_body("POST", "mcp.example.com", "/mcp", batch_smuggle);
        assert!(matches!(dec, PolicyDecision::Deny(_)));

        // Malformed JSON on MCP-constrained endpoint -> fail closed
        let (dec, _) = policy.evaluate_with_body("POST", "mcp.example.com", "/mcp", b"{bad");
        assert!(matches!(dec, PolicyDecision::Deny(_)));

        // Full allow + explicit MCP tool deny fails closed on malformed JSON, keeps GET/DELETE allowed
        let full_with_deny = CompiledPolicy::compile(&[
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["*".into()],
                hosts: vec!["mcp.example.com".into()],
                paths: vec!["/mcp".into()],
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Deny,
                methods: vec!["POST".into()],
                hosts: vec!["mcp.example.com".into()],
                paths: vec!["/mcp".into()],
                mcp_methods: vec![],
                mcp_tools: vec!["delete_*".into()],
                aws_actions: vec![],
            },
        ])
        .unwrap();

        assert_eq!(full_with_deny.evaluate("DELETE", "mcp.example.com", "/mcp"), PolicyDecision::Allow);
        assert!(matches!(
            full_with_deny.evaluate_with_body("POST", "mcp.example.com", "/mcp", b"not-json").0,
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            full_with_deny.evaluate_simulated("POST", "mcp.example.com", "/mcp", Some("tools/call"), Some("delete_user")),
            PolicyDecision::Deny(_)
        ));
        assert_eq!(
            full_with_deny.evaluate_simulated("POST", "mcp.example.com", "/mcp", Some("tools/call"), Some("get_user")),
            PolicyDecision::Allow
        );
    }
}
