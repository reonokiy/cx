use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use thiserror::Error;

pub const MAX_MCP_INSPECT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MCP_BATCH_ITEMS: usize = 128;
const MAX_SUMMARY_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpActionItem {
    pub method: String,
    pub tool: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMcpUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum McpParseError {
    #[error("empty MCP payload")]
    EmptyBody,
    #[error("MCP payload exceeds maximum inspectable size of {MAX_MCP_INSPECT_BYTES} bytes")]
    PayloadTooLarge,
    #[error("invalid JSON-RPC payload: {0}")]
    InvalidJson(String),
    #[error("JSON-RPC batch must contain 1..={MAX_MCP_BATCH_ITEMS} items")]
    InvalidBatchSize,
    #[error("missing or unsupported jsonrpc version (expected \"2.0\")")]
    InvalidVersion,
    #[error("invalid JSON-RPC envelope or method")]
    InvalidEnvelope,
    #[error("invalid tools/call params (expected object with non-empty string `name`)")]
    InvalidToolCallParams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParamsNameState {
    Valid(String),
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedParams {
    Object(Option<ParamsNameState>),
    NonObject,
}

struct ParamsValue(ParsedParams);

impl<'de> Deserialize<'de> for ParamsValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ParamsVisitor;

        impl<'de> Visitor<'de> for ParamsVisitor {
            type Value = ParamsValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object, array, or null for JSON-RPC params")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut seen = HashSet::new();
                let mut name_state: Option<ParamsNameState> = None;

                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!(
                            "duplicate key '{key}' in JSON-RPC params"
                        )));
                    }
                    if key == "name" {
                        let raw: serde_json::Value = map.next_value()?;
                        match raw {
                            serde_json::Value::String(s) if is_valid_rpc_token(&s) => {
                                name_state = Some(ParamsNameState::Valid(s));
                            }
                            _ => {
                                name_state = Some(ParamsNameState::Invalid);
                            }
                        }
                    } else {
                        let _ = map.next_value::<IgnoredAny>()?;
                    }
                }

                Ok(ParamsValue(ParsedParams::Object(name_state)))
            }

            fn visit_seq<S>(self, mut seq: S) -> Result<Self::Value, S::Error>
            where
                S: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ParamsValue(ParsedParams::NonObject))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParamsValue(ParsedParams::NonObject))
            }

            fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParamsValue(ParsedParams::NonObject))
            }

            fn visit_i64<E>(self, _v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParamsValue(ParsedParams::NonObject))
            }

            fn visit_u64<E>(self, _v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParamsValue(ParsedParams::NonObject))
            }

            fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParamsValue(ParsedParams::NonObject))
            }

            fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(ParamsValue(ParsedParams::NonObject))
            }
        }

        deserializer.deserialize_any(ParamsVisitor)
    }
}

struct JsonRpcEnvelope(McpActionItem);

impl<'de> Deserialize<'de> for JsonRpcEnvelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = JsonRpcEnvelope;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON-RPC 2.0 object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut seen = HashSet::new();
                let mut version: Option<String> = None;
                let mut method: Option<String> = None;
                let mut has_method_key = false;
                let mut params: Option<ParsedParams> = None;
                let mut has_id = false;
                let mut has_result = false;
                let mut has_error = false;

                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!(
                            "duplicate key '{key}' in JSON-RPC object"
                        )));
                    }
                    match key.as_str() {
                        "jsonrpc" => {
                            let val: String = map.next_value()?;
                            version = Some(val);
                        }
                        "method" => {
                            has_method_key = true;
                            let val: String = map.next_value()?;
                            method = Some(val);
                        }
                        "params" => {
                            let val: ParamsValue = map.next_value()?;
                            params = Some(val.0);
                        }
                        "id" => {
                            let _ = map.next_value::<IgnoredAny>()?;
                            has_id = true;
                        }
                        "result" => {
                            let _ = map.next_value::<IgnoredAny>()?;
                            has_result = true;
                        }
                        "error" => {
                            let _ = map.next_value::<IgnoredAny>()?;
                            has_error = true;
                        }
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                if version.as_deref() != Some("2.0") {
                    return Err(de::Error::custom("INVALID_VERSION"));
                }

                if has_method_key {
                    if has_result || has_error {
                        return Err(de::Error::custom("INVALID_ENVELOPE"));
                    }
                    let method = method.ok_or_else(|| de::Error::custom("INVALID_ENVELOPE"))?;
                    if !is_valid_rpc_token(&method) {
                        return Err(de::Error::custom("INVALID_ENVELOPE"));
                    }
                    let tool = if method == "tools/call" {
                        match params {
                            Some(ParsedParams::Object(Some(ParamsNameState::Valid(name)))) => {
                                Some(name)
                            }
                            _ => return Err(de::Error::custom("INVALID_TOOL_CALL_PARAMS")),
                        }
                    } else {
                        None
                    };
                    return Ok(JsonRpcEnvelope(McpActionItem { method, tool }));
                }

                if !has_id || !(has_result ^ has_error) {
                    return Err(de::Error::custom("INVALID_ENVELOPE"));
                }

                Ok(JsonRpcEnvelope(McpActionItem {
                    method: "$response".to_string(),
                    tool: None,
                }))
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

fn is_valid_rpc_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.trim().is_empty()
        && !value.bytes().any(|b| b.is_ascii_control())
}

fn map_serde_error(err: serde_json::Error) -> McpParseError {
    let msg = err.to_string();
    if msg.contains("INVALID_VERSION") {
        McpParseError::InvalidVersion
    } else if msg.contains("INVALID_TOOL_CALL_PARAMS") {
        McpParseError::InvalidToolCallParams
    } else if msg.contains("INVALID_ENVELOPE") {
        McpParseError::InvalidEnvelope
    } else {
        McpParseError::InvalidJson(msg)
    }
}

/// Inspect a JSON-RPC 2.0 single request/response or batch array without mutating the payload.
/// Rejects duplicate keys at both envelope and `tools/call` `params` levels to prevent parser differentials.
pub fn parse_mcp_jsonrpc_body(body: &[u8]) -> Result<Vec<McpActionItem>, McpParseError> {
    if body.len() > MAX_MCP_INSPECT_BYTES {
        return Err(McpParseError::PayloadTooLarge);
    }

    let trimmed = trim_ascii_bytes(body);
    if trimmed.is_empty() {
        return Err(McpParseError::EmptyBody);
    }

    if trimmed[0] == b'[' {
        let items: Vec<JsonRpcEnvelope> = serde_json::from_slice(trimmed).map_err(map_serde_error)?;
        if items.is_empty() || items.len() > MAX_MCP_BATCH_ITEMS {
            return Err(McpParseError::InvalidBatchSize);
        }
        Ok(items.into_iter().map(|e| e.0).collect())
    } else if trimmed[0] == b'{' {
        let item: JsonRpcEnvelope = serde_json::from_slice(trimmed).map_err(map_serde_error)?;
        Ok(vec![item.0])
    } else {
        Err(McpParseError::InvalidJson(
            "JSON-RPC payload must be a JSON object or non-empty array".into(),
        ))
    }
}

fn trim_ascii_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

pub fn format_mcp_action_label(item: &McpActionItem) -> String {
    match &item.tool {
        Some(tool) => format!("{}:{}", item.method, tool),
        None => item.method.clone(),
    }
}

fn truncate_chars(value: String, max_chars: usize) -> String {
    match value.char_indices().nth(max_chars) {
        Some((idx, _)) => value[..idx].to_string(),
        None => value,
    }
}

/// Summarize batch or single MCP items into bounded `(mcp_method, mcp_tool)` audit values.
pub fn summarize_mcp_actions(items: &[McpActionItem]) -> (String, Option<String>) {
    let mut methods: Vec<&str> = Vec::new();
    let mut tools: Vec<&str> = Vec::new();

    for item in items {
        if !methods.contains(&item.method.as_str()) {
            methods.push(&item.method);
        }
        if let Some(ref t) = item.tool
            && !tools.contains(&t.as_str())
        {
            tools.push(t);
        }
    }

    let method_str = truncate_chars(methods.join(","), MAX_SUMMARY_CHARS);
    let tool_str = if tools.is_empty() {
        None
    } else {
        Some(truncate_chars(tools.join(","), MAX_SUMMARY_CHARS))
    };
    (method_str, tool_str)
}

/// Validate MCP server alias (aligned with `mcpx`'s `validate_alias`: `[a-z0-9][a-z0-9_-]*`, no dots or reserved names).
pub fn is_valid_mcp_alias(alias: &str) -> bool {
    if alias.is_empty()
        || alias.len() > 64
        || matches!(
            alias,
            "tools"
                | "call"
                | "servers"
                | "complete"
                | "completions"
                | "__complete"
                | "auth"
                | "profiles"
        )
    {
        return false;
    }
    let bytes = alias.as_bytes();
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Parse an HTTP/HTTPS Streamable MCP endpoint URL strictly without resolving network addresses.
pub fn parse_mcp_endpoint_url(raw: &str, allow_insecure_http: bool) -> Result<ParsedMcpUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("MCP URL must be non-empty without spaces or control characters".into());
    }
    if trimmed.contains('#') {
        return Err("MCP URL must not contain a URL fragment (`#`)".into());
    }

    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "MCP URL must include scheme (`https://` or `http://`)".to_string())?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" if allow_insecure_http => 80,
        "http" => {
            return Err("insecure `http://` MCP URL requires `allow_insecure_http = true`".into());
        }
        other => return Err(format!("unsupported MCP URL scheme `{other}`")),
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let pq = if tail.starts_with('/') {
                tail.to_string()
            } else {
                format!("/{tail}")
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err("MCP URL is missing host".into());
    }
    if authority.contains('@') {
        return Err("MCP URL must not embed userinfo (`@`)".into());
    }

    let (host, port) = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err("unclosed IPv6 literal in MCP URL".into());
        };
        let ip_host = &authority[1..end_bracket];
        if ip_host.is_empty() {
            return Err("empty IPv6 literal in MCP URL".into());
        }
        let after = &authority[end_bracket + 1..];
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_raw) = after.strip_prefix(':') {
            parse_port(port_raw)?
        } else {
            return Err(format!("invalid authority `{authority}` in MCP URL"));
        };
        (ip_host.to_ascii_lowercase(), port)
    } else if let Some((h, port_raw)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!("unbracketed IPv6 or extra colon in `{authority}`"));
        }
        (h.trim_end_matches('.').to_ascii_lowercase(), parse_port(port_raw)?)
    } else {
        (authority.trim_end_matches('.').to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return Err("MCP URL host cannot be empty".into());
    }

    Ok(ParsedMcpUrl {
        scheme,
        host,
        port,
        path_and_query,
    })
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port `{raw}` in MCP URL"))?;
    if port == 0 {
        return Err("MCP URL port cannot be 0".into());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_batch_jsonrpc_messages() {
        let init = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
        let parsed = parse_mcp_jsonrpc_body(init).unwrap();
        assert_eq!(
            parsed,
            vec![McpActionItem {
                method: "initialize".into(),
                tool: None,
            }]
        );

        let call = br#"{"jsonrpc":"2.0","id":2,"params":{"arguments":{"chat_id":1},"name":"get_messages"},"method":"tools/call"}"#;
        let parsed_call = parse_mcp_jsonrpc_body(call).unwrap();
        assert_eq!(
            parsed_call,
            vec![McpActionItem {
                method: "tools/call".into(),
                tool: Some("get_messages".into()),
            }]
        );
        assert_eq!(summarize_mcp_actions(&parsed_call), ("tools/call".into(), Some("get_messages".into())));

        let batch = br#"[
            {"jsonrpc":"2.0","id":1,"method":"tools/list"},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_chats","arguments":{}}},
            {"jsonrpc":"2.0","id":3,"result":{"ok":true}}
        ]"#;
        let parsed_batch = parse_mcp_jsonrpc_body(batch).unwrap();
        assert_eq!(parsed_batch.len(), 3);
        assert_eq!(parsed_batch[2].method, "$response");
        assert_eq!(
            summarize_mcp_actions(&parsed_batch),
            ("tools/list,tools/call,$response".into(), Some("list_chats".into()))
        );
    }

    #[test]
    fn rejects_duplicate_keys_and_invalid_tool_call_params() {
        let dup_method = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}"#;
        assert!(parse_mcp_jsonrpc_body(dup_method).is_err());

        let dup_tool = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_a","name":"delete_b"}}"#;
        assert!(parse_mcp_jsonrpc_body(dup_tool).is_err());

        let missing_name = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}"#;
        assert_eq!(
            parse_mcp_jsonrpc_body(missing_name),
            Err(McpParseError::InvalidToolCallParams)
        );

        let non_string_name = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":123}}"#;
        assert_eq!(
            parse_mcp_jsonrpc_body(non_string_name),
            Err(McpParseError::InvalidToolCallParams)
        );

        let array_params = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["get_a"]}"#;
        assert_eq!(
            parse_mcp_jsonrpc_body(array_params),
            Err(McpParseError::InvalidToolCallParams)
        );

        let empty_batch = br#"   []   "#;
        assert_eq!(
            parse_mcp_jsonrpc_body(empty_batch),
            Err(McpParseError::InvalidBatchSize)
        );

        let bad_ver = br#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#;
        assert_eq!(
            parse_mcp_jsonrpc_body(bad_ver),
            Err(McpParseError::InvalidVersion)
        );

        let method_and_result = br#"{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}"#;
        assert_eq!(
            parse_mcp_jsonrpc_body(method_and_result),
            Err(McpParseError::InvalidEnvelope)
        );
    }

    #[test]
    fn parses_mcp_urls_strictly() {
        let u = parse_mcp_endpoint_url("https://api.nokiy.net/mcp/grafana?v=1", false).unwrap();
        assert_eq!(
            u,
            ParsedMcpUrl {
                scheme: "https".into(),
                host: "api.nokiy.net".into(),
                port: 443,
                path_and_query: "/mcp/grafana?v=1".into(),
            }
        );

        assert!(parse_mcp_endpoint_url("http://127.0.0.1:8080/mcp", false).is_err());
        let http_u = parse_mcp_endpoint_url("http://127.0.0.1:8080/mcp", true).unwrap();
        assert_eq!(http_u.port, 8080);
        assert!(parse_mcp_endpoint_url("https://user:pass@mcp.example.com/mcp", false).is_err());
        assert!(parse_mcp_endpoint_url("https://mcp.example.com/mcp#frag", false).is_err());
    }
}
