//! AWS Signature Version 4 transparent re-signing and AWS request helpers.
//!
//! Clients sign requests with a *virtual* access key (and a dummy secret). The server
//! validates the virtual key from the credential scope, then re-signs the request with the
//! real credentials. Supports header auth (`Authorization: AWS4-HMAC-SHA256 ...`) and
//! presigned query auth (`X-Amz-Algorithm=AWS4-HMAC-SHA256`).

use hmac::{Hmac, Mac};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode};
use sha2::{Digest, Sha256};

use crate::injector::{InjectionContext, InjectionError, InjectionOutcome, UpstreamHttpRequest};

type HmacSha256 = Hmac<Sha256>;

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const MAX_ACTION_SCAN_BYTES: usize = 64 * 1024;

/// RFC 3986 unreserved characters are `A-Za-z0-9-._~`; everything else is percent-encoded.
const URI_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
/// Same as `URI_ENCODE_SET`, but `/` is kept literally.
const URI_ENCODE_SET_KEEP_SLASH: &AsciiSet = &URI_ENCODE_SET.remove(b'/');

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn encode_component(raw: &[u8]) -> String {
    utf8_percent_encode_bytes(raw, URI_ENCODE_SET)
}

fn utf8_percent_encode_bytes(raw: &[u8], set: &'static AsciiSet) -> String {
    // `percent_encoding::percent_encode` handles arbitrary bytes.
    percent_encoding::percent_encode(raw, set).to_string()
}

fn decode_bytes(raw: &str) -> Vec<u8> {
    percent_decode(raw.as_bytes()).collect()
}

pub fn default_host_header(scheme: &str, host: &str, port: u16) -> String {
    let default_port = if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        443
    };
    if port == default_port || port == 0 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

fn header_pos(headers: &[(String, Vec<u8>)], name: &str) -> Option<usize> {
    headers.iter().position(|(n, _)| n.eq_ignore_ascii_case(name))
}

fn header_str<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
}

fn remove_headers(headers: &mut Vec<(String, Vec<u8>)>, name: &str) {
    headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
}

fn set_header(headers: &mut Vec<(String, Vec<u8>)>, name: &str, value: Vec<u8>) {
    let mut found = false;
    headers.retain_mut(|(n, v)| {
        if n.eq_ignore_ascii_case(name) {
            if found {
                return false;
            }
            found = true;
            *v = value.clone();
        }
        true
    });
    if !found {
        headers.push((name.to_string(), value));
    }
}

// ---------------------------------------------------------------------------
// aws-chunked body normalization
// ---------------------------------------------------------------------------

fn malformed(msg: &str) -> InjectionError {
    InjectionError::MalformedAwsPayload(msg.to_string())
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf.get(from..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + from)
}

/// Decode `aws-chunked` framing and rewrite headers so that the request can be re-signed
/// as a plain (non-streaming) SigV4 request. Returns `Ok(None)` for non-streaming requests.
pub fn normalize_aws_streaming_body(
    headers: &mut Vec<(String, Vec<u8>)>,
    body: &[u8],
) -> Result<Option<Vec<u8>>, InjectionError> {
    let Some(sha_val) = header_str(headers, "x-amz-content-sha256") else {
        return Ok(None);
    };
    if !matches!(
        sha_val.trim(),
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
            | "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
            | "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
    ) {
        return Ok(None);
    }

    let mut decoded = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    let mut trailers: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        let line_end = find_crlf(body, pos).ok_or_else(|| malformed("missing chunk header"))?;
        let line = std::str::from_utf8(&body[pos..line_end])
            .map_err(|_| malformed("chunk header is not valid UTF-8"))?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        if size_str.is_empty() || size_str.len() > 16 {
            return Err(malformed("invalid chunk size"));
        }
        let size = usize::from_str_radix(size_str, 16).map_err(|_| malformed("invalid chunk size"))?;
        pos = line_end + 2;
        if size == 0 {
            // Optional trailer lines, terminated by an empty line.
            loop {
                let end =
                    find_crlf(body, pos).ok_or_else(|| malformed("unterminated chunk trailer"))?;
                let tline = &body[pos..end];
                pos = end + 2;
                if tline.is_empty() {
                    break;
                }
                let tline = std::str::from_utf8(tline)
                    .map_err(|_| malformed("trailer is not valid UTF-8"))?;
                let (name, value) = tline
                    .split_once(':')
                    .ok_or_else(|| malformed("invalid trailer line"))?;
                let name = name.trim().to_ascii_lowercase();
                if name.is_empty() {
                    return Err(malformed("empty trailer name"));
                }
                if name == "x-amz-trailer-signature" {
                    continue;
                }
                trailers.push((name, value.trim().as_bytes().to_vec()));
            }
            if pos != body.len() {
                return Err(malformed("unexpected data after final chunk"));
            }
            break;
        }
        let data_end = pos
            .checked_add(size)
            .filter(|e| e.checked_add(2).is_some_and(|e2| e2 <= body.len()))
            .ok_or_else(|| malformed("truncated chunk data"))?;
        decoded.extend_from_slice(&body[pos..data_end]);
        if &body[data_end..data_end + 2] != b"\r\n" {
            return Err(malformed("missing chunk terminator"));
        }
        pos = data_end + 2;
    }

    for (name, value) in trailers {
        remove_headers(headers, &name);
        headers.push((name, value));
    }

    // Strip `aws-chunked` from Content-Encoding.
    if let Some(idx) = header_pos(headers, "content-encoding") {
        let cur = String::from_utf8_lossy(&headers[idx].1).to_string();
        let kept: Vec<&str> = cur
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("aws-chunked"))
            .collect();
        if kept.is_empty() {
            headers.remove(idx);
        } else {
            headers[idx].1 = kept.join(", ").into_bytes();
        }
    }
    remove_headers(headers, "x-amz-decoded-content-length");
    remove_headers(headers, "x-amz-trailer");
    if header_pos(headers, "content-length").is_some() {
        set_header(headers, "content-length", decoded.len().to_string().into_bytes());
    }
    let digest = sha256_hex(&decoded);
    set_header(headers, "x-amz-content-sha256", digest.into_bytes());
    Ok(Some(decoded))
}

// ---------------------------------------------------------------------------
// Canonicalization helpers
// ---------------------------------------------------------------------------

fn is_s3_family(service: &str) -> bool {
    matches!(
        service,
        "s3" | "s3-object-lambda" | "s3-outposts" | "s3-control"
    )
}

fn canonical_uri(path: &str, s3: bool) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    if s3 {
        return path
            .split('/')
            .map(|seg| encode_component(&decode_bytes(seg)))
            .collect::<Vec<_>>()
            .join("/");
    }
    let trailing = path.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut normalized = String::from("/");
    normalized.push_str(&stack.join("/"));
    if trailing && !stack.is_empty() {
        normalized.push('/');
    }
    utf8_percent_encode_bytes(normalized.as_bytes(), URI_ENCODE_SET_KEEP_SLASH)
}

/// Split a raw query string into `(raw_key, raw_value)` pairs (empty pairs ignored).
fn split_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (p.to_string(), String::new()),
        })
        .collect()
}

fn canonical_query<'a>(pairs: impl Iterator<Item = &'a (String, String)>) -> String {
    let mut enc: Vec<(String, String)> = pairs
        .map(|(k, v)| {
            (
                encode_component(&decode_bytes(k)),
                encode_component(&decode_bytes(v)),
            )
        })
        .collect();
    enc.sort();
    enc.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn normalize_header_value(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for c in s.trim_matches(|c: char| c.is_ascii_whitespace()).chars() {
        if c == ' ' || c == '\t' {
            if !prev_space {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(c);
            prev_space = false;
        }
    }
    out
}

fn canonical_headers(headers: &[(String, Vec<u8>)], signed: &[String]) -> String {
    let mut out = String::new();
    for name in signed {
        let vals: Vec<String> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| normalize_header_value(v))
            .collect();
        out.push_str(name);
        out.push(':');
        out.push_str(&vals.join(","));
        out.push('\n');
    }
    out
}

fn derive_signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

#[allow(clippy::too_many_arguments)]
fn compute_signature(
    secret: &str,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    canonical_headers: &str,
    signed_headers: &str,
    payload_hash: &str,
    amz_date: &str,
    date: &str,
    region: &str,
    service: &str,
) -> String {
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{date}/{region}/{service}/aws4_request\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    hex::encode(hmac_sha256(
        &derive_signing_key(secret, date, region, service),
        string_to_sign.as_bytes(),
    ))
}

struct Scope {
    vk: String,
    date: String,
    region: String,
    service: String,
}

fn parse_credential(raw: &str) -> Option<Scope> {
    let parts: Vec<&str> = raw.trim().split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" || parts[0].is_empty() {
        return None;
    }
    Some(Scope {
        vk: parts[0].to_string(),
        date: parts[1].to_string(),
        region: parts[2].to_string(),
        service: parts[3].to_string(),
    })
}

fn non_empty(v: Option<&str>) -> Option<&str> {
    v.map(str::trim).filter(|s| !s.is_empty())
}

// ---------------------------------------------------------------------------
// Re-signing
// ---------------------------------------------------------------------------

/// Re-sign an AWS SigV4 request with the real credentials.
pub fn resign_aws_sigv4(
    req: &mut UpstreamHttpRequest,
    ctx: &InjectionContext<'_>,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region_override: Option<&str>,
    service_override: Option<&str>,
) -> Result<InjectionOutcome, InjectionError> {
    // Case A: header auth.
    let auth_idx = req.headers.iter().position(|(n, v)| {
        n.eq_ignore_ascii_case("authorization")
            && std::str::from_utf8(v)
                .map(|s| {
                    let t = s.trim_start();
                    t.len() >= ALGORITHM.len()
                        && t[..ALGORITHM.len()].eq_ignore_ascii_case(ALGORITHM)
                        && t[ALGORITHM.len()..]
                            .chars()
                            .next()
                            .is_none_or(|c| c.is_whitespace())
                })
                .unwrap_or(false)
    });
    if let Some(idx) = auth_idx {
        return resign_header_auth(
            req,
            ctx,
            idx,
            access_key,
            secret_key,
            session_token,
            region_override,
            service_override,
        );
    }

    // Case B: presigned query auth.
    let has_presign = req
        .path_and_query
        .split_once('?')
        .map(|(_, q)| {
            split_query(q).iter().any(|(k, v)| {
                decode_bytes(k) == b"X-Amz-Algorithm" && decode_bytes(v) == ALGORITHM.as_bytes()
            })
        })
        .unwrap_or(false);
    if has_presign {
        return resign_presigned(
            req,
            ctx,
            access_key,
            secret_key,
            session_token,
            region_override,
            service_override,
        );
    }
    Ok(InjectionOutcome::NoMatchingCredentialPresented)
}

#[allow(clippy::too_many_arguments)]
fn resign_header_auth(
    req: &mut UpstreamHttpRequest,
    ctx: &InjectionContext<'_>,
    auth_idx: usize,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region_override: Option<&str>,
    service_override: Option<&str>,
) -> Result<InjectionOutcome, InjectionError> {
    let auth_val = std::str::from_utf8(&req.headers[auth_idx].1)
        .map_err(|_| InjectionError::MalformedHeader)?
        .trim()
        .to_string();
    let rest = auth_val[ALGORITHM.len()..].trim();
    let mut credential = None;
    let mut signed_hdrs = None;
    let mut has_sig = false;
    for part in rest.split(',') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            return Err(InjectionError::MalformedHeader);
        };
        match k.trim() {
            "Credential" => credential = Some(v.trim().to_string()),
            "SignedHeaders" => signed_hdrs = Some(v.trim().to_string()),
            "Signature" => has_sig = !v.trim().is_empty(),
            _ => {}
        }
    }
    let (Some(credential), Some(signed_hdrs), true) = (credential, signed_hdrs, has_sig) else {
        return Err(InjectionError::MalformedHeader);
    };
    let scope = parse_credential(&credential).ok_or(InjectionError::MalformedHeader)?;
    if !ctx.matches_virtual_key(&scope.vk) {
        return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
    }

    let region = non_empty(region_override).unwrap_or(&scope.region).to_string();
    let service = non_empty(service_override)
        .unwrap_or(&scope.service)
        .to_string();

    let amz_date = header_str(&req.headers, "x-amz-date")
        .or_else(|| header_str(&req.headers, "date"))
        .map(|s| s.trim().to_string())
        .ok_or(InjectionError::MalformedHeader)?;
    if amz_date.len() < 8 || !amz_date.is_char_boundary(8) || amz_date[..8] != scope.date {
        return Err(InjectionError::MalformedHeader);
    }

    if header_pos(&req.headers, "host").is_none() {
        req.headers.push((
            "host".to_string(),
            default_host_header(&req.scheme, &req.host, req.port).into_bytes(),
        ));
    }

    remove_headers(&mut req.headers, "x-amz-security-token");
    if let Some(tok) = session_token.filter(|t| !t.is_empty()) {
        req.headers
            .push(("x-amz-security-token".to_string(), tok.as_bytes().to_vec()));
    }

    let payload_hash = if header_str(&req.headers, "x-amz-content-sha256")
        .is_some_and(|v| v.trim() == "UNSIGNED-PAYLOAD")
    {
        "UNSIGNED-PAYLOAD".to_string()
    } else {
        let h = ctx.body_sha256.unwrap_or(EMPTY_SHA256).to_string();
        if header_pos(&req.headers, "x-amz-content-sha256").is_some() {
            set_header(&mut req.headers, "x-amz-content-sha256", h.clone().into_bytes());
        }
        h
    };

    let mut signed: Vec<String> = signed_hdrs
        .split(';')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .filter(|s| req.headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(s)))
        .collect();
    signed.push("host".to_string());
    for (n, _) in &req.headers {
        let lc = n.to_ascii_lowercase();
        if lc.starts_with("x-amz-") {
            signed.push(lc);
        }
    }
    signed.sort();
    signed.dedup();
    signed.retain(|n| n != "authorization");

    let (path, query) = match req.path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (req.path_and_query.clone(), String::new()),
    };
    let cu = canonical_uri(&path, is_s3_family(&service));
    let cq = canonical_query(split_query(&query).iter());
    let ch = canonical_headers(&req.headers, &signed);
    let signed_joined = signed.join(";");
    let sig = compute_signature(
        secret_key,
        &req.method,
        &cu,
        &cq,
        &ch,
        &signed_joined,
        &payload_hash,
        &amz_date,
        &scope.date,
        &region,
        &service,
    );
    let new_auth = format!(
        "{ALGORITHM} Credential={access_key}/{}/{region}/{service}/aws4_request, SignedHeaders={signed_joined}, Signature={sig}",
        scope.date
    );
    set_header(&mut req.headers, "authorization", new_auth.into_bytes());
    Ok(InjectionOutcome::Injected)
}

fn resign_presigned(
    req: &mut UpstreamHttpRequest,
    ctx: &InjectionContext<'_>,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region_override: Option<&str>,
    service_override: Option<&str>,
) -> Result<InjectionOutcome, InjectionError> {
    let (path, query) = match req.path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (req.path_and_query.clone(), String::new()),
    };
    let mut pairs = split_query(&query);
    let find = |pairs: &[(String, String)], name: &str| -> Option<String> {
        pairs
            .iter()
            .find(|(k, _)| decode_bytes(k) == name.as_bytes())
            .map(|(_, v)| String::from_utf8_lossy(&decode_bytes(v)).to_string())
    };

    let cred_raw = find(&pairs, "X-Amz-Credential").ok_or(InjectionError::MalformedHeader)?;
    let scope = parse_credential(&cred_raw).ok_or(InjectionError::MalformedHeader)?;
    if !ctx.matches_virtual_key(&scope.vk) {
        return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
    }
    let region = non_empty(region_override).unwrap_or(&scope.region).to_string();
    let service = non_empty(service_override)
        .unwrap_or(&scope.service)
        .to_string();
    let s3 = is_s3_family(&service);

    let amz_date = find(&pairs, "X-Amz-Date").ok_or(InjectionError::MalformedHeader)?;
    if amz_date.len() < 8 || !amz_date.is_char_boundary(8) || amz_date[..8] != scope.date {
        return Err(InjectionError::MalformedHeader);
    }
    let signed_hdrs = find(&pairs, "X-Amz-SignedHeaders").unwrap_or_else(|| "host".to_string());

    // Rewrite credential / security token / signature in the query.
    let new_cred = format!(
        "{access_key}/{}/{region}/{service}/aws4_request",
        scope.date
    );
    let set_pair = |pairs: &mut Vec<(String, String)>, name: &str, value: Option<String>| {
        pairs.retain(|(k, _)| decode_bytes(k) != name.as_bytes());
        if let Some(v) = value {
            pairs.push((name.to_string(), encode_component(v.as_bytes())));
        }
    };
    // Keep the position of the credential stable where possible.
    for (k, v) in pairs.iter_mut() {
        if decode_bytes(k) == b"X-Amz-Credential" {
            *v = encode_component(new_cred.as_bytes());
        }
    }
    set_pair(
        &mut pairs,
        "X-Amz-Security-Token",
        session_token
            .filter(|t| !t.is_empty())
            .map(|t| t.to_string()),
    );
    pairs.retain(|(k, _)| decode_bytes(k) != b"X-Amz-Signature");

    if header_pos(&req.headers, "host").is_none() {
        req.headers.push((
            "host".to_string(),
            default_host_header(&req.scheme, &req.host, req.port).into_bytes(),
        ));
    }
    let signed: Vec<String> = {
        let mut v: Vec<String> = signed_hdrs
            .split(';')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        v.sort();
        v.dedup();
        v
    };

    let payload_hash = match find(&pairs, "X-Amz-Content-Sha256") {
        Some(h) => h,
        None if s3 => "UNSIGNED-PAYLOAD".to_string(),
        None => ctx.body_sha256.unwrap_or(EMPTY_SHA256).to_string(),
    };

    let cu = canonical_uri(&path, s3);
    let cq = canonical_query(pairs.iter());
    let ch = canonical_headers(&req.headers, &signed);
    let signed_joined = signed.join(";");
    let sig = compute_signature(
        secret_key,
        &req.method,
        &cu,
        &cq,
        &ch,
        &signed_joined,
        &payload_hash,
        &amz_date,
        &scope.date,
        &region,
        &service,
    );
    pairs.push(("X-Amz-Signature".to_string(), sig));
    let new_query = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    req.path_and_query = format!("{path}?{new_query}");
    Ok(InjectionOutcome::Injected)
}

// ---------------------------------------------------------------------------
// Action extraction (for `aws_actions` policy rules)
// ---------------------------------------------------------------------------

fn form_decode(raw: &str) -> String {
    let replaced = raw.replace('+', " ");
    String::from_utf8_lossy(&decode_bytes(&replaced)).to_string()
}

fn scan_form_actions(s: &str, out: &mut Vec<String>) {
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "Action" {
                let val = form_decode(v);
                if !val.is_empty() {
                    out.push(val);
                }
            }
        }
    }
}

/// Collect *every* action named by the request (`X-Amz-Target`, query `Action=`, form body `Action=`).
/// Policy evaluation requires all of them to be allowed, so ambiguous requests cannot smuggle
/// a mutating action past a read-only rule.
pub fn extract_all_aws_actions(
    headers: &[(String, Vec<u8>)],
    path_and_query: &str,
    body: &[u8],
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(target) = header_str(headers, "x-amz-target") {
        let t = target.trim();
        let act = t.rsplit('.').next().unwrap_or(t).trim();
        if !act.is_empty() {
            out.push(act.to_string());
        }
    }
    if let Some((_, q)) = path_and_query.split_once('?') {
        scan_form_actions(q, &mut out);
    }
    if !body.is_empty() {
        let scan = &body[..body.len().min(MAX_ACTION_SCAN_BYTES)];
        let ct = header_str(headers, "content-type").map(|s| s.trim().to_ascii_lowercase());
        let is_form = match ct {
            Some(ct) => ct.starts_with("application/x-www-form-urlencoded"),
            None => scan.contains(&b'=') && scan.iter().all(|b| b.is_ascii_graphic()),
        };
        if is_form {
            if let Ok(s) = std::str::from_utf8(scan) {
                scan_form_actions(s, &mut out);
            }
        }
    }
    out
}

/// Extract the primary AWS API action (first of `X-Amz-Target`, query `Action=`, form body `Action=`).
pub fn extract_aws_action(
    headers: &[(String, Vec<u8>)],
    path_and_query: &str,
    body: &[u8],
) -> Option<String> {
    extract_all_aws_actions(headers, path_and_query, body)
        .into_iter()
        .next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cx_crypto::hash_secret_hex;

    const VK: &str = "AKIACXTESTVIRTUAL1";
    const REAL_AK: &str = "AKIDEXAMPLE";
    const REAL_SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    fn req(method: &str, host: &str, path: &str, headers: Vec<(&str, &str)>) -> UpstreamHttpRequest {
        UpstreamHttpRequest {
            method: method.into(),
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            path_and_query: path.into(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                .collect(),
        }
    }

    fn auth_for(region: &str, service: &str, signed: &str) -> String {
        format!(
            "AWS4-HMAC-SHA256 Credential={VK}/20150830/{region}/{service}/aws4_request, SignedHeaders={signed}, Signature=deadbeef"
        )
    }

    fn hashes() -> Vec<String> {
        vec![hash_secret_hex(VK)]
    }

    fn sign(
        r: &mut UpstreamHttpRequest,
        body_sha: Option<&str>,
        token: Option<&str>,
        region: Option<&str>,
        service: Option<&str>,
    ) -> Result<InjectionOutcome, InjectionError> {
        let h = hashes();
        let ctx = InjectionContext {
            allowed_vk_hashes: &h,
            body_sha256: body_sha,
        };
        resign_aws_sigv4(r, &ctx, REAL_AK, REAL_SK, token, region, service)
    }

    fn get_header(r: &UpstreamHttpRequest, name: &str) -> String {
        header_str(&r.headers, name).unwrap_or("").to_string()
    }

    #[test]
    fn standard_aws_get_vanilla_vector() {
        let auth = auth_for("us-east-1", "service", "host;x-amz-date");
        let mut r = req(
            "GET",
            "example.amazonaws.com",
            "/",
            vec![
                ("Host", "example.amazonaws.com"),
                ("X-Amz-Date", "20150830T123600Z"),
                ("Authorization", &auth),
            ],
        );
        assert_eq!(
            sign(&mut r, None, None, None, None).unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(
            get_header(&r, "authorization"),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert!(!get_header(&r, "authorization").contains(VK));
    }

    #[test]
    fn rejects_unknown_virtual_key_and_ignores_other_auth() {
        let auth = "AWS4-HMAC-SHA256 Credential=AKIAOTHER/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=aa";
        let mut r = req(
            "GET",
            "example.amazonaws.com",
            "/",
            vec![
                ("host", "example.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
                ("authorization", auth),
            ],
        );
        assert!(matches!(
            sign(&mut r, None, None, None, None),
            Err(InjectionError::InvalidVirtualKey(_))
        ));
        let mut r = req(
            "GET",
            "example.amazonaws.com",
            "/",
            vec![("authorization", "Bearer abc")],
        );
        assert_eq!(
            sign(&mut r, None, None, None, None).unwrap(),
            InjectionOutcome::NoMatchingCredentialPresented
        );
    }

    #[test]
    fn s3_single_encode_vs_bedrock_double_encode() {
        assert_eq!(canonical_uri("/bucket/a%20b/ü%3A.txt", true), "/bucket/a%20b/%C3%BC%3A.txt");
        assert_eq!(canonical_uri("/bucket/a b", true), "/bucket/a%20b");
        assert_eq!(canonical_uri("", true), "/");
        assert_eq!(canonical_uri("//a//b/", true), "//a//b/");
        // Bedrock: the wire path is `%3A`, canonical form double-encodes it.
        assert_eq!(
            canonical_uri("/model/anthropic.claude-v2%3A0/invoke", false),
            "/model/anthropic.claude-v2%253A0/invoke"
        );
        assert_eq!(canonical_uri("/a/./b/../c//d/", false), "/a/c/d/");
        assert_eq!(canonical_uri("/", false), "/");
        assert_eq!(canonical_uri("/../..", false), "/");
    }

    #[test]
    fn query_canonicalization_sorts_and_encodes() {
        let pairs = split_query("b=2&a=1&a=%7E&c&list-type=2&p=a+b&x=%2f");
        assert_eq!(
            canonical_query(pairs.iter()),
            "a=1&a=~&b=2&c=&list-type=2&p=a%2Bb&x=%2F"
        );
    }

    #[test]
    fn s3_vs_non_s3_signature_differs_on_path() {
        let sign_path = |service: &str| {
            let auth = auth_for("us-east-1", service, "host;x-amz-date");
            let mut r = req(
                "GET",
                "h.amazonaws.com",
                "/a%3Ab",
                vec![
                    ("host", "h.amazonaws.com"),
                    ("x-amz-date", "20150830T123600Z"),
                    ("authorization", &auth),
                ],
            );
            sign(&mut r, None, None, None, None).unwrap();
            get_header(&r, "authorization")
        };
        assert_ne!(sign_path("s3"), sign_path("bedrock"));
    }

    #[test]
    fn session_token_header_added_and_incoming_stripped() {
        let auth = auth_for("us-east-1", "sts", "host;x-amz-date;x-amz-security-token");
        let mut r = req(
            "GET",
            "sts.amazonaws.com",
            "/?Action=GetCallerIdentity&Version=2011-06-15",
            vec![
                ("host", "sts.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
                ("x-amz-security-token", "client-fake"),
                ("authorization", &auth),
            ],
        );
        sign(&mut r, None, Some("REAL-TOKEN"), None, None).unwrap();
        assert_eq!(get_header(&r, "x-amz-security-token"), "REAL-TOKEN");
        assert_eq!(
            r.headers
                .iter()
                .filter(|(n, _)| n == "x-amz-security-token")
                .count(),
            1
        );
        assert!(get_header(&r, "authorization").contains("x-amz-security-token"));

        let auth = auth_for("us-east-1", "sts", "host;x-amz-date;x-amz-security-token");
        let mut r2 = req(
            "GET",
            "sts.amazonaws.com",
            "/",
            vec![
                ("host", "sts.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
                ("x-amz-security-token", "client-fake"),
                ("authorization", &auth),
            ],
        );
        sign(&mut r2, None, None, None, None).unwrap();
        assert!(header_pos(&r2.headers, "x-amz-security-token").is_none());
        assert!(!get_header(&r2, "authorization").contains("x-amz-security-token"));
    }

    #[test]
    fn region_service_override_and_payload_hash_update() {
        let auth = auth_for("auto", "s3", "host;x-amz-content-sha256;x-amz-date");
        let mut r = req(
            "PUT",
            "acct.r2.cloudflarestorage.com",
            "/bucket/key",
            vec![
                ("host", "acct.r2.cloudflarestorage.com"),
                ("x-amz-date", "20150830T123600Z"),
                ("x-amz-content-sha256", "STALE"),
                ("authorization", &auth),
            ],
        );
        let body_sha = sha256_hex(b"hello");
        sign(&mut r, Some(&body_sha), None, Some("us-east-1"), None).unwrap();
        assert_eq!(get_header(&r, "x-amz-content-sha256"), body_sha);
        assert!(get_header(&r, "authorization")
            .contains("Credential=AKIDEXAMPLE/20150830/us-east-1/s3/aws4_request"));

        // UNSIGNED-PAYLOAD is preserved.
        let mut r = req(
            "PUT",
            "h.amazonaws.com",
            "/b/k",
            vec![
                ("host", "h.amazonaws.com"),
                ("x-amz-date", "20150830T123600Z"),
                ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
                ("authorization", &auth),
            ],
        );
        sign(&mut r, Some(&body_sha), None, None, None).unwrap();
        assert_eq!(get_header(&r, "x-amz-content-sha256"), "UNSIGNED-PAYLOAD");
    }

    #[test]
    fn rejects_date_scope_mismatch() {
        let auth = auth_for("us-east-1", "sts", "host;x-amz-date");
        let mut r = req(
            "GET",
            "sts.amazonaws.com",
            "/",
            vec![
                ("host", "sts.amazonaws.com"),
                ("x-amz-date", "20160101T000000Z"),
                ("authorization", &auth),
            ],
        );
        assert!(matches!(
            sign(&mut r, None, None, None, None),
            Err(InjectionError::MalformedHeader)
        ));
    }

    #[test]
    fn presigned_query_is_resigned() {
        let q = format!(
            "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={VK}%2F20150830%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20150830T123600Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeef&X-Amz-Security-Token=fake"
        );
        let mut r = req("GET", "h.amazonaws.com", &q, vec![("host", "h.amazonaws.com")]);
        assert_eq!(
            sign(&mut r, None, Some("REAL TOK"), None, None).unwrap(),
            InjectionOutcome::Injected
        );
        let pq = &r.path_and_query;
        assert!(pq.contains("X-Amz-Credential=AKIDEXAMPLE%2F20150830%2Fus-east-1%2Fs3%2Faws4_request"));
        assert!(pq.contains("X-Amz-Security-Token=REAL%20TOK"));
        assert!(!pq.contains("deadbeef") && !pq.contains(VK) && !pq.contains("fake"));
        assert!(pq.contains("X-Amz-Signature="));

        // Independently verify the signature.
        let (_, query) = pq.split_once('?').unwrap();
        let pairs = split_query(query);
        let sig = pairs
            .iter()
            .find(|(k, _)| k == "X-Amz-Signature")
            .unwrap()
            .1
            .clone();
        let cq = canonical_query(pairs.iter().filter(|(k, _)| k != "X-Amz-Signature"));
        let expect = compute_signature(
            REAL_SK,
            "GET",
            "/bucket/key",
            &cq,
            "host:h.amazonaws.com\n",
            "host",
            "UNSIGNED-PAYLOAD",
            "20150830T123600Z",
            "20150830",
            "us-east-1",
            "s3",
        );
        assert_eq!(sig, expect);

        // Without a session token the token param is dropped.
        let mut r = req("GET", "h.amazonaws.com", &q, vec![]);
        sign(&mut r, None, None, None, None).unwrap();
        assert!(!r.path_and_query.contains("X-Amz-Security-Token"));
        assert!(header_pos(&r.headers, "host").is_some());

        // Unknown virtual key is rejected.
        let bad = q.replace(VK, "AKIAWRONG");
        let mut r = req("GET", "h.amazonaws.com", &bad, vec![]);
        assert!(matches!(
            sign(&mut r, None, None, None, None),
            Err(InjectionError::InvalidVirtualKey(_))
        ));
    }

    fn hdrs(v: Vec<(&str, &str)>) -> Vec<(String, Vec<u8>)> {
        v.into_iter()
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn aws_chunked_single_and_multi_chunk() {
        let mut h = hdrs(vec![
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("Content-Encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "11"),
            ("content-length", "999"),
        ]);
        let body = b"5;chunk-signature=aa\r\nhello\r\n6;chunk-signature=bb\r\n world\r\n0;chunk-signature=cc\r\n\r\n";
        let out = normalize_aws_streaming_body(&mut h, body).unwrap().unwrap();
        assert_eq!(out, b"hello world");
        assert_eq!(header_str(&h, "x-amz-content-sha256").unwrap(), sha256_hex(b"hello world"));
        assert!(header_pos(&h, "content-encoding").is_none());
        assert!(header_pos(&h, "x-amz-decoded-content-length").is_none());
        assert_eq!(header_str(&h, "content-length").unwrap(), "11");

        // Single chunk, other encodings preserved.
        let mut h = hdrs(vec![
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("content-encoding", "gzip, aws-chunked"),
        ]);
        let out = normalize_aws_streaming_body(&mut h, b"3\r\nabc\r\n0\r\n\r\n")
            .unwrap()
            .unwrap();
        assert_eq!(out, b"abc");
        assert_eq!(header_str(&h, "content-encoding").unwrap(), "gzip");
    }

    #[test]
    fn aws_chunked_trailer_is_promoted() {
        let mut h = hdrs(vec![
            ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
        ]);
        let body = b"4\r\ndata\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\nx-amz-trailer-signature:sig\r\n\r\n";
        let out = normalize_aws_streaming_body(&mut h, body).unwrap().unwrap();
        assert_eq!(out, b"data");
        assert_eq!(header_str(&h, "x-amz-checksum-crc32").unwrap(), "AAAAAA==");
        assert!(header_pos(&h, "x-amz-trailer").is_none());
        assert!(header_pos(&h, "x-amz-trailer-signature").is_none());
    }

    #[test]
    fn aws_chunked_malformed_and_passthrough() {
        let mut h = hdrs(vec![("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")]);
        for bad in [
            &b"zz\r\nabc\r\n0\r\n\r\n"[..],
            b"5\r\nabc\r\n0\r\n\r\n",
            b"3\r\nabcXX0\r\n\r\n",
            b"3\r\nabc\r\n0\r\n",
            b"3\r\nabc\r\n0\r\n\r\nextra",
            b"",
        ] {
            assert!(matches!(
                normalize_aws_streaming_body(&mut h, bad),
                Err(InjectionError::MalformedAwsPayload(_))
            ));
        }
        let mut h = hdrs(vec![("x-amz-content-sha256", "UNSIGNED-PAYLOAD")]);
        assert!(normalize_aws_streaming_body(&mut h, b"x").unwrap().is_none());
        let mut h = hdrs(vec![]);
        assert!(normalize_aws_streaming_body(&mut h, b"x").unwrap().is_none());
    }

    #[test]
    fn extracts_actions() {
        let h = hdrs(vec![("X-Amz-Target", "TrentService.ListKeys")]);
        assert_eq!(extract_aws_action(&h, "/", b"{}").as_deref(), Some("ListKeys"));
        let h = hdrs(vec![("x-amz-target", "Query")]);
        assert_eq!(extract_aws_action(&h, "/", b"").as_deref(), Some("Query"));

        assert_eq!(
            extract_aws_action(&[], "/?Action=DescribeInstances&Version=1", b"").as_deref(),
            Some("DescribeInstances")
        );
        assert_eq!(extract_aws_action(&[], "/?action=x", b""), None);

        let h = hdrs(vec![("Content-Type", "Application/X-WWW-Form-Urlencoded; charset=utf-8")]);
        assert_eq!(
            extract_aws_action(&h, "/", b"Version=2011-06-15&Action=GetCallerIdentity").as_deref(),
            Some("GetCallerIdentity")
        );
        assert_eq!(
            extract_aws_action(&[], "/", b"Action=List%41ll+x&Version=1").as_deref(),
            Some("ListAll x")
        );
        let h = hdrs(vec![("content-type", "application/json")]);
        assert_eq!(extract_aws_action(&h, "/", b"Action=Terminate"), None);
        assert_eq!(extract_aws_action(&[], "/", b""), None);

        // Query and body actions are both reported.
        let h = hdrs(vec![("content-type", "application/x-www-form-urlencoded")]);
        assert_eq!(
            extract_all_aws_actions(&h, "/?Action=ListX", b"Action=TerminateInstances"),
            vec!["ListX".to_string(), "TerminateInstances".to_string()]
        );
    }
}
